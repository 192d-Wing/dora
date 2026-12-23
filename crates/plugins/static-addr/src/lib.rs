#![warn(
    missing_debug_implementations,
    // missing_docs, // we shall remove thee, someday!
    rust_2018_idioms,
    unreachable_pub,
    non_snake_case,
    non_upper_case_globals
)]
#![deny(rustdoc::broken_intra_doc_links)]
#![allow(clippy::cognitive_complexity)]

use dora_core::{dhcproto::v4::Message, prelude::*};
use register_derive::Register;

use config::{DhcpConfig, reservations::RuntimeReservations, v4::Reserved};
use message_type::{MatchedClasses, MsgType};

/// The reservation that applies to the client. The `Leases` plugin answers with
/// it, since the address has to be free before the client gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedReservation(pub Reserved);

/// Finds the client's reservation, if any, and leaves it in the message context
/// as [`MatchedReservation`].
#[derive(Debug, Register)]
#[register(msg(Message))]
#[register(plugin(MsgType))]
pub struct StaticAddr {
    cfg: Arc<DhcpConfig>,
    /// runtime (API-managed) reservations, which take precedence over config
    /// reservations. Empty unless the binary wires in the shared handle via
    /// [`StaticAddr::with_reservations`].
    reservations: RuntimeReservations,
}

impl StaticAddr {
    pub fn new(cfg: Arc<DhcpConfig>) -> Result<Self> {
        Ok(Self {
            cfg,
            reservations: RuntimeReservations::new(),
        })
    }

    /// Attach the shared runtime-reservation store so API-managed reservations
    /// override config reservations and the dynamic pool.
    pub fn with_reservations(mut self, reservations: RuntimeReservations) -> Self {
        self.reservations = reservations;
        self
    }
}

#[async_trait]
impl Plugin<Message> for StaticAddr {
    #[instrument(level = "debug", skip_all)]
    async fn handle(&self, ctx: &mut MsgContext<Message>) -> Result<Action> {
        let req = ctx.msg();
        let chaddr = req.chaddr().to_vec();

        let subnet = ctx.subnet()?;

        // matched classes clone necessary because of ctx borrowck
        let classes = ctx.get_local::<MatchedClasses>().map(|m| m.0.to_owned());
        let classes = classes.as_deref();
        if let Some(net) = self.cfg.v4().network(subnet) {
            let mac = (chaddr.len() == 6).then(|| {
                MacAddr::new(
                    chaddr[0], chaddr[1], chaddr[2], chaddr[3], chaddr[4], chaddr[5],
                )
            });
            // Precedence: a runtime reservation wins over a config reservation
            // (by MAC then by option), which wins over the dynamic pool.
            let reserved: Option<Reserved> = self
                .reservations
                .lookup_v4(net, mac, req.opts(), classes)
                .or_else(|| mac.and_then(|mac| net.get_reserved_mac(mac, classes).cloned()))
                .or_else(|| net.search_reserved_opt(req.opts(), classes).cloned());

            if let Some(res) = reserved {
                debug!(static_ip = ?res.ip(), ?chaddr, "client has a reservation");
                ctx.set_local(MatchedReservation(res));
            }
        }
        Ok(Action::Continue)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use dora_core::dhcproto::v4;
    use tracing_test::traced_test;

    use super::*;
    use message_type::util;

    static SAMPLE_YAML: &str = include_str!("../../../libs/config/sample/config.yaml");

    /// A reservation is found for every type of message, and the message goes on
    /// to the plugin that answers it.
    #[tokio::test]
    #[traced_test]
    async fn reservation_is_passed_on() -> Result<()> {
        use v4::MessageType as T;
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = StaticAddr::new(Arc::new(cfg))?;
        for msg_type in [T::Discover, T::Request, T::Decline, T::Release] {
            for (chaddr, expected) in [
                ("aabbccddeeff", Some(Ipv4Addr::new(192, 168, 0, 170))),
                ("aabbccddeefe", None),
            ] {
                let mut ctx = util::blank_ctx(
                    "192.168.0.1:67".parse()?,
                    "192.168.0.1".parse()?,
                    "192.168.0.1".parse()?,
                    msg_type,
                )?;
                ctx.msg_mut().set_chaddr(&hex::decode(chaddr)?);
                let action = plugin.handle(&mut ctx).await?;
                assert!(matches!(action, Action::Continue));
                assert!(ctx.resp_msg().unwrap().yiaddr().is_unspecified());
                let matched = ctx.get_local::<MatchedReservation>();
                assert_eq!(matched.map(|res| res.0.ip()), expected);
            }
        }
        Ok(())
    }

    // The sample config reserves aabbccddeeff -> 192.168.0.170. A runtime
    // reservation for the same MAC to a different address must take precedence.
    #[tokio::test]
    #[traced_test]
    async fn test_runtime_reservation_overrides_config() -> Result<()> {
        use config::reservations::{ResMatch, RuntimeReservation, RuntimeReservations};
        use config::wire::v4::Condition;

        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let store = RuntimeReservations::new();
        let mac = MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);
        store
            .insert(
                RuntimeReservation {
                    ip: "192.168.0.171".parse().unwrap(),
                    prefix: None,
                    network: None,
                    match_: ResMatch::V4(Condition::Mac(mac)),
                    options: Default::default(),
                    class: None,
                    lease_time: None,
                },
                false,
            )
            .unwrap();
        let plugin = StaticAddr::new(Arc::new(cfg))?.with_reservations(store);
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        ctx.msg_mut().set_chaddr(&hex::decode(b"aabbccddeeff")?);
        plugin.handle(&mut ctx).await?;

        // runtime .171 wins over config .170
        let matched = ctx.get_local::<MatchedReservation>().unwrap();
        assert_eq!(matched.0.ip(), Ipv4Addr::new(192, 168, 0, 171));
        Ok(())
    }
}
