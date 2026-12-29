use std::fmt::Write;

use dora_core::{
    async_trait, chrono,
    dhcproto::{v4, v6},
    handler::PostResponse,
    server::context::MsgContext,
};
use leases::ExpiresAt;
use message_type::MatchedClasses;
use tracing::info;

pub struct ForensicLog;

fn format_mac(chaddr: &[u8]) -> String {
    let mut s = String::with_capacity(chaddr.len() * 3);
    for (i, b) in chaddr.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The hardware address, or what is wrong with it: a message dropped for its
/// `hlen` is logged too, and `Message::chaddr` panics on it.
fn chaddr(msg: &v4::Message) -> String {
    let hlen = msg.hlen();
    if hlen > 16 {
        format!("invalid (hlen {hlen})")
    } else {
        format_mac(msg.chaddr())
    }
}

fn format_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The network a message was assigned to, what that was chosen by, and the network
/// in option 118 if the sender may not use it. Each is empty if there is none.
fn subnet_fields(ctx: &MsgContext<v4::Message>) -> (String, &'static str, String) {
    let Ok(selected) = ctx.selected_subnet() else {
        return Default::default();
    };
    let ignored = selected.ignored_selection.map(|ip| ip.to_string());
    (
        selected.addr.to_string(),
        selected.source.as_str(),
        ignored.unwrap_or_default(),
    )
}

/// Type, address and lease time of the response. There may be none, for RELEASE,
/// DECLINE and dropped messages.
fn response_fields(resp: Option<&v4::Message>) -> (String, String, u32) {
    let Some(resp) = resp else {
        return (String::from("none"), String::new(), 0);
    };
    let resp_type = resp.opts().msg_type().map(|t| format!("{t:?}"));
    let lease = match resp.opts().get(v4::OptionCode::AddressLeaseTime) {
        Some(v4::DhcpOption::AddressLeaseTime(t)) => *t,
        _ => 0,
    };
    (
        resp_type.unwrap_or_default(),
        resp.yiaddr().to_string(),
        lease,
    )
}

/// When the lease in the response ends. A lease that the client wasn't told about,
/// because the response could not be sent, is not logged.
fn expires_at(ctx: &MsgContext<v4::Message>) -> Option<&ExpiresAt> {
    ctx.resp_msg().and_then(|_| ctx.get_local::<ExpiresAt>())
}

#[async_trait]
impl PostResponse<v4::Message> for ForensicLog {
    async fn handle(&self, ctx: MsgContext<v4::Message>) {
        let timestamp = ctx.time().to_rfc3339();
        let msg_id = ctx.id();

        let req_type = ctx
            .msg()
            .opts()
            .msg_type()
            .map(|t| format!("{t:?}"))
            .unwrap_or_default();

        let chaddr = chaddr(ctx.msg());

        let client_id = ctx
            .msg()
            .opts()
            .get(v4::OptionCode::ClientIdentifier)
            .map(|opt| {
                if let v4::DhcpOption::ClientIdentifier(id) = opt {
                    format_hex(id)
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();

        let hostname = ctx
            .msg()
            .opts()
            .get(v4::OptionCode::Hostname)
            .map(|opt| {
                if let v4::DhcpOption::Hostname(h) = opt {
                    String::from_utf8_lossy(h).into_owned()
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();

        let giaddr = ctx.msg().giaddr();

        let relay_agent_info = ctx
            .msg()
            .opts()
            .get(v4::OptionCode::RelayAgentInformation)
            .map(|opt| format!("{opt:?}"))
            .unwrap_or_default();

        let (subnet, subnet_source, ignored_subnet_selection) = subnet_fields(&ctx);
        let src_addr = ctx.src_addr().to_string();
        let dst_addr = ctx.dst_addr().map(|a| a.to_string()).unwrap_or_default();
        let interface = ctx.interface().map(|i| i.to_string()).unwrap_or_default();

        let matched_classes = ctx
            .get_local::<MatchedClasses>()
            .map(|mc| mc.0.join(","))
            .unwrap_or_default();

        let expires_at = expires_at(&ctx)
            .map(|e| {
                let dt: chrono::DateTime<chrono::Utc> = e.0.into();
                dt.to_rfc3339()
            })
            .unwrap_or_default();

        let (resp_type, assigned_ip, lease_duration_secs) = response_fields(ctx.resp_msg());

        info!(
            target: "forensic_log",
            %timestamp,
            msg_id,
            req_type,
            resp_type,
            chaddr,
            client_id,
            assigned_ip,
            lease_duration_secs,
            expires_at,
            %giaddr,
            relay_agent_info,
            hostname,
            subnet,
            subnet_source,
            ignored_subnet_selection,
            src_addr,
            dst_addr,
            interface,
            matched_classes,
        );
    }
}

#[async_trait]
impl PostResponse<v6::Message> for ForensicLog {
    async fn handle(&self, ctx: MsgContext<v6::Message>) {
        use v6::{DhcpOption, OptionCode};

        let timestamp = ctx.time().to_rfc3339();
        let msg_id = ctx.id();
        let req_type = format!("{:?}", ctx.msg().msg_type());

        let duid = ctx
            .msg()
            .opts()
            .get(OptionCode::ClientId)
            .map(|opt| {
                if let DhcpOption::ClientId(bytes) = opt {
                    format_hex(bytes)
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();

        let relay_link_addr = ctx
            .relay()
            .and_then(|chain| chain.0.last())
            .map(|hop| hop.link_addr.to_string())
            .unwrap_or_default();

        let src_addr = ctx.src_addr().to_string();
        let dst_addr = ctx.dst_addr().map(|a| a.to_string()).unwrap_or_default();
        let interface = ctx.interface().map(|i| i.to_string()).unwrap_or_default();

        let matched_classes = ctx
            .get_local::<MatchedClasses>()
            .map(|mc| mc.0.join(","))
            .unwrap_or_default();

        // Extract response fields
        let (resp_type, assigned_addrs, assigned_prefixes) = match ctx.resp_msg() {
            Some(resp) => {
                let rt = format!("{:?}", resp.msg_type());

                let mut addrs = Vec::new();
                if let Some(iana_opts) = resp.opts().get_all(OptionCode::IANA) {
                    for opt in iana_opts {
                        if let DhcpOption::IANA(iana) = opt
                            && let Some(ia_addrs) = iana.opts.get_all(OptionCode::IAAddr)
                        {
                            for addr_opt in ia_addrs {
                                if let DhcpOption::IAAddr(ia_addr) = addr_opt {
                                    addrs.push(format!(
                                        "{}(iaid={},preferred={},valid={})",
                                        ia_addr.addr,
                                        iana.id,
                                        ia_addr.preferred_life,
                                        ia_addr.valid_life,
                                    ));
                                }
                            }
                        }
                    }
                }

                let mut prefixes = Vec::new();
                if let Some(iapd_opts) = resp.opts().get_all(OptionCode::IAPD) {
                    for opt in iapd_opts {
                        if let DhcpOption::IAPD(iapd) = opt
                            && let Some(ia_pfxs) = iapd.opts.get_all(OptionCode::IAPrefix)
                        {
                            for pfx_opt in ia_pfxs {
                                if let DhcpOption::IAPrefix(ia_prefix) = pfx_opt {
                                    prefixes.push(format!(
                                        "{}/{}(iaid={},preferred={},valid={})",
                                        ia_prefix.prefix_ip,
                                        ia_prefix.prefix_len,
                                        iapd.id,
                                        ia_prefix.preferred_lifetime,
                                        ia_prefix.valid_lifetime,
                                    ));
                                }
                            }
                        }
                    }
                }

                (rt, addrs.join(";"), prefixes.join(";"))
            }
            None => (String::from("none"), String::new(), String::new()),
        };

        info!(
            target: "forensic_log",
            %timestamp,
            msg_id,
            req_type,
            resp_type,
            duid,
            assigned_addrs,
            assigned_prefixes,
            relay_link_addr,
            src_addr,
            dst_addr,
            interface,
            matched_classes,
        );
    }
}

#[cfg(test)]
mod tests {
    use dora_core::{
        dhcproto::{Decodable, Encodable},
        pnet::ipnetwork::Ipv4Network,
    };
    use message_type::util::blank_ctx;

    use super::*;

    /// The log says what the network was chosen by, and which one was asked for with
    /// option 118 if that didn't count.
    #[test]
    fn source_of_the_network_is_logged() {
        let addr = "192.0.2.1".parse().unwrap();
        let mut ctx = blank_ctx((addr, 67).into(), addr, addr, v4::MessageType::Discover).unwrap();
        let fields = |addr: &str, source, ignored: &str| (addr.into(), source, ignored.into());
        assert_eq!(subnet_fields(&ctx), fields("192.0.2.1", "giaddr", ""));

        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::SubnetSelection([198, 51, 100, 0].into()));
        // of a message that was dropped before a network was chosen as well
        let ignored = fields("192.0.2.1", "giaddr", "198.51.100.0");
        assert_eq!(subnet_fields(&ctx), ignored);
        ctx.select_subnet(false).unwrap();
        assert_eq!(subnet_fields(&ctx), ignored);
        ctx.select_subnet(true).unwrap();
        let used = fields("198.51.100.0", "subnet_selection", "");
        assert_eq!(subnet_fields(&ctx), used);

        // not relayed
        let none = [0, 0, 0, 0].into();
        let mut ctx = blank_ctx((addr, 67).into(), addr, none, v4::MessageType::Discover).unwrap();
        assert_eq!(subnet_fields(&ctx), fields("", "", ""));
        ctx.set_interface("192.0.2.1/24".parse::<Ipv4Network>().unwrap());
        assert_eq!(subnet_fields(&ctx), fields("192.0.2.1", "interface", ""));
    }

    #[test]
    fn response_is_logged() {
        assert_eq!(response_fields(None), ("none".into(), String::new(), 0));
        let mut resp = v4::Message::default();
        assert_eq!(
            response_fields(Some(&resp)),
            (String::new(), "0.0.0.0".into(), 0)
        );
        resp.set_yiaddr([192, 0, 2, 50]);
        let opts = resp.opts_mut();
        opts.insert(v4::DhcpOption::MessageType(v4::MessageType::Ack));
        opts.insert(v4::DhcpOption::AddressLeaseTime(3600));
        assert_eq!(
            response_fields(Some(&resp)),
            (
                format!("{:?}", v4::MessageType::Ack),
                "192.0.2.50".into(),
                3600
            )
        );
    }

    /// A message with a longer `hlen` than the field is dropped, which is logged.
    #[test]
    fn invalid_hlen_is_logged() {
        let mut msg = v4::Message::default();
        msg.set_chaddr(&[1, 2, 3, 4, 5, 6]);
        assert_eq!(chaddr(&msg), format_mac(&[1, 2, 3, 4, 5, 6]));

        let mut bytes = msg.to_vec().unwrap();
        bytes[2] = 255; // hlen
        let msg = v4::Message::decode(&mut v4::Decoder::new(&bytes)).unwrap();
        assert_eq!(chaddr(&msg), "invalid (hlen 255)");
    }

    /// A lease is logged only with the response that tells the client about it.
    #[test]
    fn lease_without_a_response_is_not_logged() {
        let addr = "192.0.2.1".parse().unwrap();
        let msg_type = v4::MessageType::Request;
        let mut ctx =
            message_type::util::blank_ctx((addr, 67).into(), addr, addr, msg_type).unwrap();
        ctx.set_local(ExpiresAt(std::time::SystemTime::UNIX_EPOCH));
        ctx.set_resp_msg(v4::Message::default());
        assert!(expires_at(&ctx).is_some());
        ctx.resp_msg_take();
        assert!(expires_at(&ctx).is_none());
    }
}
