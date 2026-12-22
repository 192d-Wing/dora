#![allow(clippy::too_many_arguments)]

use std::{net::Ipv4Addr, str::FromStr, sync::OnceLock, time::Duration};

use base64::{Engine, prelude::BASE64_STANDARD};
use config::{
    v4::{Ddns, NetRange},
    wire::v4::ddns::DdnsServer,
};
use dora_core::tracing;
use dora_core::{
    dhcproto::{
        Name, NameError,
        v4::{
            self, DhcpOption, OptionCode,
            fqdn::{ClientFQDN, FqdnFlags},
        },
    },
    hickory_proto::{dnssec::DnsSecError, rr::TSigner},
    prelude::MsgContext,
    tokio::{self, sync::mpsc},
    tracing::{debug, error, info, warn},
};

pub mod dhcid;
pub mod update;

use crate::dhcid::DhcId;
use crate::update::{UpdateError, Updater};

/// Sends the DNS updates for leases in the background, so that a slow or
/// unreachable DNS server never delays the DHCP reply.
#[derive(Debug, Default)]
pub struct DdnsUpdate {
    /// started on first use, which is inside the runtime
    workers: OnceLock<Vec<mpsc::Sender<Job>>>,
}

/// Updates in flight at once. Updates for one address share a worker, so they
/// reach the DNS server in the order of the leases.
const WORKERS: usize = 8;
/// Updates waiting per worker; beyond that they are dropped.
const QUEUE_LEN: usize = 128;

/// The DNS records to register for a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub domain: Name,
    pub duid: DhcId,
    /// seconds
    pub lease_length: u32,
    /// register the A record, not only the PTR
    pub forward: bool,
    pub reverse: bool,
}

/// DNS records registered earlier, to be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cleanup {
    pub domain: Name,
    pub duid: DhcId,
    pub forward: bool,
}

impl Cleanup {
    /// From the form it is stored in; `None` if that isn't valid.
    pub fn from_parts(name: &str, dhcid_type: u8, dhcid: Vec<u8>, forward: bool) -> Option<Self> {
        Some(Self {
            domain: Name::from_ascii(name).ok()?,
            duid: DhcId::from_parts(dhcid_type, dhcid)?,
            forward,
        })
    }
}

#[derive(Debug)]
struct Job {
    cfg: Ddns,
    leased: Ipv4Addr,
    /// done first
    cleanup: Option<Cleanup>,
    update: Option<Update>,
}

/// Host names clients look up to find infrastructure (proxies, tunnels, mail
/// settings); a DHCP client must not be able to answer for them.
const RESERVED_HOSTS: &[&str] = &["wpad", "isatap", "autodiscover", "autoconfig", "localhost"];

#[derive(thiserror::Error, Debug)]
pub enum DdnsError {
    #[error("client flag config: {0:?}")]
    FlagConfig(FqdnFlags),
    #[error("no update")]
    NoUpdate,
    #[error("send update failed")]
    SendFailed,
    #[error("error manipulating domain name {0:?}")]
    DomainError(#[from] NameError),
    #[error("update failed {0:?}")]
    UpdateError(#[from] crate::update::UpdateError),
    #[error("tsig error {0:?}")]
    TsigError(#[from] TsigError),
    #[error("too many DNS updates are waiting, dropped the one for {0}")]
    QueueFull(Ipv4Addr),
}

pub enum Action<'a> {
    DontUpdateFQDN(ClientFQDN),
    UpdateFQDN((ClientFQDN, bool, bool, &'a Ddns)),
    UpdateHostname((Name, bool, bool, &'a Ddns)),
}

impl DdnsUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hand an update to its worker without waiting for it.
    fn enqueue(&self, job: Job) -> Result<(), DdnsError> {
        let workers = self.workers.get_or_init(|| {
            (0..WORKERS)
                .map(|_| {
                    let (tx, mut rx) = mpsc::channel::<Job>(QUEUE_LEN);
                    tokio::spawn(async move {
                        while let Some(job) = rx.recv().await {
                            if let Err(err) = send_dns(job).await {
                                error!(?err, "error during ddns update");
                            }
                        }
                    });
                    tx
                })
                .collect()
        });
        let leased = job.leased;
        workers[u32::from(leased) as usize % WORKERS]
            .try_send(job)
            .map_err(|_| DdnsError::QueueFull(leased))
    }

    /// Queue the removal of the records in `cleanup`, then the registration of
    /// `update`, for `leased`. Returns before anything is sent.
    pub fn submit(
        &self,
        cfg: &Ddns,
        leased: Ipv4Addr,
        cleanup: Option<Cleanup>,
        update: Option<Update>,
    ) -> Result<(), DdnsError> {
        if cleanup.is_none() && update.is_none() {
            return Ok(());
        }
        self.enqueue(Job {
            cfg: cfg.clone(),
            leased,
            cleanup,
            update,
        })
    }

    /// Add the FQDN option to the response and return the DNS records to
    /// register for the lease with [`DdnsUpdate::submit`], if any.
    pub fn prepare(
        &self,
        ctx: &mut MsgContext<v4::Message>,
        duid: DhcId,
        cfg: Option<&Ddns>,
        server_opts: &NetRange,
        lease_length: Duration,
    ) -> Result<Option<Update>, DdnsError> {
        let Some(cfg) = cfg else {
            debug!("no DDNS config is present. No update performed");
            if let Some(DhcpOption::ClientFQDN(fqdn)) = ctx.msg().opts().get(OptionCode::ClientFQDN)
            {
                let domain = fqdn.domain().clone();
                let resp_flags = FqdnFlags::default().set_e(fqdn.flags().e()).set_n(true);
                ctx.resp_msg_mut().map(|msg| {
                    msg.opts_mut()
                        .insert(DhcpOption::ClientFQDN(ClientFQDN::new(resp_flags, domain)))
                });
            }
            return Ok(None);
        };
        let (domain, forward, reverse) = match self.get_fqdn(ctx, cfg, server_opts)? {
            Action::UpdateFQDN((resp_fqdn, forward, reverse, _)) => {
                let domain = resp_fqdn.domain().clone();
                ctx.resp_msg_mut()
                    .map(|msg| msg.opts_mut().insert(DhcpOption::ClientFQDN(resp_fqdn)));
                (domain, forward, reverse)
            }
            Action::UpdateHostname((domain, forward, reverse, _)) => (domain, forward, reverse),
            Action::DontUpdateFQDN(mut resp_fqdn) => {
                resp_fqdn.set_flags(resp_fqdn.flags().set_n(true));
                ctx.resp_msg_mut()
                    .map(|msg| msg.opts_mut().insert(DhcpOption::ClientFQDN(resp_fqdn)));
                return Ok(None);
            }
        };
        Ok((forward || reverse).then_some(Update {
            domain,
            duid,
            lease_length: lease_length.as_secs() as u32,
            forward,
            reverse,
        }))
    }
    pub fn get_fqdn<'a>(
        &self,
        ctx: &mut MsgContext<v4::Message>,
        cfg: &'a Ddns,
        server_opts: &NetRange,
    ) -> Result<Action<'a>, DdnsError> {
        let req = ctx.msg();
        let fqdn = req.opts().get(OptionCode::ClientFQDN);
        let hostname = req.opts().get(OptionCode::Hostname);
        let network_domain = match server_opts.opts().get(OptionCode::DomainName) {
            Some(DhcpOption::DomainName(domain)) => {
                Some(Name::from_str(&String::from_utf8_lossy(domain))?)
            }
            _ => None,
        };
        // will process fqdn first if available, if not then hostname
        match (fqdn, hostname) {
            (Some(DhcpOption::ClientFQDN(fqdn)), _) => {
                debug!(
                    ?fqdn,
                    ?hostname,
                    "FQDN option received, using it for ddns update. Ignoring any hostname."
                );
                let domain = fqdn.domain();
                let resp_flags = FqdnFlags::default().set_e(fqdn.flags().e());
                // RFC 4702 says the 2 1-byte RCODE flags should be set to 255
                let mut resp_fqdn = ClientFQDN::new(resp_flags, domain.clone());
                if !cfg.enable_updates() {
                    info!("got client FQDN but DDNS updates are disabled. No update performed");
                    return Ok(Action::DontUpdateFQDN(resp_fqdn));
                }
                if domain.is_empty() {
                    error!(?domain, "client FQDN domain was empty. No update performed");
                    return Ok(Action::DontUpdateFQDN(resp_fqdn));
                }
                let Some(domain) = client_fqdn(domain, network_domain.as_ref()) else {
                    warn!(
                        ?domain,
                        "client FQDN is not allowed here. No update performed"
                    );
                    return Ok(Action::DontUpdateFQDN(resp_fqdn));
                };
                resp_fqdn = ClientFQDN::new(resp_flags, domain);
                let Some((resp_flags, forward, reverse)) =
                    handle_flags(fqdn.flags(), cfg, resp_flags)
                else {
                    error!(flags = ?fqdn.flags(), "got impossible client flag combination");
                    return Err(DdnsError::FlagConfig(fqdn.flags()));
                };
                resp_fqdn.set_flags(resp_flags);
                Ok(Action::UpdateFQDN((resp_fqdn, forward, reverse, cfg)))
            }
            (_, Some(DhcpOption::Hostname(hostname))) => {
                debug!(?fqdn, ?hostname, "received hostname but no FQDN option");
                if !cfg.enable_updates() {
                    info!("got hostname but DDNS updates are disabled. No update performed");
                    return Err(DdnsError::NoUpdate);
                }
                let Some(domain) = network_domain else {
                    error!(
                        ?hostname,
                        "got hostname option but no domain name found, no update"
                    );
                    return Err(DdnsError::NoUpdate);
                };
                // got hostname & domain name config from server, combining with opt 15 to create FQDN.
                // usg-dhcproto 0.17 returns these text options as raw bytes.
                let Some(resp_hostname) = client_hostname(hostname, &domain) else {
                    warn!(hostname = ?String::from_utf8_lossy(hostname), "client hostname is not allowed. No update performed");
                    return Err(DdnsError::NoUpdate);
                };
                Ok(Action::UpdateHostname((resp_hostname, true, true, cfg)))
            }
            (_, _) => {
                debug!(
                    ?fqdn,
                    ?hostname,
                    "Neither hostname or FQDN received, no DDNS update"
                );
                Err(DdnsError::NoUpdate)
            }
        }
    }
}

/// Whether a client may register `label` as its host name: letters, digits and
/// hyphens (RFC 1123 §2.1), which rules out wildcards and service labels, and
/// not a [`RESERVED_HOSTS`] name.
fn is_host_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && !label.starts_with(b"-")
        && !label.ends_with(b"-")
        && !RESERVED_HOSTS
            .iter()
            .any(|host| label.eq_ignore_ascii_case(host.as_bytes()))
}

fn same_labels<'a>(
    a: impl ExactSizeIterator<Item = &'a [u8]>,
    b: impl ExactSizeIterator<Item = &'a [u8]>,
) -> bool {
    a.len() == b.len() && a.zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The name to register for a Client FQDN option (RFC 4702), or `None` if the
/// client may not have it. When the network has a domain name (option 15) the
/// client's name must be directly below it, and a bare host name is completed
/// with it; otherwise any well-formed host name goes.
fn client_fqdn(name: &Name, network_domain: Option<&Name>) -> Option<Name> {
    let mut labels = name.iter();
    if !is_host_label(labels.next()?) {
        return None;
    }
    let in_domain = match network_domain {
        // a bare host name, completed below
        Some(_) if labels.len() == 0 => false,
        Some(domain) => {
            if !same_labels(labels, domain.iter()) {
                return None;
            }
            true
        }
        None => {
            if !labels.all(|label| {
                label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
            }) {
                return None;
            }
            true
        }
    };
    let mut full = name.clone();
    if !in_domain {
        full.set_fqdn(false);
        full = full.append_domain(network_domain?).ok()?;
    }
    full.set_fqdn(true);
    Some(full)
}

/// The name to register for a Host Name option (12): one label, which may be
/// qualified with the network's own domain (RFC 2132 §3.14).
fn client_hostname(hostname: &[u8], domain: &Name) -> Option<Name> {
    let hostname = std::str::from_utf8(hostname).ok()?.trim_end_matches('\0');
    // refuse escapes before parsing, where they could merge or split labels
    if hostname.contains('\\') {
        return None;
    }
    client_fqdn(&Name::from_str(hostname).ok()?, Some(domain))
}

#[tracing::instrument(skip_all, fields(leased_ip = %job.leased))]
async fn send_dns(job: Job) -> Result<(), DdnsError> {
    let Job {
        cfg,
        leased,
        cleanup,
        update,
    } = job;
    if let Some(Cleanup {
        domain,
        duid,
        forward,
    }) = cleanup
    {
        debug!(%domain, "removing DNS records of the previous lease");
        // the new records are registered even if this fails
        if let Err(err) = remove(&cfg, &duid, leased, Some(domain), forward).await {
            error!(?err, "failed to remove DNS records");
        }
    }
    if let Some(update) = update {
        debug!(domain = %update.domain, duid = ?update.duid, "updating DNS");
        register(&cfg, leased, update).await?;
    }
    Ok(())
}

fn updater_tsig(srv: &DdnsServer, cfg: &Ddns) -> Result<Option<TSigner>, DdnsError> {
    if srv.key.is_none() {
        warn!(zone = %srv.name, "no signing key configured for zone");
    }
    Ok(srv.key.as_ref().map(|key| tsigner(key, cfg)).transpose()?)
}

/// Register the forward record and then the reverse one. If the DNS server
/// refuses the forward record (the name belongs to someone else), the reverse is
/// not sent: it would claim that name for the address all the same. No usable
/// answer is not a refusal, some servers' answers lack the zone section.
async fn register(cfg: &Ddns, leased: Ipv4Addr, update: Update) -> Result<(), DdnsError> {
    let Update {
        domain,
        duid,
        lease_length,
        forward,
        reverse,
    } = update;
    let mut forwarded = Ok(());
    if forward && let Some(srv) = cfg.match_longest_forward(&domain) {
        // todo: likely re-creating the same client for each update
        // should cache this in parent type
        forwarded = Updater::new(srv.ip, updater_tsig(srv, cfg)?)
            .await?
            .forward(
                srv.name.clone(),
                domain.clone(),
                duid.clone(),
                leased,
                lease_length,
            )
            .await;
        if !matches!(forwarded, Ok(()) | Err(UpdateError::Net(_))) {
            return Ok(forwarded?);
        }
    }
    if reverse && let Some(srv) = cfg.match_longest_reverse(&arpa_name(leased)) {
        Updater::new(srv.ip, updater_tsig(srv, cfg)?)
            .await?
            .reverse(srv.name.clone(), domain, duid, leased, lease_length)
            .await?;
    }
    Ok(forwarded?)
}

/// Remove the records of an ended lease; the forward one needs the name. Tries
/// both even if one fails.
async fn remove(
    cfg: &Ddns,
    duid: &DhcId,
    leased: Ipv4Addr,
    domain: Option<Name>,
    forward: bool,
) -> Result<(), DdnsError> {
    let mut forwarded = Ok(());
    if forward
        && let Some(domain) = &domain
        && let Some(srv) = cfg.match_longest_forward(domain)
    {
        forwarded = Updater::new(srv.ip, updater_tsig(srv, cfg)?)
            .await?
            .forward_cleanup(srv.name.clone(), domain.clone(), duid.clone(), leased)
            .await;
    }
    if let Some(srv) = cfg.match_longest_reverse(&arpa_name(leased)) {
        Updater::new(srv.ip, updater_tsig(srv, cfg)?)
            .await?
            .reverse_cleanup(srv.name.clone(), leased, domain)
            .await?;
    }
    Ok(forwarded?)
}

fn arpa_name(ip: Ipv4Addr) -> Name {
    Name::from_str(&crate::update::reverse_ip(ip))
        .expect("reverse_ip always yields a valid in-addr.arpa name")
}

/// Remove the records of a lease ended through the management API. Best-effort,
/// like [`apply`].
pub async fn clean_up(cfg: &Ddns, leased: Ipv4Addr, cleanup: Cleanup) -> Result<(), DdnsError> {
    let Cleanup {
        domain,
        duid,
        forward,
    } = cleanup;
    remove(cfg, &duid, leased, Some(domain), forward).await
}

/// Perform a DDNS update (add) or cleanup (remove) for a lease *outside* the DHCP
/// request path — used by the management API's `trigger-ddns-update` action and
/// the `ddns_cleanup` option of `release-lease`. Attempts the forward and reverse
/// zones per the configured servers (TSIG-signed when a key is set). Best-effort:
/// the caller decides whether a DNS/network error fails the action.
///
/// Forward is applied before reverse; if the forward zone commits and the reverse
/// zone then errors, the forward change persists and the call returns `Err`
/// (inherent to updating two independent DNS servers).
pub async fn apply(
    cfg: &Ddns,
    id: DhcId,
    leased: Ipv4Addr,
    lease_length: Duration,
    domain: Option<Name>,
    cleanup: bool,
) -> Result<(), DdnsError> {
    if cleanup {
        return remove(cfg, &id, leased, domain, true).await;
    }
    let domain = domain.ok_or(DdnsError::NoUpdate)?;
    register(
        cfg,
        leased,
        Update {
            domain,
            duid: id,
            lease_length: lease_length.as_secs() as u32,
            forward: true,
            reverse: true,
        },
    )
    .await
}

#[derive(thiserror::Error, Debug)]
pub enum TsigError {
    #[error("key not found {key_name:?}")]
    KeyNotFound { key_name: String },
    #[error("key not base64 {0:?}")]
    KeyNotBase64(#[from] base64::DecodeError),
    #[error("failed to create TSigner {0:?}")]
    TSignerFailed(#[from] DnsSecError),
    #[error("invalid tsig key name {key_name:?}: {source:?}")]
    InvalidKeyName { key_name: String, source: NameError },
}

pub fn tsigner(key_name: &str, config: &Ddns) -> Result<TSigner, TsigError> {
    // get the key data from the tsig hashmap
    let Some(key) = config.key(key_name) else {
        return Err(TsigError::KeyNotFound {
            key_name: key_name.to_owned(),
        });
    };
    let key_bin = BASE64_STANDARD
        .decode(key.data.as_bytes())
        .map_err(TsigError::KeyNotBase64)?;

    // the key name must be a valid DNS name; surface a proper error rather than
    // panicking on a misconfigured key name
    let signer_name = Name::from_ascii(key_name).map_err(|source| TsigError::InvalidKeyName {
        key_name: key_name.to_owned(),
        source,
    })?;

    // create new tsigner
    let signer = TSigner::new(
        key_bin,
        key.algorithm.clone(),
        signer_name,
        // ??
        300,
    )
    .map_err(TsigError::TSignerFailed)?;
    Ok(signer)
}

fn handle_flags(
    client_flags: FqdnFlags,
    cfg: &Ddns,
    server_flags: FqdnFlags,
) -> Option<(FqdnFlags, bool, bool)> {
    let n = client_flags.n();
    let s = client_flags.s();
    // Per RFC 4702 & 4704, the client N and S flags allow the client to
    // request one of three options:
    //
    //  N flag  S flag   Option
    // ------------------------------------------------------------------
    //    0       0      client wants to do forward updates (section 3.2)
    //    0       1      client wants server to do forward updates (section 3.3)
    //    1       0      client wants no one to do updates (section 3.4)
    //    1       1      invalid combination
    // (Note section numbers cited are for 4702, for 4704 see 5.1, 5.2, and 5.3)

    let flags = match (n, s) {
        (false, false) => {
            Some(if !cfg.enable_updates() {
                debug!(
                    "got client FQDN but DDNS config set to allow client update. No update performed"
                );
                server_flags.set_s(false).set_n(true)
            } else {
                // override client updates
                server_flags
                    .set_s(cfg.override_client_updates())
                    .set_n(false)
            })
        }
        (false, true) => Some(
            server_flags
                .set_s(cfg.enable_updates())
                .set_n(!cfg.enable_updates()),
        ),
        (true, false) => {
            let s = cfg.enable_updates() && cfg.override_no_updates();
            if s {
                debug!("DDNS updates enabled and overriding FQDN No update flag");
            }
            Some(server_flags.set_s(s).set_n(!s))
        }
        // invalid combination S/N can't both be true
        (true, true) => None,
    };
    let forward = flags?.s();
    let reverse = !flags?.n();
    // set the override flag if server S is different from client
    Some((flags?.set_o(flags?.s() != s), forward, reverse))
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, net::SocketAddr};

    use config::wire::v4::ddns;
    use dora_core::{
        hickory_proto::{self, op},
        tokio::net::UdpSocket,
    };

    use super::*;

    fn harness(
        cli: FqdnFlags,
        (enable, override_client, override_no_update): (bool, bool, bool),
        expected_server: FqdnFlags,
        expected_forward: bool,
        expected_reverse: bool,
    ) {
        let cfg = Ddns {
            enable_updates: enable,
            override_client_updates: override_client,
            override_no_updates: override_no_update,
            ..Default::default()
        };
        let server = FqdnFlags::default();
        let (server, forward, reverse) = handle_flags(cli, &cfg, server).unwrap();
        assert_eq!(server, expected_server);
        assert_eq!(forward, expected_forward, "forward");
        assert_eq!(reverse, expected_reverse, "reverse");
    }
    // N 0 S 0
    #[test]
    fn test_flags_first_case() {
        // test the client wants to do forward updates
        harness(
            FqdnFlags::default(),
            (false, false, false),
            FqdnFlags::default().set_s(false).set_n(true),
            false,
            false,
        );
        harness(
            FqdnFlags::default(),
            (true, false, false),
            FqdnFlags::default(),
            false,
            true,
        );
        // override
        harness(
            FqdnFlags::default(),
            (true, true, false),
            FqdnFlags::default().set_s(true).set_n(false).set_o(true),
            true,
            true,
        );
        harness(
            FqdnFlags::default(),
            (true, false, true),
            FqdnFlags::default(),
            false,
            true,
        );
    }
    // N 0 S 1
    #[test]
    fn test_flags_snd_case() {
        // test the client wants server to do updates
        harness(
            FqdnFlags::default().set_s(true),
            (false, false, false),
            FqdnFlags::default().set_s(false).set_n(true).set_o(true),
            false,
            false,
        );
        harness(
            FqdnFlags::default().set_s(true),
            (true, false, false),
            FqdnFlags::default().set_s(true).set_n(false),
            true,
            true,
        );
        // causes no change
        harness(
            FqdnFlags::default().set_s(true),
            (true, true, true), // if override is enabled
            FqdnFlags::default().set_s(true).set_n(false),
            true,
            true,
        );
    }
    // N 1 S 0
    #[test]
    fn test_flags_third_case() {
        // test the client wants nobody to update
        harness(
            FqdnFlags::default().set_n(true),
            (false, false, false),
            FqdnFlags::default().set_s(false).set_n(true),
            false,
            false,
        );
        // override no update
        harness(
            FqdnFlags::default().set_n(true),
            (true, false, true),
            FqdnFlags::default().set_s(true).set_n(false).set_o(true),
            true,
            true,
        );
        // other options have no effect
        harness(
            FqdnFlags::default().set_n(true),
            (true, true, true),
            FqdnFlags::default().set_s(true).set_n(false).set_o(true),
            true,
            true,
        );
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_ddns_send() {
        let (server_addr, mut updates) = recording_server(op::ResponseCode::NoError).await;

        let key_name = "test.key.";
        // This is a 32-byte secret key.
        let key_bytes = b"secretkeythatislongenoughfor256";
        // The configuration requires the key to be Base64 encoded.
        let key_data = BASE64_STANDARD.encode(key_bytes);

        let mut tsig_keys = HashMap::new();
        tsig_keys.insert(
            key_name.to_string(),
            ddns::TsigKey {
                algorithm: ddns::Algorithm::HmacSha256.into(),
                data: key_data,
            },
        );

        let fwd_zone = Name::from_str("example.com.").unwrap();
        let rev_zone = Name::from_str("1.168.192.in-addr.arpa.").unwrap();

        let ddns_config = Ddns {
            enable_updates: true,
            forward: vec![DdnsServer {
                name: fwd_zone.clone(),
                key: Some(key_name.to_string()),
                ip: server_addr,
            }],
            reverse: vec![DdnsServer {
                name: rev_zone.clone(),
                key: Some(key_name.to_string()),
                ip: server_addr,
            }],
            tsig_keys,
            ..Default::default()
        };

        let duid = DhcId::duid(b"test-duid");
        let leased_ip = Ipv4Addr::new(192, 168, 1, 10);
        let lease_length = 3600;
        let domain = Name::from_str("myhost.example.com.").unwrap();

        let result = send_dns(Job {
            cfg: ddns_config,
            leased: leased_ip,
            cleanup: None,
            update: Some(Update {
                domain,
                duid,
                lease_length,
                forward: true,
                reverse: true,
            }),
        })
        .await;

        // the answers aren't signed, so they don't count
        assert!(matches!(
            result,
            Err(DdnsError::UpdateError(UpdateError::Net(_)))
        ));
        // but both updates were sent, and signed
        for _ in ["forward", "reverse"] {
            let update = updates.try_recv().unwrap();
            assert!(update.signature.is_some(), "{update:?}");
        }
    }

    /// A DNS server that answers every update with `code` and passes it on.
    async fn recording_server(
        code: op::ResponseCode,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<op::Message>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            while let Ok((len, src)) = socket.recv_from(&mut buf).await {
                let request = op::Message::from_vec(&buf[..len]).unwrap();
                let mut response = op::Message::new(
                    request.metadata.id,
                    op::MessageType::Response,
                    op::OpCode::Update,
                );
                response.metadata.response_code = code;
                response.queries = request.queries.clone();
                socket
                    .send_to(&response.to_vec().unwrap(), src)
                    .await
                    .unwrap();
                if tx.send(request).is_err() {
                    break;
                }
            }
        });
        (addr, rx)
    }

    fn zones(forward: SocketAddr, reverse: SocketAddr) -> Ddns {
        let server = |name: &str, ip| DdnsServer {
            name: Name::from_str(name).unwrap(),
            key: None,
            ip,
        };
        Ddns {
            forward: vec![server("example.com.", forward)],
            reverse: vec![server("1.168.192.in-addr.arpa.", reverse)],
            ..Default::default()
        }
    }

    fn update_for(name: &str) -> Update {
        Update {
            domain: Name::from_str(name).unwrap(),
            duid: DhcId::client_id(b"id"),
            lease_length: 3600,
            forward: true,
            reverse: true,
        }
    }

    /// A name the DNS server refuses must not get a PTR either.
    #[tokio::test]
    async fn no_reverse_record_for_a_refused_name() {
        let leased = Ipv4Addr::new(192, 168, 1, 10);
        for (code, reverse_sent) in [
            (op::ResponseCode::Refused, false),
            (op::ResponseCode::NoError, true),
        ] {
            let (fwd, mut fwd_rx) = recording_server(code).await;
            let (rev, mut rev_rx) = recording_server(op::ResponseCode::NoError).await;
            let sent = send_dns(Job {
                cfg: zones(fwd, rev),
                leased,
                cleanup: None,
                update: Some(update_for("pc1.example.com.")),
            })
            .await;
            assert_eq!(sent.is_ok(), reverse_sent);
            assert!(fwd_rx.try_recv().is_ok());
            assert_eq!(rev_rx.try_recv().is_ok(), reverse_sent);
        }
    }

    /// The previous client's records go before the new ones are registered.
    #[tokio::test]
    async fn previous_records_are_removed_first() {
        use hickory_proto::{
            op::UpdateMessage,
            rr::{DNSClass, RecordType},
        };
        let leased = Ipv4Addr::new(192, 168, 1, 10);
        let (dns, mut rx) = recording_server(op::ResponseCode::NoError).await;
        let old = Name::from_str("old.example.com.").unwrap();
        send_dns(Job {
            cfg: zones(dns, dns),
            leased,
            cleanup: Some(Cleanup {
                domain: old.clone(),
                duid: DhcId::chaddr([1, 2, 3, 4, 5, 6]),
                forward: true,
            }),
            update: Some(update_for("new.example.com.")),
        })
        .await
        .unwrap();
        let mut next = || rx.try_recv().unwrap();

        let address = next();
        assert_eq!(address.updates()[0].name, old);
        assert_eq!(address.updates()[0].record_type(), RecordType::A);
        assert_eq!(address.updates()[0].dns_class, DNSClass::NONE);
        // the DHCID only goes when no address is left
        let dhcid = next();
        assert_eq!(dhcid.prerequisites().len(), 3);
        assert_eq!(dhcid.updates()[0].record_type(), RecordType::Unknown(49));
        let ptr = next();
        assert_eq!(ptr.prerequisites()[0].record_type(), RecordType::PTR);

        assert_eq!(
            next().updates()[0].name,
            Name::from_str("new.example.com.").unwrap()
        );
        let reverse = next();
        assert_eq!(reverse.updates()[0].dns_class, DNSClass::ANY);
        assert!(rx.try_recv().is_err());
    }

    /// A DNS server that never answers costs the DHCP path nothing, and the
    /// backlog is bounded.
    #[tokio::test]
    async fn unresponsive_dns_server_does_not_block() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let updater = DdnsUpdate::new();
        let job = || Job {
            cfg: Ddns {
                forward: vec![DdnsServer {
                    name: Name::from_str("example.com.").unwrap(),
                    key: None,
                    ip: silent.local_addr().unwrap(),
                }],
                ..Default::default()
            },
            leased: Ipv4Addr::new(192, 168, 1, 10),
            cleanup: None,
            update: Some(Update {
                domain: Name::from_str("myhost.example.com.").unwrap(),
                duid: DhcId::duid(b"test-duid"),
                lease_length: 3600,
                forward: true,
                reverse: false,
            }),
        };
        let start = std::time::Instant::now();
        for _ in 0..QUEUE_LEN {
            updater.enqueue(job()).unwrap();
        }
        assert!(matches!(
            updater.enqueue(job()),
            Err(DdnsError::QueueFull(_))
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
        // and the update is still sent
        let mut buf = [0; 512];
        tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn client_names_are_restricted() {
        let name = |s: &str| Name::from_str(s).unwrap();
        let domain = name("corp.example.com.");
        let fqdn = |s: &str| client_fqdn(&name(s), Some(&domain));

        assert_eq!(
            fqdn("pc-1.corp.example.com."),
            Some(name("pc-1.corp.example.com."))
        );
        assert_eq!(
            fqdn("PC1.Corp.Example.COM."),
            Some(name("pc1.corp.example.com."))
        );
        // a bare name is completed
        assert_eq!(fqdn("pc1"), Some(name("pc1.corp.example.com.")));
        for bad in [
            "*.corp.example.com.",
            "wpad.corp.example.com.",
            "WPAD",
            "isatap",
            "_ldap.corp.example.com.",
            "pc1.hr.example.com.",
            "pc1.sub.corp.example.com.",
            "corp.example.com.",
            "pc1.example.com.",
            ".",
        ] {
            assert_eq!(fqdn(bad), None, "{bad}");
        }
        // without a network domain the zone can't be checked, the host still is
        assert!(client_fqdn(&name("pc1.any.example.com."), None).is_some());
        assert!(client_fqdn(&name("*.any.example.com."), None).is_none());
        assert!(client_fqdn(&name("pc1.*.example.com."), None).is_none());

        let host = |s: &str| client_hostname(s.as_bytes(), &domain);
        assert_eq!(host("pc1"), Some(name("pc1.corp.example.com.")));
        assert_eq!(
            host("pc1.corp.example.com"),
            Some(name("pc1.corp.example.com."))
        );
        for bad in [
            "",
            "*",
            "wpad",
            "a.b",
            "pc1\\",
            "a\\.b",
            "pc 1",
            "pc1.other.com",
        ] {
            assert_eq!(host(bad), None, "{bad:?}");
        }
    }
}
