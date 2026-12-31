//! # Server
//!
//! Contains the main server code which handles reading from TCP/UDP and driving
//! the handlers/plugins to completion
use anyhow::{Context, Result};
use dhcproto::{Decodable, Encodable, Encoder, error::EncodeResult, v4, v6};
use nix::sys::socket::setsockopt;
use pnet::datalink::NetworkInterface;
use tokio::{sync::mpsc, time};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, instrument, trace, warn};
use unix_udp_sock::{Source, Transmit, UdpSocket};

use std::{
    any::{Any, TypeId},
    fmt,
    future::Future,
    io,
    marker::Send,
    net::SocketAddr,
    os::unix::prelude::{FromRawFd, IntoRawFd},
    sync::Arc,
    time::{Duration, Instant},
};

mod codec_compat;
pub mod context;
mod failure;
pub mod ioctl;
mod link;
pub mod msg;
pub mod relay;
mod send;
pub mod state;
pub mod typemap;
pub(crate) mod udp;

use crate::{
    config::cli::{ALL_DHCP_RELAY_AGENTS_AND_SERVERS, ALL_DHCP_SERVERS, Config},
    handler::*,
    metrics,
    server::{
        context::MsgContext,
        failure::{Failure, FailureLog},
        link::{MtuDiscover, MtuDiscoverV6, MtuV6},
        msg::SerialMsg,
        udp::UdpStream,
    },
};
use topo_sort::DependencyTree;

/// Handy type alias for different `handle` traits
pub(crate) type PluginFn<T> = Arc<dyn Plugin<T>>;
pub(crate) type PostResponseFn<T> = Arc<dyn PostResponse<T>>;

/// Holds list of plugin handler methods, can be initialized with some `State` which will be
/// passed through to handlers via [`MsgContext`].
///
/// [`MsgContext`]: crate::server::context::MsgContext
pub struct Server<T> {
    /// all the plugins the server will use expressed as a dependency tree
    plugins: DependencyTree<TypeId, PluginFn<T>>,
    /// there can only be one post response plugin as it consumes `MsgContext<T>`
    postresponse: Option<PostResponseFn<T>>,
    /// additional application state
    state: State,
    /// server config
    config: Config,
    interfaces: Vec<NetworkInterface>,
}

impl<T> fmt::Debug for Server<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("state", &self.state)
            .field("config", &self.config)
            .finish()
    }
}

impl<T> Server<T>
where
    T: Encodable + Decodable + Send + Sync + 'static,
{
    /// Make a new instance of dora
    pub fn new(config: Config, interfaces: Vec<NetworkInterface>) -> Result<Server<T>> {
        let state = State::new(config.max_live_msgs);

        Ok(Server {
            plugins: DependencyTree::new(),
            postresponse: None,
            state,
            config,
            interfaces,
        })
    }
    /// Add plugin to the preresolve list of handlers
    pub fn plugin<P, U>(&mut self, plugin: U) -> &mut Self
    where
        U: Into<Arc<P>>,
        P: Plugin<T>,
    {
        self.plugin_order(plugin, &[])
    }

    /// Add plugin to the preresolve list of handlers, specifying dependencies
    pub fn plugin_order<P, U>(&mut self, plugin: U, dependencies: &[TypeId]) -> &mut Self
    where
        U: Into<Arc<P>>,
        P: Plugin<T>,
    {
        let plugin = plugin.into();
        let id = <P as Any>::type_id(&plugin);
        self.plugins.add(id, plugin, dependencies.as_ref());
        self
    }

    /// Add plugin to the postresponse list of handlers
    pub fn postresponse<P, U>(&mut self, plugin: U) -> &mut Self
    where
        U: Into<Arc<P>>,
        P: PostResponse<T>,
    {
        if self.postresponse.is_some() {
            warn!("Replacing postresponse plugin. There can only be one.");
        }
        self.postresponse.replace(plugin.into());
        self
    }

    /// consume `Server<T>` and return `Service<T>` which has the
    /// dependencies topologically sorted and in a list, shutdown handlers, etc
    fn into_service(self) -> Result<Service<T>> {
        let (shutdown_complete_tx, shutdown_complete_rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        Ok(Service {
            plugins: Arc::new(ServiceInner {
                plugins: self.plugins.topological_sort()?,
                postresponse: self.postresponse,
                config: self.config,
                interfaces: self.interfaces,
                failures: FailureLog::default(),
            }),
            state: Arc::new(self.state),
            cancel,
            shutdown_complete_tx,
            shutdown_complete_rx,
        })
    }
}

impl<T> ServiceInner<T>
where
    T: Encodable + Decodable + Send + Sync + 'static + fmt::Debug,
{
    /// Run the plugins, for at most the configured timeout. Returns whether
    /// `MsgContext::resp_msg` is to be sent to the client.
    async fn run_handlers(&self, ctx: &mut MsgContext<T>) -> Result<bool, Failure> {
        let limit = self.config.timeout();
        let plugins = async {
            for handler in &*self.plugins {
                match handler.handle(ctx).await? {
                    Action::Respond => return Ok(true),
                    Action::NoResponse => return Ok(false),
                    Action::Continue => {}
                }
            }
            Ok(true)
        };
        match time::timeout(limit, plugins).await {
            Ok(res) => res.map_err(Failure::Handler),
            Err(_) => Err(Failure::Timeout(limit)),
        }
    }

    async fn run_post_response_handler(&self, mut ctx: MsgContext<T>) {
        ctx.mark_as_not_live();
        if let Some(ref handler) = self.postresponse {
            handler.handle(ctx).await;
        }
    }
}

/// Service is the type that actually does all the work, it listens
/// to the UDP socket, decodes dhcp message, spawns tasks, and waits
/// for a shutdown signal
pub(crate) struct Service<T> {
    pub(crate) shutdown_complete_tx: mpsc::Sender<()>,
    pub(crate) shutdown_complete_rx: mpsc::Receiver<()>,
    pub(crate) cancel: CancellationToken,
    pub(crate) plugins: Arc<ServiceInner<T>>,
    /// reference to server state
    pub(crate) state: Arc<State>,
}

pub(crate) struct ServiceInner<T> {
    /// our list of plugins to execute
    plugins: Vec<PluginFn<T>>,
    /// the postresponse plugin
    postresponse: Option<PostResponseFn<T>>,
    /// reference to server config
    config: Config,
    interfaces: Vec<NetworkInterface>,
    /// logs requests that failed
    failures: FailureLog,
}

impl<T> fmt::Debug for Service<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Service").finish()
    }
}

/// Abstraction for running handler chains
struct RunTask<T> {
    /// split inner so we can destructure separately
    inner: RunInner<T>,
    /// shutdown notifier
    cancel: CancellationToken,
    /// used to determine when all tasks have exited
    _shutdown_complete: mpsc::Sender<()>,
}

struct RunInner<T> {
    /// the currently processing message
    ctx: MsgContext<T>,
    /// reference to Service
    service: Arc<ServiceInner<T>>,
    /// socket to reply on
    soc: Arc<UdpSocket>,
    udpstate: Arc<unix_udp_sock::UdpState>,
}

/// Serialize a v4 response for the wire.
///
/// When there is a limit, `max_len` (the client's Maximum DHCP Message Size, option 57,
/// or what fits the link), options that don't fit within it are spilled into the `sname` and
/// `file` header fields via option overload (RFC 2131 §4.1 / RFC 2132 §9.3) —
/// unless those fields carry boot-server/boot-file names, which overload would
/// clobber. If the message still doesn't fit we fall back to an un-overloaded
/// encode as a best effort rather than dropping the reply. The result is then
/// padded to the 300-byte BOOTP minimum (RFC 1542 §2.1) so legacy relays/clients
/// accept it.
///
/// The relay agent information (option 82) is always the last option of the main
/// options field. If it is what makes the message too large, the reply is sent
/// without it (RFC 3046 §2.2). [`codec_compat::lacks_relay_info`] tells.
fn encode_v4_response(resp: &v4::Message, max_len: Option<usize>) -> Result<Vec<u8>> {
    // Option overload reuses the `sname`/`file` header fields to carry options,
    // which would clobber the boot-server / boot-file names when those are in
    // use (e.g. PXE). In that case prefer preserving the boot fields over
    // honoring the client's max size (best effort), i.e. don't overload.
    let boot_fields_used =
        resp.sname().is_some_and(|s| !s.is_empty()) || resp.fname().is_some_and(|f| !f.is_empty());

    let mut resp = resp.clone();
    codec_compat::write_partial_fqdn(&mut resp);
    let relay_info = codec_compat::take_relay_info(&mut resp)?;

    let encode = |max_len: usize| {
        let mut buf = Vec::new();
        resp.encode_overloaded(&mut Encoder::new(&mut buf), max_len)
            .ok()?;
        Some(buf)
    };
    // clamp the overload budget to the 300-byte floor we pad up to anyway
    let max_len = max_len
        .filter(|_| !boot_fields_used)
        .map(|max| max.max(v4::MIN_PACKET_SIZE));
    let with_info = max_len
        .and_then(|max| max.checked_sub(relay_info.len()))
        // header and End
        .filter(|max| *max > codec_compat::OPTIONS)
        .and_then(encode);
    let mut buf = if let Some(mut buf) = with_info {
        codec_compat::append_relay_info(&mut buf, &relay_info);
        buf
    } else if let Some(buf) = max_len.and_then(encode) {
        buf
    } else {
        // no limit, or it didn't fit even with overload; send it un-overloaded
        // (best effort)
        let mut buf = resp.to_vec()?;
        codec_compat::append_relay_info(&mut buf, &relay_info);
        buf
    };
    buf.resize(buf.len().max(v4::MIN_PACKET_SIZE), 0);
    Ok(buf)
}

/// Have a reply that is larger than `limit` fit, with options in `sname` and `file`.
/// Returns the reply, and whether it is still larger: then it is the one passed in.
fn fit_link(resp: &v4::Message, bytes: Vec<u8>, limit: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= limit {
        return (bytes, false);
    }
    // a BOOTP client doesn't know about options in these fields
    let is_dhcp = resp.opts().msg_type().is_some();
    let shorter = is_dhcp
        // an error can't be about `resp`, which is encoded already, and is no reason not
        // to send that
        .then(|| encode_v4_response(resp, Some(limit)).ok())
        .flatten()
        .filter(|shorter| shorter.len() <= limit);
    match shorter {
        Some(shorter) => (shorter, false),
        None => (bytes, true),
    }
}

/// Serialize a v6 response for the wire. If the request was relayed, it is wrapped
/// in a Relay-reply chain that matches `chain`.
fn encode_v6_response(
    resp: &v6::Message,
    chain: Option<&relay::RelayChain>,
) -> EncodeResult<Vec<u8>> {
    let mut resp = resp.clone();
    codec_compat::uncompress_domain_list(&mut resp)?;
    match chain {
        Some(chain) => relay::wrap(&resp, chain),
        None => resp.to_vec(),
    }
}

impl<T> RunInner<T>
where
    T: Encodable + Decodable + Send + Sync + 'static + fmt::Debug,
{
    /// Log the failure, if it is one, and return whether a reply was sent. If not,
    /// remove it from the context: what comes next takes a reply that is there for
    /// one that was sent.
    fn settle(&mut self, res: Result<bool, Failure>) -> bool {
        let sent = res.unwrap_or_else(|failure| {
            let (id, src_addr) = (self.ctx.id(), self.ctx.src_addr());
            self.service.failures.log(&failure, id, src_addr);
            false
        });
        if !sent {
            self.ctx.resp_msg_take();
        }
        sent
    }
}

impl RunInner<v4::Message> {
    /// Process handlers
    #[instrument(name = "v4", level = "debug", skip_all)]
    async fn run(mut self) {
        let start = Instant::now();
        if let Err(err) = self.ctx.recv_metrics() {
            warn!(?err, "error counting recv metrics--continuing");
        }
        // the socket can receive on interfaces that dora doesn't serve
        let ifindex = self.ctx.meta().ifindex;
        let service = Arc::clone(&self.service);
        let Some(interface) = service.interfaces.iter().find(|int| int.index == ifindex) else {
            debug!(ifindex, "dropping message: can't find interface");
            return;
        };
        trace!(meta = ?self.ctx.meta(), ?interface, "received datagram");

        // RFC 2131: `hlen` is the client hardware address length. `dhcproto`
        // stores it verbatim and `chaddr()` returns `chaddr[..hlen]`, so an hlen
        // greater than the 16-byte chaddr field would panic as soon as any
        // handler reads the hardware address. No conforming client sends this --
        // drop the message. Still run the post-response handler so the live-msg
        // bookkeeping stays consistent.
        let hlen = self.ctx.msg().hlen();
        if hlen as usize > 16 {
            warn!(
                hlen,
                "dropping v4 message: hlen exceeds 16-byte chaddr field"
            );
            service.run_post_response_handler(self.ctx).await;
            return;
        }

        let res = match service.run_handlers(&mut self.ctx).await {
            Ok(true) => self.respond(interface).await,
            res => res,
        };
        if self.settle(res) {
            self.ctx.sent_metrics(start.elapsed());
        }

        // run post-response handler, if any
        service.run_post_response_handler(self.ctx).await;
    }

    /// Have a reply fit the link if it is too large for one packet. Returns the reply, and
    /// whether it is still too large as far as that is known, and so sent in fragments.
    ///
    /// Many clients read whole packets from the link and can't put fragments together, some
    /// of them also while they have an address. That is why options go into `sname` and
    /// `file` first. What a relay agent gets stays as it is: the limit of the link to the
    /// client isn't known here.
    fn fit_reply(
        &self,
        resp: &v4::Message,
        bytes: Vec<u8>,
        limit: Option<usize>,
    ) -> (Vec<u8>, bool) {
        let relayed = !self.ctx.msg().giaddr().is_unspecified();
        match limit {
            Some(limit) if relayed => {
                let in_fragments = bytes.len() > limit;
                (bytes, in_fragments)
            }
            Some(limit) => fit_link(resp, bytes, limit),
            None => (bytes, false),
        }
    }

    /// The longest reply that is sent in one packet. `None` if it isn't known, or if `len`
    /// is so small that it doesn't matter.
    fn link_limit(
        &self,
        interface: &NetworkInterface,
        source: &Source,
        dst_addr: SocketAddr,
        len: usize,
    ) -> Option<usize> {
        if len <= link::SMALL {
            return None;
        }
        let served = &self.service.interfaces;
        let interface = link::reply_interface(served, interface, source, dst_addr.ip())?;
        link::max_message(&interface.name)
            .inspect_err(|err| {
                let (id, src_addr) = (self.ctx.id(), self.ctx.src_addr());
                let failures = &self.service.failures;
                let what = format_args!("interface {:?}", interface.name);
                failures.log_unknown_mtu(what, err, id, src_addr);
            })
            .ok()
    }

    /// Count and log what is special about a reply that was sent.
    fn record_sent(&self, len: usize, in_fragments: bool, lacks_relay_info: bool) {
        metrics::DHCPV4_BYTES_SENT.inc_by(len as u64);
        let (id, src_addr) = (self.ctx.id(), self.ctx.src_addr());
        if lacks_relay_info {
            metrics::DHCPV4_RELAY_INFO_OMITTED.inc();
            self.service.failures.log_relay_info_omitted(id, src_addr);
        }
        if in_fragments {
            self.service.failures.log_fragments(len, id, src_addr);
        }
    }

    /// Send the response, if there is one. Returns whether it was sent.
    async fn respond(&mut self, interface: &NetworkInterface) -> Result<bool, Failure> {
        let dst_addr = self.ctx.resp_addr(
            self.service.config.is_default_port_v4(),
            socket2::SockRef::from(&*self.soc),
        );
        let Some(resp) = self.ctx.resp_msg() else {
            return Ok(false);
        };
        // honor the client's max message size (opt 57) via option
        // overload, and pad to the 300-byte BOOTP minimum
        let max_len = self.ctx.max_message_size();
        let bytes = encode_v4_response(resp, max_len).map_err(Failure::Encode)?;
        // https://github.com/imp/dnsmasq/blob/master/src/forward.c#L70
        // set source IP to the same IP that was used in recv'd destination (ipi_spec_dst)
        // otherwise use iface idx
        let meta = self.ctx.meta();
        let packet_src = meta
            .dst_local_ip
            .map_or(Source::Interface(meta.ifindex), Source::Ip);
        let limit = self.link_limit(interface, &packet_src, dst_addr, bytes.len());
        let (bytes, in_fragments) = self.fit_reply(resp, bytes, limit);
        let lacks_relay_info = codec_compat::lacks_relay_info(resp, &bytes);
        let len = bytes.len();
        let msg = SerialMsg::new(bytes.into(), dst_addr);
        let transmit = Transmit::new(dst_addr, msg.msg()).src_ip(packet_src);

        debug!(
            opcode = ?resp.opcode(),
            msg_type = ?resp.opts().msg_type(),
            ?dst_addr,
            iname = ?interface.name,
            source = ?packet_src,
            len,
            %resp,
        );
        send::within_limit(send_v4(&self.soc, &self.udpstate, transmit, len))
            .await
            .map_err(|err| Failure::Send(anyhow::Error::new(err).context(dst_addr)))?;
        self.record_sent(len, in_fragments, lacks_relay_info);
        self.ctx.set_dst_addr(dst_addr);
        Ok(true)
    }
}

/// Send a datagram of `len` bytes.
///
/// `UdpSocket::send_msg` hides most errors: it returns the -1 of `sendmsg` as a
/// number of bytes.
async fn send_v4(
    soc: &UdpSocket,
    state: &unix_udp_sock::UdpState,
    transmit: Transmit<bytes::Bytes>,
    len: usize,
) -> io::Result<()> {
    if soc.send_msg(state, transmit).await? == len {
        return Ok(());
    }
    // `send_msg` returns right after `sendmsg`, without waiting, so this is still the
    // error of that call. The exception is `EIO`, for which the library can log a line
    // first, and that can fail too. Then only the reason named here is wrong: that the
    // datagram wasn't sent is known from the length.
    Err(io::Error::last_os_error())
}

impl RunTask<v4::Message> {
    async fn run(self) {
        let RunTask {
            inner,
            cancel,
            _shutdown_complete,
        } = self;
        tokio::select! {
            _ = cancel.cancelled() => {
                trace!("task received shutdown notifier");
            }
            () = inner.run() => {}
        }
    }
}

impl RunTask<v6::Message> {
    async fn run(self) {
        let RunTask {
            inner,
            cancel,
            _shutdown_complete,
        } = self;
        tokio::select! {
            _ = cancel.cancelled() => {
                trace!("task received shutdown notifier");
            }
            () = inner.run() => {}
        }
    }
}

impl RunInner<v6::Message> {
    /// Process handlers
    #[instrument(name = "v6", level = "debug", skip_all)]
    async fn run(mut self) {
        let start = Instant::now();
        if let Err(err) = self.ctx.recv_metrics() {
            warn!(?err, "error counting recv metrics--continuing");
        }
        // the socket can receive on interfaces that dora doesn't serve
        let ifindex = self.ctx.meta().ifindex;
        let service = Arc::clone(&self.service);
        let Some(interface) = service.interfaces.iter().find(|int| int.index == ifindex) else {
            debug!(ifindex, "dropping message: can't find interface");
            return;
        };
        trace!(meta = ?self.ctx.meta(), ?interface, "received datagram");

        let res = match service.run_handlers(&mut self.ctx).await {
            Ok(true) => self.respond(&interface.name).await,
            res => res,
        };
        if self.settle(res) {
            self.ctx.sent_metrics(start.elapsed());
        }

        // run post-response handler, if any
        service.run_post_response_handler(self.ctx).await;
    }

    /// The longest reply that goes to `dst_addr` in one packet, or why that isn't known.
    /// `None` if `len` is so small that it doesn't matter.
    fn path_limit(&self, dst_addr: SocketAddr, len: usize) -> Option<Result<usize>> {
        if len <= link::SMALL_V6 {
            return None;
        }
        // the socket is bound to the interface if there is only one
        let device = match &self.service.interfaces[..] {
            [only] => Some(only.name.as_str()),
            _ => None,
        };
        Some(link::max_message_v6(dst_addr, device))
    }

    /// Log if a reply of `len` bytes was sent in fragments, or if that isn't known.
    ///
    /// DHCPv6 has no way to make a reply smaller: options can't be moved to other fields,
    /// and those that the client asked for, if configured, belong in it (RFC 8415 §18.3, and
    /// §18.3.9 for an Advertise).
    fn log_size(&self, limit: Option<Result<usize>>, len: usize, dst_addr: SocketAddr) {
        let (id, src_addr) = (self.ctx.id(), self.ctx.src_addr());
        let failures = &self.service.failures;
        match limit {
            Some(Ok(limit)) if len > limit => failures.log_fragments(len, id, src_addr),
            Some(Err(err)) => {
                let what = format_args!("the path to {dst_addr}");
                failures.log_unknown_mtu(what, &err, id, src_addr);
            }
            None | Some(Ok(_)) => {}
        }
    }

    /// Send the response, if there is one. Returns whether it was sent.
    async fn respond(&mut self, iname: &str) -> Result<bool, Failure> {
        // client-facing destination (unicast to src by default); a relayed
        // reply instead goes back to the relay agent that sent the request.
        let client_dst = self.ctx.resp_addr(self.service.config.is_default_port_v6());
        let relay_dst = self.ctx.src_addr();
        let Some(resp) = self.ctx.resp_msg() else {
            return Ok(false);
        };
        let dst_addr = match self.ctx.relay() {
            Some(_) => relay_dst,
            None => client_dst,
        };
        let body = encode_v6_response(resp, self.ctx.relay())
            .map_err(|err| Failure::Encode(err.into()))?;
        debug!(
            msg_type = ?resp.msg_type(),
            ?dst_addr,
            ?iname,
            relayed = self.ctx.relay().is_some(),
            %resp,
            "message created"
        );
        // before sending: a Packet Too Big message about this reply can change it
        let limit = self.path_limit(dst_addr, body.len());
        send::within_limit(self.soc.send_to(&body, dst_addr))
            .await
            .map_err(|err| Failure::Send(anyhow::Error::new(err).context(dst_addr)))?;
        metrics::DHCPV6_BYTES_SENT.inc_by(body.len() as u64);
        self.log_size(limit, body.len(), dst_addr);
        self.ctx.set_dst_addr(dst_addr);
        Ok(true)
    }
}

// This is unfortunate,
// the key problem is that Server/Service is defined over T, and yet
// they need to call send code to handle broadcast/multicast differently for v4/v6
// In order to do this statically we need
// to either copy/paste, use macros, or parameterize the send future.
// I'd rather let the compiler copy-paste for me, as parameterizing the future is not
// without its own hurdles (would require allocating the future see `experiment_runtask` branch).
macro_rules! impl_server {
    ($t:ty) => {
        impl Server<$t> {
            /// start server with parsed config values
            pub async fn start<F>(self, shutdown: F) -> Result<()>
            where
                F: Future<Output = Result<()>>,
            {
                self.listen(shutdown).await?;
                Ok(())
            }

            /// listen on a given address, consumes `self`
            /// The future startup_complete is intended for post startup tasks ex:
            /// setting dora's health status to Good and is required here as
            /// listen will not return unless an error occurs
            pub async fn listen<F>(self, shutdown: F) -> Result<()>
            where
                F: Future<Output = Result<()>>,
            {
                let mut service = self
                    .into_service()
                    .context("creating list of services failed in topological sort")?;

                tokio::select! {
                    res = service.listen() => {
                        if let Err(err) = res {
                            error!(?err, "error occurred in UDP listener");
                        }
                    }
                    res = shutdown => {
                        info!("caught shutdown signal handler");
                        if let Err(err) = res {
                            error!(?err);
                        }
                    }
                }

                info!("notifying tasks of shutdown...");
                let Service {
                    mut shutdown_complete_rx,
                    shutdown_complete_tx,
                    cancel,
                    ..
                } = service;
                // When `cancel` is called, all tasks which have `CancellationToken`d will
                // receive the cancel signal and can exit
                cancel.cancel();
                // Drop final `Sender` so the `Receiver` below can complete
                drop(shutdown_complete_tx);
                // Wait for all active tasks to finish processing. As the `Sender`
                // handle held by the listener has been dropped above, the only remaining
                // `Sender` instances are held by connection handler tasks. When those drop,
                // the `mpsc` channel will close and `recv()` will return `None`.
                if let Err(_) =
                    time::timeout(Duration::from_secs(3), shutdown_complete_rx.recv()).await
                {
                    error!("tasks did not finish within 3 seconds-- exiting anyway");
                } else {
                    info!("all tasks finished cleanly");
                }

                Ok(())
            }
        }

        impl Service<$t> {
            // handles listening on UDP and spawning a new task per `MsgContext`
            async fn listen(&mut self) -> Result<()> {
                let soc = self.create_socket().await?;

                let udp_recv = Arc::new(soc);
                let udp_send = Arc::clone(&udp_recv);
                let udp_state = Arc::new(unix_udp_sock::UdpState::new());

                let mut ctx_stream = UdpStream::<$t, _>::new(udp_recv, self.state.clone());
                while let Some(ctx) = ctx_stream.next().await {
                    if let Ok(ctx) = ctx {
                        self.state.inc_live_msgs().await;
                        let cancel = self.cancel.clone();
                        let _shutdown_complete = self.shutdown_complete_tx.clone();
                        let task = RunTask {
                            inner: RunInner {
                                ctx,
                                soc: udp_send.clone(),
                                service: self.plugins.clone(),
                                udpstate: udp_state.clone(),
                            },
                            cancel,
                            _shutdown_complete,
                        };
                        // TODO: when `JoinSet` is removed from unstable-- add handles
                        // here.
                        // Using JoinSet will likely mean that we no longer need `_shutdown_complete`
                        tokio::spawn(task.run());
                    }
                }
                Ok(())
            }
        }
    };
}

impl_server!(v4::Message);
impl_server!(v6::Message);

impl Service<v4::Message> {
    #[instrument(name = "v4", level = "debug", skip_all)]
    async fn create_socket(&self) -> Result<unix_udp_sock::UdpSocket> {
        let addr = self.plugins.config.v4_addr;
        let interfaces = self.plugins.interfaces.clone();
        info!(?addr, "binding UDP socket");
        let soc = if interfaces.len() == 1 {
            trace!("binding exactly one interface so use SO_BINDTODEVICE");
            // to bind to an interface, we must create the socket using libc
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)
                .context("failed to bind v4 UDP socket")?;
            // SO_BINDTODEVICE
            socket
                .bind_device(Some(interfaces.first().unwrap().name.as_bytes()))
                .context("failed to find interface")?;
            socket
                .set_nonblocking(true)
                .context("failed to set nonblocking mode on socket")?;
            socket
                .bind(&addr.into())
                .context("failed to bind interface")?;

            unix_udp_sock::UdpSocket::from_std(unsafe {
                std::net::UdpSocket::from_raw_fd(socket.into_raw_fd())
            })?
        } else {
            unix_udp_sock::UdpSocket::bind(addr).await?
        };
        soc.set_broadcast(true).context("failed to set_broadcast")?;
        // `UdpSocket` is set up not to send what is larger than the MTU. Have the kernel
        // send it in fragments. This mode takes the MTU of the interface: the others that
        // fragment also go by the path MTU, which ICMP messages can lower, and would then
        // fragment replies that fit the link.
        setsockopt(&soc, MtuDiscover, &libc::IP_PMTUDISC_OMIT)
            .context("failed to allow fragments")?;
        send::enlarge_buffer(&soc)?;
        Ok(soc)
    }
}

impl Service<v6::Message> {
    #[instrument(name = "v6", level = "debug", skip_all)]
    async fn create_socket(&self) -> Result<unix_udp_sock::UdpSocket> {
        let addr = self.plugins.config.v6_addr;
        let interfaces = self.plugins.interfaces.clone();
        info!(?addr, "binding v6 UDP socket");
        let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)
            .context("failed to bind v6 UDP socket")?;
        socket.set_only_v6(true).context("only ipv6")?;

        socket
            .set_reuse_address(true)
            .context("failed to set_reuse_address")?;
        socket
            .set_reuse_port(true)
            .context("failed to set_reuse_address")?;
        socket
            .set_nonblocking(true)
            .context("failed to set nonblocking mode on socket")?;
        socket
            .bind(&addr.into())
            .context("failed to bind interface")?;

        for int in &interfaces {
            debug!("joining multicast");

            for group in [&ALL_DHCP_RELAY_AGENTS_AND_SERVERS, &ALL_DHCP_SERVERS] {
                socket
                    .join_multicast_v6(group, int.index)
                    .context("join v6 multicast")?;
            }
            // socket
            //     .set_multicast_if_v6(int.index)
            //     .context("set multicast interface")?;
        }
        if interfaces.len() == 1 {
            trace!("binding exactly one interface, use SO_BINDTODEVICE");
            // to bind to an interface, we must create the socket using libc
            // SO_BINDTODEVICE
            socket
                .bind_device(Some(interfaces.first().unwrap().name.as_bytes()))
                .context("failed to find interface")?;
        }
        let soc = unix_udp_sock::UdpSocket::from_std(socket.into())?;
        // `UdpSocket` is set up not to send what is larger than the MTU, so this has to come
        // after it is made. Have the kernel send it in fragments. Unlike in DHCPv4, the path
        // MTU counts: routers don't fragment IPv6 packets (RFC 8200 §4.5), so on a path with a
        // smaller MTU a larger packet would be lost each time.
        setsockopt(&soc, MtuDiscoverV6, &libc::IPV6_PMTUDISC_WANT)
            .context("failed to allow fragments")?;
        // Fragments of this size fit every link, so none is lost for its size, the first time
        // included, and also if Packet Too Big messages don't get here: with an anycast
        // address they can go to another server (RFC 8900 §3.8.3). A firewall or a container
        // network can still drop fragments. What fits the path is still sent in one packet.
        setsockopt(&soc, MtuV6, &link::MIN_MTU_V6)
            .context("failed to limit the size of fragments")?;
        send::enlarge_buffer(&soc)?;
        Ok(soc)
    }
}

#[cfg(test)]
mod encode_tests {
    use super::*;
    use dhcproto::Decoder;
    use dhcproto::v4::{DhcpOption, Message, MessageType, OptionCode};
    use std::net::Ipv4Addr;

    fn ack_with(opts: Vec<DhcpOption>) -> Message {
        let mut msg = Message::default();
        msg.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        for o in opts {
            msg.opts_mut().insert(o);
        }
        msg
    }

    /// A short response is padded up to the 300-byte BOOTP minimum (RFC 1542).
    #[test]
    fn pads_short_response_to_min() {
        let msg = ack_with(vec![]);
        let bytes = encode_v4_response(&msg, None).unwrap();
        assert_eq!(bytes.len(), v4::MIN_PACKET_SIZE);
        // trailing pad bytes don't disturb decoding
        let decoded = Message::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.opts().msg_type(), Some(MessageType::Ack));
    }

    /// A response whose options exceed 300 bytes is not truncated when the
    /// client set no size limit.
    #[test]
    fn does_not_truncate_large_response() {
        let msg = ack_with(vec![DhcpOption::DomainNameServer(vec![
            Ipv4Addr::new(
                10, 0, 0, 1
            );
            30
        ])]);
        let bytes = encode_v4_response(&msg, None).unwrap();
        assert!(bytes.len() > v4::MIN_PACKET_SIZE);
        let decoded = Message::from_bytes(&bytes).unwrap();
        assert_eq!(
            decoded.opts().get(OptionCode::DomainNameServer),
            msg.opts().get(OptionCode::DomainNameServer)
        );
    }

    /// When the client's max message size (opt 57) can't hold the options in the
    /// main field, they spill into sname/file (option overload) and round-trip.
    #[test]
    fn overloads_to_fit_max_message_size() {
        // 30 DNS servers = 120 bytes of data, too big for the ~56-byte main area
        // under a 300-byte cap, but it fits once spilled into the file field.
        let msg = ack_with(vec![DhcpOption::DomainNameServer(vec![
            Ipv4Addr::new(
                10, 0, 0, 1
            );
            30
        ])]);
        // a plain encode would blow past the client's 300-byte limit
        assert!(encode_v4_response(&msg, None).unwrap().len() > 300);

        let bytes = encode_v4_response(&msg, Some(300)).unwrap();
        assert!(
            bytes.len() <= 300,
            "overloaded response honors the client max"
        );
        let decoded = Message::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.opts().msg_type(), Some(MessageType::Ack));
        assert_eq!(
            decoded.opts().get(OptionCode::DomainNameServer),
            msg.opts().get(OptionCode::DomainNameServer),
            "DNS option recovered from the overloaded sname/file fields"
        );
    }

    /// A response carrying boot-server/boot-file names must NOT be overloaded,
    /// even under a tight client max — overloading would clobber those fields
    /// (e.g. PXE). We preserve them, accepting a possibly oversized packet.
    #[test]
    fn does_not_overload_over_boot_fields() {
        let mut msg = ack_with(vec![DhcpOption::DomainNameServer(vec![
            Ipv4Addr::new(
                10, 0, 0, 1
            );
            30
        ])]);
        msg.set_sname_str("boot.example.com");
        msg.set_fname_str("pxelinux.0");

        let bytes = encode_v4_response(&msg, Some(300)).unwrap();
        let decoded = Message::from_bytes(&bytes).unwrap();
        // no overload marker -> the boot fields were left intact
        assert!(decoded.opts().get(OptionCode::OptionOverload).is_none());
        assert!(decoded.sname().unwrap().starts_with(b"boot.example.com"));
        assert!(decoded.fname().unwrap().starts_with(b"pxelinux.0"));
        // and the options are still present in the main field
        assert_eq!(
            decoded.opts().get(OptionCode::DomainNameServer),
            msg.opts().get(OptionCode::DomainNameServer)
        );
    }

    /// option 82 with `len` bytes of data, in circuit id and remote id
    fn relay_info(len: usize) -> DhcpOption {
        use dhcproto::v4::relay::{RelayAgentInformation, RelayInfo};
        let mut info = RelayAgentInformation::default();
        let remote = if len > 200 { (len - 4) / 2 } else { 0 };
        if remote > 0 {
            info.insert(RelayInfo::AgentRemoteId(vec![0xd2; remote]));
            info.insert(RelayInfo::AgentCircuitId(vec![0xc1; len - remote - 4]));
        } else {
            info.insert(RelayInfo::AgentCircuitId(vec![0xc1; len - 2]));
        }
        DhcpOption::RelayAgentInformation(info)
    }

    fn dns(servers: usize) -> DhcpOption {
        DhcpOption::DomainNameServer(vec![Ipv4Addr::new(10, 0, 0, 1); servers])
    }

    /// Exact bytes: option 82 comes last in the main field, before End and the
    /// padding, without and with overload.
    #[test]
    fn relay_info_is_last_in_the_main_field() {
        let info = [82, 6, 1, 4, 0xc1, 0xc1, 0xc1, 0xc1];

        // 119 has a higher code than 82
        let opt119 = DhcpOption::Unknown(v4::UnknownOption::new(119.into(), vec![1, b'a', 0]));
        let bytes = encode_v4_response(&ack_with(vec![relay_info(6), opt119]), None).unwrap();
        let mut main = vec![53, 1, 5, 119, 3, 1, b'a', 0];
        main.extend(info);
        main.push(255);
        main.resize(60, 0);
        assert_eq!(&bytes[240..], main);

        // the main field has room for 56 bytes: for the 12 servers, but not for
        // option 82 as well, so they go to `file`
        let bytes = encode_v4_response(&ack_with(vec![relay_info(6), dns(12)]), Some(300)).unwrap();
        let mut main = vec![52, 1, 1, 53, 1, 5];
        main.extend(info);
        main.push(255);
        main.resize(60, 0);
        assert_eq!(&bytes[240..], main);
        assert_eq!(bytes[108..110], [6, 48]);
        assert_eq!(bytes[158..236], [&[255][..], &[0; 77]].concat());

        // a message that has no other options still gets its End
        let mut msg = Message::default();
        msg.opts_mut().insert(relay_info(6));
        let bytes = encode_v4_response(&msg, None).unwrap();
        assert_eq!(bytes[240..248], info);
        assert_eq!(bytes[248..], [&[255][..], &[0; 51]].concat());
    }

    /// Exact bytes: an option 82 of more than 255 bytes is split (RFC 3396).
    #[test]
    fn long_relay_info_is_split() {
        let bytes = encode_v4_response(&ack_with(vec![relay_info(304)]), Some(1500)).unwrap();
        let mut data = [&[1, 150][..], &[0xc1; 150], &[2, 150], &[0xd2; 150]].concat();
        let rest = data.split_off(255);
        let main = [&[53, 1, 5, 82, 255][..], &data, &[82, 49], &rest, &[255]].concat();
        assert_eq!(&bytes[240..], main);
    }

    /// Wherever the limit falls, the reply keeps it, and option 82 is complete in
    /// the main field or left out.
    #[test]
    fn relay_info_never_overloaded() {
        for others in [
            vec![],
            vec![dns(4)],
            vec![dns(30)],
            vec![dns(30), dns_like(60)],
        ] {
            for len in (4..=260).chain([500]) {
                let info = relay_info(len);
                let mut opts = others.clone();
                opts.push(info.clone());
                let bytes = encode_v4_response(&ack_with(opts), Some(576)).unwrap();
                assert!(bytes.len() <= 576, "{len}: {}", bytes.len());
                // the relay agent looks for it in the main field only
                let main = v4::DhcpOptions::decode(&mut Decoder::new(&bytes[240..])).unwrap();
                let found = main.get(OptionCode::RelayAgentInformation);
                assert_eq!(found, (len != 500).then_some(&info), "{len}");
                let all = Message::from_bytes(&bytes).unwrap();
                assert_eq!(all.opts().get(OptionCode::RelayAgentInformation), found);
                for opt in &others {
                    assert_eq!(all.opts().get(opt.into()), Some(opt));
                }
            }
        }
    }

    /// an option that isn't option 6
    fn dns_like(len: usize) -> DhcpOption {
        DhcpOption::VendorExtensions(vec![7; len])
    }

    #[test]
    fn relay_info_that_does_not_fit_is_omitted() {
        // 300 bytes: header, message type, option 82 and End
        let bytes = encode_v4_response(&ack_with(vec![relay_info(54)]), Some(300)).unwrap();
        assert_eq!(bytes.len(), 300);
        assert_eq!(bytes[243..245], [82, 54]);
        assert_eq!(bytes[299], 255);

        let bytes = encode_v4_response(&ack_with(vec![relay_info(55)]), Some(300)).unwrap();
        assert_eq!(bytes.len(), 300);
        assert_eq!(bytes[240..244], [53, 1, 5, 255]);

        // the same without any other option
        let mut msg = Message::default();
        for (len, fits) in [(57, true), (58, false)] {
            msg.opts_mut().insert(relay_info(len));
            let bytes = encode_v4_response(&msg, Some(300)).unwrap();
            assert_eq!(bytes.len(), 300);
            assert_eq!(bytes[240] == 82, fits, "{len}");
        }
    }

    /// boot file names are kept, and so is option 82
    #[test]
    fn relay_info_with_boot_fields() {
        let mut msg = ack_with(vec![dns(30), relay_info(6)]);
        msg.set_fname_str("pxelinux.0");
        let bytes = encode_v4_response(&msg, Some(300)).unwrap();
        assert!(bytes[108..].starts_with(b"pxelinux.0"));
        assert!(bytes.ends_with(&[82, 6, 1, 4, 0xc1, 0xc1, 0xc1, 0xc1, 255]));
    }

    fn private(code: u8, len: usize) -> DhcpOption {
        DhcpOption::Unknown(v4::UnknownOption::new(code.into(), vec![code; len]))
    }

    /// Exact limits: what fits stays as it is, what is a little larger is overloaded, and
    /// what can't fit stays as it is too.
    #[test]
    fn overload_makes_the_reply_fit_the_link() {
        // the last option fits in `file`
        let msg = ack_with((224..230).map(|code| private(code, 120)).collect());
        let bytes = encode_v4_response(&msg, None).unwrap();
        let len = bytes.len();
        assert_eq!(len, 240 + 3 + 6 * 122 + 1);
        for limit in [len, len + 1, 65_507] {
            assert_eq!(fit_link(&msg, bytes.clone(), limit), (bytes.clone(), false));
        }

        let (shorter, in_fragments) = fit_link(&msg, bytes.clone(), len - 1);
        assert!(!in_fragments);
        assert!(shorter.len() < len, "{}", shorter.len());
        assert_eq!(shorter[240..243], [52, 1, 1]);
        let decoded = Message::from_bytes(&shorter).unwrap();
        for code in 224..230 {
            let code = OptionCode::from(code);
            assert_eq!(decoded.opts().get(code), msg.opts().get(code), "{code:?}");
        }

        // more than both fields can take
        let limit = len - 64 - 128 - 1;
        assert_eq!(fit_link(&msg, bytes.clone(), limit), (bytes, true));

        // the fields are in use, or the client doesn't know option 52
        let mut boot = msg.clone();
        boot.set_fname_str("pxelinux.0");
        let mut bootp = msg.clone();
        bootp.opts_mut().remove(OptionCode::MessageType);
        for msg in [boot, bootp] {
            let bytes = encode_v4_response(&msg, None).unwrap();
            let limit = bytes.len() - 1;
            assert_eq!(fit_link(&msg, bytes.clone(), limit), (bytes, true));
        }
    }

    /// Wherever the limit of the link falls: a reply that is said to fit does, with all
    /// options but perhaps option 82, which is in the main field or left out. Otherwise it
    /// is the original.
    #[test]
    fn every_limit_of_the_link() {
        let options: Vec<_> = (224..230).map(|code| private(code, 100)).collect();
        let info = relay_info(40);
        for with_info in [false, true] {
            let mut msg = ack_with(options.clone());
            if with_info {
                msg.opts_mut().insert(info.clone());
            }
            let whole = encode_v4_response(&msg, None).unwrap();
            let (mut fitted, mut without_info) = (0, 0);
            for limit in 300..=whole.len() + 1 {
                let (bytes, in_fragments) = fit_link(&msg, whole.clone(), limit);
                if in_fragments {
                    assert_eq!(fitted, 0, "{limit}: a smaller limit was enough");
                    assert_eq!(bytes, whole);
                    continue;
                }
                assert!(bytes.len() <= limit, "{limit}: {}", bytes.len());
                assert_eq!(bytes == whole, limit >= whole.len(), "{limit}");
                fitted += 1;
                let decoded = Message::from_bytes(&bytes).unwrap();
                for option in &options {
                    assert_eq!(decoded.opts().get(option.into()), Some(option), "{limit}");
                }
                let main = v4::DhcpOptions::decode(&mut Decoder::new(&bytes[240..])).unwrap();
                let code = OptionCode::RelayAgentInformation;
                assert_eq!(main.get(code), decoded.opts().get(code));
                match main.get(code) {
                    Some(found) => assert!(with_info && *found == info),
                    None => without_info += usize::from(with_info),
                }
            }
            assert!(fitted > 90, "{fitted}");
            assert_eq!(without_info > 0, with_info);
        }
    }

    /// The limit of the client can be larger than that of the link.
    #[test]
    fn link_limit_is_below_the_limit_of_the_client() {
        let msg = ack_with((224..236).map(|code| private(code, 120)).collect());
        let bytes = encode_v4_response(&msg, Some(1800)).unwrap();
        assert_eq!(bytes, encode_v4_response(&msg, None).unwrap());
        let limit = bytes.len() - 100;
        let (shorter, in_fragments) = fit_link(&msg, bytes, limit);
        assert!(!in_fragments && shorter.len() <= limit);
        assert_eq!(shorter[240..243], [52, 1, 1]);
    }

    /// Exact bytes: names in a DHCPv6 message are not compressed (RFC 8415 §10),
    /// in a direct reply and in one for a relay agent.
    #[test]
    fn domain_list_is_uncompressed() {
        use dhcproto::v6::{DhcpOption, MessageType};
        let names = ["a.example.com.", "b.example.com."].map(|name| name.parse().unwrap());
        let mut resp = v6::Message::new_with_id(MessageType::Reply, [1, 2, 3]);
        resp.opts_mut()
            .insert(DhcpOption::DomainSearchList(names.to_vec()));
        let direct = [
            &[7, 1, 2, 3, 0, 24, 0, 30][..],
            b"\x01a\x07example\x03com\0",
            b"\x01b\x07example\x03com\0",
        ]
        .concat();
        assert_eq!(encode_v6_response(&resp, None).unwrap(), direct);

        let chain = relay::RelayChain(vec![relay::RelayHop {
            link_addr: "2001:db8:1::1".parse().unwrap(),
            peer_addr: "fe80::5".parse().unwrap(),
            hop_count: 0,
            interface_id: None,
        }]);
        let relayed = encode_v6_response(&resp, Some(&chain)).unwrap();
        // type, hop count, two addresses, Relay Message option
        assert_eq!(relayed[34..38], [0, 9, 0, 38]);
        assert_eq!(relayed[38..], direct);
    }

    /// The groups the socket joins, as the kernel lists them.
    #[tokio::test]
    async fn joins_both_multicast_groups() -> Result<()> {
        use crate::config::cli::Parser;
        let config = Config::try_parse_from(["dora", "--v6-addr", "[::1]:0"])?;
        let interfaces: Vec<_> = pnet::datalink::interfaces()
            .into_iter()
            .filter(|int| int.is_loopback())
            .collect();
        let service = Server::<v6::Message>::new(config, interfaces)?.into_service()?;
        let _soc = service.create_socket().await?;
        let groups = std::fs::read_to_string("/proc/net/igmp6")?;
        for group in [
            "ff020000000000000000000000010002",
            "ff050000000000000000000000010003",
        ] {
            assert!(groups.contains(group), "{group}");
        }
        Ok(())
    }
}

/// What becomes of a request, from the plugins to the metrics, the post-response
/// handler and the log.
#[cfg(test)]
mod run_tests {
    use super::*;
    use crate::{config::cli::Parser, metrics::*};
    use nix::{setsockopt_impl, sockopt_impl};
    use std::sync::Mutex;
    use unix_udp_sock::RecvMeta;

    /// how the test plugin ends, after it has prepared a reply
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Reply,
        NoResponse,
        Error,
        Hang,
    }

    struct TestPlugin<T>(T, End);

    #[async_trait::async_trait]
    impl<T: Encodable + Decodable + Clone + Send + Sync + 'static> Plugin<T> for TestPlugin<T> {
        async fn handle(&self, ctx: &mut MsgContext<T>) -> Result<Action> {
            ctx.set_resp_msg(self.0.clone());
            match self.1 {
                End::Reply => Ok(Action::Respond),
                End::NoResponse => Ok(Action::NoResponse),
                End::Error => Err(anyhow::anyhow!("cause").context("test error")),
                End::Hang => std::future::pending().await,
            }
        }
    }

    /// passes on whether there is a reply, and where it was sent
    struct TestLog(mpsc::Sender<(bool, Option<SocketAddr>)>);

    #[async_trait::async_trait]
    impl<T: Encodable + Decodable + Send + Sync + 'static> PostResponse<T> for TestLog {
        async fn handle(&self, ctx: MsgContext<T>) {
            let seen = (ctx.resp_msg().is_some(), ctx.dst_addr());
            self.0.send(seen).await.unwrap();
        }
    }

    #[derive(Clone, Default)]
    pub(super) struct Lines(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        /// The lines of level `info` and above that this thread logs, until the guard
        /// is dropped.
        pub(super) fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            let lines = Self::default();
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            (lines, tracing::subscriber::set_default(subscriber))
        }

        pub(super) fn take(&self) -> Vec<String> {
            let bytes = std::mem::take(&mut *self.0.lock().unwrap());
            let text = String::from_utf8(bytes).unwrap();
            text.lines().map(String::from).collect()
        }
    }

    sockopt_impl!(
        /// Data is kept in the send buffer until this is switched off.
        Cork,
        SetOnly,
        libc::IPPROTO_UDP,
        libc::UDP_CORK,
        bool
    );

    /// A socket whose send buffer stays full: what is in it is never sent.
    fn full_socket(to: SocketAddr) -> Result<UdpSocket> {
        let soc = std::net::UdpSocket::bind((to.ip(), 0))?;
        // the kernel makes it 4608, and takes the socket for writable below half of that
        socket2::SockRef::from(&soc).set_send_buffer_size(1)?;
        setsockopt(&soc, Cork, &true)?;
        soc.send_to(&[0; 4000], to)?;
        Ok(UdpSocket::from_std(soc)?)
    }

    /// Held by the tests that compare the counters of sent bytes, which all replies share.
    static COUNTERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    macro_rules! run_test {
        ($name:ident, $t:ty, $request:expr, $reply:expr, ($unencodable:expr, $cause:literal), $localhost:literal,
         $sent:expr, $bytes:expr, $duration:expr) => {
            #[tokio::test]
            async fn $name() -> Result<()> {
                let _counters = COUNTERS.lock().await;
                let (lines, _guard) = Lines::capture();
                let client = tokio::net::UdpSocket::bind($localhost).await?;
                let client_addr = client.local_addr()?;
                // where the request was sent to, and a DHCPv4 reply has to come from
                let mut server_ip = client_addr.ip();
                if server_ip.is_ipv4() {
                    server_ip = "127.0.0.2".parse()?;
                }
                // nothing can be sent to port 0
                let mut no_addr = client_addr;
                no_addr.set_port(0);
                let lo = loopback()?;
                let counts = || ($sent.get(), $duration.get_sample_count(), $bytes.get());

                for (what, reply, end, addr, expected) in [
                    ("reply", $reply, End::Reply, client_addr, None),
                    ("no response", $reply, End::NoResponse, client_addr, None),
                    (
                        "timeout",
                        $reply,
                        End::Hang,
                        client_addr,
                        Some(("WARN", "not handled within")),
                    ),
                    (
                        "error",
                        $reply,
                        End::Error,
                        client_addr,
                        Some(("WARN", "test error: cause")),
                    ),
                    (
                        "encode",
                        $unencodable,
                        End::Reply,
                        client_addr,
                        Some(("ERROR", concat!("failed to encode the reply: ", $cause))),
                    ),
                    (
                        "send",
                        $reply,
                        End::Reply,
                        no_addr,
                        Some(("ERROR", "Invalid argument")),
                    ),
                    (
                        "no room",
                        $reply,
                        End::Reply,
                        client_addr,
                        Some(("ERROR", "no room in the send buffer within 100ms")),
                    ),
                ] {
                    // the plugins get 0 s, and are polled once even then
                    let config = Config::try_parse_from([
                        "dora",
                        "--timeout",
                        "0",
                        "--v4-addr",
                        "127.0.0.1:0",
                        "--v6-addr",
                        "[::1]:0",
                    ])?;
                    let (tx, mut seen) = mpsc::channel(1);
                    let mut server = Server::<$t>::new(config, vec![lo.clone()])?;
                    server.plugin::<TestPlugin<$t>, _>(TestPlugin(reply, end));
                    server.postresponse::<TestLog, _>(TestLog(tx));
                    let service = server.into_service()?;
                    let meta = RecvMeta {
                        addr,
                        dst_local_ip: Some(server_ip),
                        ifindex: lo.index,
                        ..RecvMeta::default()
                    };
                    let request = SerialMsg::from_msg(&$request, addr)?;
                    let soc = match what {
                        "no room" => full_socket(addr)?,
                        _ => UdpSocket::bind($localhost).await?,
                    };
                    service.state.inc_live_msgs().await;
                    let inner = RunInner {
                        ctx: MsgContext::<$t>::new(request, meta, service.state.clone())?,
                        service: service.plugins.clone(),
                        soc: Arc::new(soc),
                        udpstate: Arc::new(unix_udp_sock::UdpState::new()),
                    };

                    lines.take();
                    let before = counts();
                    time::timeout(Duration::from_secs(5), inner.run()).await?;
                    let after = counts();
                    let logged = lines.take();

                    assert_eq!(service.state.live_msgs(), 0, "{what}");
                    let mut buf = [0; 1500];
                    if what == "reply" {
                        let (len, from) =
                            time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                                .await??;
                        assert_eq!(from.ip(), server_ip);
                        let sent = (before.0 + 1, before.1 + 1, before.2 + len as u64);
                        assert_eq!(after, sent, "{what}");
                        assert_eq!(seen.recv().await, Some((true, Some(addr))), "{what}");
                    } else {
                        assert!(client.try_recv_from(&mut buf).is_err(), "{what}");
                        assert_eq!(after, before, "{what}");
                        assert_eq!(seen.recv().await, Some((false, None)), "{what}");
                    }
                    match expected {
                        None => assert!(logged.is_empty(), "{what}: {logged:?}"),
                        Some((level, text)) => {
                            assert_eq!(logged.len(), 1, "{what}: {logged:?}");
                            assert!(logged[0].contains(level), "{what}: {logged:?}");
                            assert!(logged[0].contains(text), "{what}: {logged:?}");
                        }
                    }
                }
                Ok(())
            }
        };
    }

    fn v4_msg(msg_type: v4::MessageType) -> v4::Message {
        let mut msg = v4::Message::default();
        msg.opts_mut().insert(v4::DhcpOption::MessageType(msg_type));
        msg
    }

    /// more names than an encoder has room for
    fn v4_unencodable() -> v4::Message {
        let mut msg = v4_msg(v4::MessageType::Offer);
        let names = (0..10_000).map(|i| format!("host-{i}.example{i}.").parse().unwrap());
        msg.opts_mut()
            .insert(v4::DhcpOption::DomainSearch(names.collect()));
        msg
    }

    /// more types than the length of an option can tell
    fn v6_unencodable() -> v6::Message {
        let mut msg = v6::Message::new(v6::MessageType::Advertise);
        let types = vec![v6::Architecture::from(0); 40_000];
        msg.opts_mut().insert(v6::DhcpOption::ClientArchType(types));
        msg
    }

    /// The socket as the server opens it, on a free port of 127.0.0.1.
    async fn v4_socket(interfaces: Vec<NetworkInterface>) -> Result<UdpSocket> {
        let config = Config::try_parse_from(["dora", "--v4-addr", "127.0.0.1:0"])?;
        let service = Server::<v4::Message>::new(config, interfaces)?.into_service()?;
        service.create_socket().await
    }

    fn loopback() -> Result<NetworkInterface> {
        pnet::datalink::interfaces()
            .into_iter()
            .find(|int| int.is_loopback())
            .context("no loopback interface")
    }

    /// `UdpSocket` sets another mode when it is made, in both ways to make it.
    #[tokio::test]
    async fn v4_socket_fragments_and_ignores_the_path_mtu() -> Result<()> {
        let lo = loopback()?;
        for interfaces in [vec![], vec![lo.clone()], vec![lo.clone(), lo]] {
            let count = interfaces.len();
            let soc = v4_socket(interfaces).await?;
            let mode = nix::sys::socket::getsockopt(&soc, MtuDiscover)?;
            assert_eq!(mode, libc::IP_PMTUDISC_OMIT, "{count} interfaces");
        }
        Ok(())
    }

    /// `send_msg` returns no error for these. The reason has to be the one of this
    /// datagram, not of an earlier system call.
    #[tokio::test]
    async fn send_v4_returns_the_error_of_the_system() -> Result<()> {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let addr = client.local_addr()?;
        let no_addr = SocketAddr::new(addr.ip(), 0);
        let soc = v4_socket(vec![]).await?;
        let state = unix_udp_sock::UdpState::new();
        // a UDP datagram can have 65,507 bytes
        for (len, addr, expected) in [
            (300, addr, None),
            (300, no_addr, Some(libc::EINVAL)),
            (65_508, addr, Some(libc::EMSGSIZE)),
            (300, no_addr, Some(libc::EINVAL)),
            (65_507, addr, None),
        ] {
            let transmit = Transmit::new(addr, bytes::Bytes::from(vec![0; len]));
            let res = send_v4(&soc, &state, transmit, len).await;
            assert_eq!(res.err().and_then(|err| err.raw_os_error()), expected);
        }
        let mut buf = vec![0; 65_536];
        for len in [300, 65_507] {
            let received = time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await??;
            assert_eq!(received, len);
        }
        Ok(())
    }

    /// Fragments have their limit too: a reply that is larger than any UDP datagram is
    /// still an error, and not counted.
    #[tokio::test]
    async fn reply_above_the_udp_limit_is_logged_and_not_counted() -> Result<()> {
        let _counters = COUNTERS.lock().await;
        let (lines, _guard) = Lines::capture();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let addr = client.local_addr()?;
        let lo = loopback()?;
        let config = Config::try_parse_from(["dora", "--v4-addr", "127.0.0.1:0"])?;
        let (tx, mut seen) = mpsc::channel(1);
        let mut reply = v4_msg(v4::MessageType::Offer);
        let data = vec![7; 70_000];
        reply
            .opts_mut()
            .insert(v4::DhcpOption::Unknown(v4::UnknownOption::new(
                224.into(),
                data,
            )));
        assert!(encode_v4_response(&reply, None)?.len() > 70_000);
        let mut server = Server::<v4::Message>::new(config, vec![lo.clone()])?;
        server.plugin::<TestPlugin<v4::Message>, _>(TestPlugin(reply, End::Reply));
        server.postresponse::<TestLog, _>(TestLog(tx));
        let service = server.into_service()?;
        let request = SerialMsg::from_msg(&v4_msg(v4::MessageType::Discover), addr)?;
        let meta = RecvMeta {
            addr,
            dst_local_ip: Some("127.0.0.1".parse()?),
            ifindex: lo.index,
            ..RecvMeta::default()
        };
        service.state.inc_live_msgs().await;
        let inner = RunInner {
            ctx: MsgContext::new(request, meta, service.state.clone())?,
            service: service.plugins.clone(),
            soc: Arc::new(service.create_socket().await?),
            udpstate: Arc::new(unix_udp_sock::UdpState::new()),
        };
        let duration = DHCPV4_REPLY_DURATION.with_label_values(&["offer"]);
        let counts = || {
            (
                SENT_TYPE_COUNT.offer.get(),
                duration.get_sample_count(),
                DHCPV4_BYTES_SENT.get(),
            )
        };
        let before = counts();
        lines.take();
        inner.run().await;
        assert_eq!(counts(), before);
        assert_eq!(service.state.live_msgs(), 0);
        assert_eq!(seen.recv().await, Some((false, None)));
        assert!(client.try_recv_from(&mut [0; 1500]).is_err());
        let logged = lines.take();
        assert_eq!(logged.len(), 1, "{logged:?}");
        for text in ["ERROR", "failed to send the reply", "Message too long"] {
            assert!(logged[0].contains(text), "{text}: {logged:?}");
        }
        Ok(())
    }

    /// A request from `addr` that gets `reply`, on a socket as the server opens it.
    async fn v4_inner(
        request: &v4::Message,
        reply: v4::Message,
        addr: SocketAddr,
    ) -> Result<RunInner<v4::Message>> {
        let lo = loopback()?;
        let config = Config::try_parse_from(["dora", "--v4-addr", "127.0.0.1:0"])?;
        let mut server = Server::<v4::Message>::new(config, vec![lo.clone()])?;
        server.plugin::<TestPlugin<v4::Message>, _>(TestPlugin(reply, End::Reply));
        let service = server.into_service()?;
        let meta = RecvMeta {
            addr,
            ifindex: lo.index,
            ..RecvMeta::default()
        };
        service.state.inc_live_msgs().await;
        Ok(RunInner {
            ctx: MsgContext::new(
                SerialMsg::from_msg(request, addr)?,
                meta,
                service.state.clone(),
            )?,
            service: service.plugins.clone(),
            soc: Arc::new(service.create_socket().await?),
            udpstate: Arc::new(unix_udp_sock::UdpState::new()),
        })
    }

    /// The limit is for large replies. Only those without a relay agent are overloaded.
    #[tokio::test]
    async fn link_limit_and_overload_only_without_a_relay_agent() -> Result<()> {
        let lo = loopback()?;
        let max = link::max_message(&lo.name)?;
        let addr = "127.0.0.1:68".parse()?;
        let mut reply = v4_msg(v4::MessageType::Offer);
        for code in 224..230 {
            let option = v4::UnknownOption::new(code.into(), vec![code; 120]);
            reply.opts_mut().insert(v4::DhcpOption::Unknown(option));
        }
        let bytes = encode_v4_response(&reply, None)?;
        let len = bytes.len();
        let (none, some) = ([0, 0, 0, 0], [192, 0, 2, 9]);
        for (giaddr, ciaddr) in [(none, none), (none, some), (some, none), (some, some)] {
            let what = format!("{giaddr:?} {ciaddr:?}");
            let mut request = v4_msg(v4::MessageType::Discover);
            request.set_giaddr(giaddr).set_ciaddr(ciaddr);
            let inner = v4_inner(&request, reply.clone(), addr).await?;
            let source = Source::Interface(lo.index);
            for (len, expected) in [(548, None), (549, Some(max)), (70_000, Some(max))] {
                let limit = inner.link_limit(&lo, &source, addr, len);
                assert_eq!(limit, expected, "{what} {len}");
            }

            for limit in [None, Some(len)] {
                let same = inner.fit_reply(&reply, bytes.clone(), limit);
                assert_eq!(same, (bytes.clone(), false), "{what}");
            }
            let (fitted, in_fragments) = inner.fit_reply(&reply, bytes.clone(), Some(len - 1));
            assert_eq!(in_fragments, giaddr == some, "{what}");
            assert_eq!(fitted == bytes, giaddr == some, "{what}");
        }
        Ok(())
    }

    /// If the MTU can't be read, there is no limit, and a line that says why.
    #[tokio::test]
    async fn unknown_mtu_is_logged() -> Result<()> {
        let addr = "127.0.0.1:68".parse()?;
        let msg = v4_msg(v4::MessageType::Discover);
        let inner = v4_inner(&msg, msg.clone(), addr).await?;
        let mut gone = loopback()?;
        gone.name = "no-such-if".to_owned();
        let source = Source::Interface(gone.index);
        let (lines, _guard) = Lines::capture();
        assert_eq!(inner.link_limit(&gone, &source, addr, 548), None);
        assert_eq!(lines.take(), Vec::<String>::new());
        for _ in 0..12 {
            assert_eq!(inner.link_limit(&gone, &source, addr, 549), None);
        }
        let logged = lines.take();
        assert_eq!(logged.len(), 10, "{logged:?}");
        for text in ["WARN", "\"no-such-if\"", "No such file or directory"] {
            assert!(logged[0].contains(text), "{text}: {logged:?}");
        }
        Ok(())
    }

    /// A reply that has no room for option 82 is counted and logged once it is sent.
    #[tokio::test]
    async fn omitted_relay_info_is_counted_when_sent() -> Result<()> {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        let _counters = COUNTERS.lock().await;
        let (lines, _guard) = Lines::capture();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let addr = client.local_addr()?;
        let no_addr = SocketAddr::new(addr.ip(), 0);
        let mut request = v4_msg(v4::MessageType::Discover);
        request
            .opts_mut()
            .insert(v4::DhcpOption::MaxMessageSize(576));
        let info = |len| {
            let mut info = RelayAgentInformation::default();
            info.insert(RelayInfo::AgentCircuitId(vec![0xc1; len]));
            v4::DhcpOption::RelayAgentInformation(info)
        };
        // as they are read from a request: of length 0, and with a sub-option that is cut off
        let empty = |data: &[u8]| -> Result<v4::DhcpOption> {
            let mut bytes = v4_msg(v4::MessageType::Discover).to_vec()?;
            assert_eq!(bytes.pop(), Some(255));
            bytes.extend([&[82, data.len() as u8][..], data, &[255]].concat());
            let msg = <v4::Message as Decodable>::from_bytes(&bytes)?;
            let info = msg.opts().get(v4::OptionCode::RelayAgentInformation);
            let info = info.context("no option 82")?.clone();
            assert!(info.to_vec()?.is_empty());
            Ok(info)
        };
        for (info, addr, omitted, line) in [
            (info(20), addr, 0, None),
            (empty(&[])?, addr, 0, None),
            (empty(&[1, 9, 0xc1])?, addr, 0, None),
            (
                info(250),
                addr,
                1,
                Some("relay agent information does not fit"),
            ),
            (info(250), no_addr, 0, Some("failed to send the reply")),
        ] {
            let mut reply = v4_msg(v4::MessageType::Offer);
            let data = v4::UnknownOption::new(224.into(), vec![7; 200]);
            reply.opts_mut().insert(v4::DhcpOption::Unknown(data));
            reply.opts_mut().insert(info.clone());
            let inner = v4_inner(&request, reply, addr).await?;
            lines.take();
            let before = DHCPV4_RELAY_INFO_OMITTED.get();
            inner.run().await;
            assert_eq!(DHCPV4_RELAY_INFO_OMITTED.get() - before, omitted);
            let logged = lines.take();
            assert_eq!(logged.len(), usize::from(line.is_some()), "{logged:?}");
            assert!(line.is_none_or(|line| logged[0].contains(line)));
            if addr != no_addr {
                let mut buf = [0; 1500];
                let received =
                    time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await??;
                let msg = <v4::Message as Decodable>::from_bytes(&buf[..received])?;
                let found = msg.opts().get(v4::OptionCode::RelayAgentInformation);
                let expected = omitted == 0 && !info.to_vec()?.is_empty();
                assert_eq!(found, expected.then_some(&info));
            }
        }
        Ok(())
    }

    /// A message from an interface that dora doesn't serve is dropped without a line
    /// in the log, since anyone there could cause it, and is no longer in flight.
    #[tokio::test]
    async fn unserved_interface_is_dropped_quietly() -> Result<()> {
        let (lines, _guard) = Lines::capture();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let addr = client.local_addr()?;
        let config = Config::try_parse_from(["dora", "--v4-addr", "127.0.0.1:0"])?;
        let (tx, mut seen) = mpsc::channel(1);
        let mut server = Server::<v4::Message>::new(config, vec![])?;
        let reply = v4_msg(v4::MessageType::Nak);
        server.plugin::<TestPlugin<v4::Message>, _>(TestPlugin(reply, End::Reply));
        server.postresponse::<TestLog, _>(TestLog(tx));
        let service = server.into_service()?;
        let request = SerialMsg::from_msg(&v4_msg(v4::MessageType::Request), addr)?;
        let meta = RecvMeta {
            addr,
            ifindex: 1,
            ..RecvMeta::default()
        };
        service.state.inc_live_msgs().await;
        let inner = RunInner {
            ctx: MsgContext::new(request, meta, service.state.clone())?,
            service: service.plugins.clone(),
            soc: Arc::new(UdpSocket::bind("127.0.0.1:0").await?),
            udpstate: Arc::new(unix_udp_sock::UdpState::new()),
        };
        inner.run().await;
        assert_eq!(service.state.live_msgs(), 0);
        assert!(client.try_recv_from(&mut [0; 1500]).is_err());
        assert!(seen.try_recv().is_err());
        assert_eq!(lines.take(), Vec::<String>::new());
        Ok(())
    }

    /// `UdpSocket` sets another mode when it is made. Without an interface, the socket is
    /// made as with several.
    #[tokio::test]
    async fn v6_socket_mode() -> Result<()> {
        for interfaces in [vec![], vec![loopback()?]] {
            let count = interfaces.len();
            let config = Config::try_parse_from(["dora", "--v6-addr", "[::1]:0"])?;
            let service = Server::<v6::Message>::new(config, interfaces)?.into_service()?;
            let soc = service.create_socket().await?;
            let mode = nix::sys::socket::getsockopt(&soc, MtuDiscoverV6)?;
            assert_eq!(mode, libc::IPV6_PMTUDISC_WANT, "{count} interfaces");
        }
        Ok(())
    }

    /// The kernel can grant less than it is asked for, up to twice `wmem_max`. In DHCPv4 the
    /// socket is made in another way if there is exactly one interface.
    #[tokio::test]
    async fn sockets_have_a_large_send_buffer() -> Result<()> {
        let max = std::fs::read_to_string("/proc/sys/net/core/wmem_max")?;
        let expected = (2 * max.trim().parse::<usize>()?).min(2 << 20);
        let lo = loopback()?;
        for interfaces in [vec![], vec![lo.clone()], vec![lo.clone(), lo]] {
            let count = interfaces.len();
            let v4 = v4_socket(interfaces.clone()).await?;
            let size = socket2::SockRef::from(&v4).send_buffer_size()?;
            assert!(size >= expected, "DHCPv4, {count} interfaces: {size}");

            // joining a group twice on one interface is an error
            if count == 2 {
                continue;
            }
            let config = Config::try_parse_from(["dora", "--v6-addr", "[::1]:0"])?;
            let service = Server::<v6::Message>::new(config, interfaces)?.into_service()?;
            let v6 = service.create_socket().await?;
            let size = socket2::SockRef::from(&v6).send_buffer_size()?;
            assert!(size >= expected, "DHCPv6, {count} interfaces: {size}");
        }
        Ok(())
    }

    /// A reply that has `len` bytes when it is encoded.
    fn v6_reply(len: usize) -> v6::Message {
        let mut msg = v6::Message::new(v6::MessageType::Reply);
        // the headers of the message and of the option have 4 bytes each
        let data = v6::UnknownOption::new(65_000.into(), vec![7; len - 8]);
        msg.opts_mut().insert(v6::DhcpOption::Unknown(data));
        msg
    }

    /// Answer a request with `reply`, on a socket as the server opens it for `lo`. The rest
    /// of the server has the interface `served`. Checks that the reply arrives whole and is
    /// counted once, or neither. Returns whether it arrived, and what was logged.
    async fn v6_send(reply: v6::Message, served: NetworkInterface) -> Result<(bool, Vec<String>)> {
        let _counters = COUNTERS.lock().await;
        let (lines, _guard) = Lines::capture();
        let client = tokio::net::UdpSocket::bind("[::1]:0").await?;
        let addr = client.local_addr()?;
        let bytes = encode_v6_response(&reply, None)?;
        let config = || Config::try_parse_from(["dora", "--v6-addr", "[::1]:0"]);
        let opener = Server::<v6::Message>::new(config()?, vec![loopback()?])?.into_service()?;
        let (tx, mut seen) = mpsc::channel(1);
        let ifindex = served.index;
        let mut server = Server::<v6::Message>::new(config()?, vec![served])?;
        server.plugin::<TestPlugin<v6::Message>, _>(TestPlugin(reply, End::Reply));
        server.postresponse::<TestLog, _>(TestLog(tx));
        let service = server.into_service()?;
        let meta = RecvMeta {
            addr,
            ifindex,
            ..RecvMeta::default()
        };
        let request = v6::Message::new(v6::MessageType::Request);
        service.state.inc_live_msgs().await;
        let inner = RunInner {
            ctx: MsgContext::new(
                SerialMsg::from_msg(&request, addr)?,
                meta,
                service.state.clone(),
            )?,
            service: service.plugins.clone(),
            soc: Arc::new(opener.create_socket().await?),
            udpstate: Arc::new(unix_udp_sock::UdpState::new()),
        };
        let duration = DHCPV6_REPLY_DURATION.with_label_values(&["reply"]);
        let counts = || {
            (
                V6_SENT_TYPE_COUNT.reply.get(),
                duration.get_sample_count(),
                DHCPV6_BYTES_SENT.get(),
            )
        };
        lines.take();
        let before = counts();
        inner.run().await;
        let after = counts();
        let logged = lines.take();

        // one byte more than the largest datagram
        let mut buf = vec![0; 65_528];
        let wait = Duration::from_millis(500);
        let arrived = match time::timeout(wait, client.recv(&mut buf)).await {
            Ok(len) => {
                assert!(buf[..len?] == bytes, "another reply arrived");
                let sent = (before.0 + 1, before.1 + 1, before.2 + bytes.len() as u64);
                assert_eq!(after, sent);
                assert_eq!(seen.recv().await, Some((true, Some(addr))));
                true
            }
            Err(_) => {
                assert_eq!(after, before);
                assert_eq!(seen.recv().await, Some((false, None)));
                false
            }
        };
        assert_eq!(service.state.live_msgs(), 0);
        Ok((arrived, logged))
    }

    /// What fits is sent without a line. What doesn't arrives too, up to the largest
    /// datagram there is, and a line says that it was sent in fragments.
    #[tokio::test]
    async fn v6_replies_above_the_mtu_are_sent() -> Result<()> {
        let lo = loopback()?;
        // 65,536 by default
        let mtu = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", lo.name))?;
        let limit = mtu.trim().parse::<usize>()? - 48;
        for (len, in_fragments) in [(limit, false), (limit + 1, true), (65_527, true)] {
            let (arrived, logged) = v6_send(v6_reply(len), lo.clone()).await?;
            assert!(arrived, "{len}: {logged:?}");
            assert_eq!(logged.len(), usize::from(in_fragments), "{len}: {logged:?}");
            let size = format!("reply of {len} bytes is larger than the MTU");
            for text in ["WARN", &size, "sent in fragments"] {
                assert!(logged.iter().all(|line| line.contains(text)), "{logged:?}");
            }
        }
        Ok(())
    }

    /// Fragments have their limit too: a UDP datagram can have 65,527 bytes in IPv6.
    #[tokio::test]
    async fn v6_reply_above_the_udp_limit() -> Result<()> {
        let (arrived, logged) = v6_send(v6_reply(65_528), loopback()?).await?;
        assert!(!arrived);
        assert_eq!(logged.len(), 1, "{logged:?}");
        for text in ["ERROR", "failed to send the reply", "Message too long"] {
            assert!(logged[0].contains(text), "{text}: {logged:?}");
        }
        Ok(())
    }

    /// The path MTU is for the log only: a reply is sent without it too. For small ones it
    /// isn't read.
    #[tokio::test]
    async fn v6_reply_is_sent_if_the_path_mtu_is_unknown() -> Result<()> {
        let mut gone = loopback()?;
        gone.name = "no-such-if".to_owned();
        for (len, lines) in [(1232, 0), (1233, 1)] {
            let (arrived, logged) = v6_send(v6_reply(len), gone.clone()).await?;
            assert!(arrived, "{len}: {logged:?}");
            assert_eq!(logged.len(), lines, "{len}: {logged:?}");
            for text in [
                "WARN",
                "can't read the MTU of the path to [::1]:",
                "can't bind to the interface: No such device",
            ] {
                assert!(logged.iter().all(|line| line.contains(text)), "{logged:?}");
            }
        }
        Ok(())
    }

    // No other test of this crate counts these message types as sent.
    run_test!(
        only_sent_v4_replies_are_recorded,
        v4::Message,
        v4_msg(v4::MessageType::Discover),
        v4_msg(v4::MessageType::Offer),
        (v4_unencodable(), "domain encoding error"),
        "127.0.0.1:0",
        SENT_TYPE_COUNT.offer,
        DHCPV4_BYTES_SENT,
        DHCPV4_REPLY_DURATION.with_label_values(&["offer"])
    );
    run_test!(
        only_sent_v6_replies_are_recorded,
        v6::Message,
        v6::Message::new(v6::MessageType::Solicit),
        v6::Message::new(v6::MessageType::Advertise),
        (v6_unencodable(), "trying to write more values"),
        "[::1]:0",
        V6_SENT_TYPE_COUNT.advertise,
        DHCPV6_BYTES_SENT,
        DHCPV6_REPLY_DURATION.with_label_values(&["advertise"])
    );
}
