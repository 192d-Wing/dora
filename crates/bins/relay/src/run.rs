use std::{
    io,
    net::IpAddr,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use relay_agent::{
    Config, Relay, RelayV6,
    config::{ClientReply, V4, V6, wire},
    iface::{self, Interface},
    pd::{filter::Settings, routes as pd_routes},
    socket::{BUFFER_SIZE, DhcpSocket, PacketSocket, Sockets, needed_wmem_max},
    socket_v6::{ControlBuffer, SocketsV6},
    tap::{READ_INTERVAL, Taps},
    v6::ALL_DHCP_SERVERS,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
    task::JoinSet,
    time::{self, Interval, MissedTickBehavior},
};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::{
    bindings::{self, Bindings, Event},
    filter, routes,
};

/// How often the interfaces and their addresses are read again, and an unusable socket
/// is replaced.
const INTERFACE_INTERVAL: Duration = Duration::from_secs(5);
/// How often the counters are logged, if they changed.
const COUNTER_INTERVAL: Duration = Duration::from_secs(300);
/// The pause after an error on receiving.
const RECEIVE_RETRY: Duration = Duration::from_millis(100);

#[derive(Parser, Debug)]
#[clap(name = "dora-relay", version, about = "DHCP relay agent", long_about = None)]
struct Args {
    /// path to the config of the relay agent
    #[clap(
        short,
        long,
        global = true,
        env = "DORA_RELAY_CONFIG",
        default_value = "/etc/dora-relay/relay.yaml"
    )]
    config_path: PathBuf,
    /// set the log level. All valid RUST_LOG arguments are accepted
    #[clap(long, env = "DORA_LOG", default_value = "info")]
    dora_log: String,
    /// validate the config against the interfaces of this host, and exit
    #[clap(long)]
    check: bool,
    #[clap(subcommand)]
    command: Option<bindings::Command>,
}

pub fn main() -> Result<()> {
    let args = Args::parse();
    let path = args.config_path.display();
    let invalid = || format!("invalid config {path}");
    let read = || {
        let yaml = std::fs::read_to_string(&args.config_path)
            .with_context(|| format!("can't read the config {path}"))?;
        wire::Config::parse(&yaml).with_context(invalid)
    };
    if let Some(command) = args.command {
        return bindings::run(command, &read()?);
    }
    let filter = EnvFilter::try_new(&args.dora_log).context("invalid log level")?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = read()?;
    let interfaces =
        read_interfaces(config.v6.is_some()).context("can't read the interfaces of this host")?;
    let config = config.validate(&interfaces).with_context(invalid)?;
    let warnings = config.warnings(&interfaces);
    if args.check {
        for warning in &warnings {
            println!("warning: {warning}");
        }
        if let Some(settings) = config.v6.as_ref().and_then(Settings::new) {
            for warning in filter::host_warnings(&settings) {
                println!("warning: {warning}");
            }
            filter::check(&settings, &interfaces).with_context(invalid)?;
        }
        if let Some(settings) = config.v6.as_ref().and_then(pd_routes::Settings::new) {
            for warning in routes::host_warnings(&settings) {
                println!("warning: {warning}");
            }
            routes::check(&settings).with_context(invalid)?;
        }
        println!("{path} is valid");
        return Ok(());
    }

    for warning in &warnings {
        warn!("{warning}");
    }

    let interfaces = match &config.v4 {
        Some(v4) => read_mtu(v4, interfaces).context("can't read the MTU of an interface")?,
        None => interfaces,
    };
    // One task for each protocol, so messages wait nowhere but in the receive buffer of
    // its socket.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(relay(config, interfaces))
}

/// The interfaces, with their IPv6 addresses only if those are needed: DHCPv4 alone
/// doesn't depend on whether they can be read.
fn read_interfaces(v6: bool) -> io::Result<Vec<Interface>> {
    let mut interfaces = iface::interfaces()?;
    if v6 {
        iface::read_v6(&mut interfaces)?;
    }
    Ok(interfaces)
}

/// Add the MTU of the upstream interfaces, only if it is needed too.
fn read_mtu(config: &V4, mut interfaces: Vec<Interface>) -> io::Result<Vec<Interface>> {
    if config.needs_mtu() {
        iface::read_mtu(&mut interfaces, &config.upstream_interfaces)?;
    }
    Ok(interfaces)
}

fn open_sockets(config: &V4) -> Result<Sockets> {
    let udp = DhcpSocket::bind().context(
        "can't open UDP port 67; it needs CAP_NET_BIND_SERVICE, and no DHCP server or other relay \
         agent on this host",
    )?;
    let packet = match config.client_reply {
        ClientReply::Unicast => Some(PacketSocket::open().context(
            "v4.client_reply: `unicast` needs a packet socket, and with it CAP_NET_RAW; `broadcast` \
             works without",
        )?),
        ClientReply::Broadcast => None,
    };

    let send_buffer = udp.send_buffer().context("can't read SO_SNDBUF")?;
    check_send_buffer(ServiceV4::NAME, send_buffer, config.servers.len());
    Ok(Sockets { udp, packet })
}

/// The receiving socket and one for each client interface. The second value is whether
/// each has got one and is in the multicast group.
fn open_sockets_v6(config: &V6, relay: &RelayV6) -> Result<(SocketsV6, bool)> {
    let clients = config.client_interfaces.len();
    let needs = || {
        format!(
            "can't open UDP port 547; it needs CAP_NET_BIND_SERVICE, no DHCPv6 server or other \
             relay agent on this host, and a limit of open files above {clients}"
        )
    };
    let mut sockets = SocketsV6::open().with_context(needs)?;
    let complete = sockets
        .update_links(&relay.client_links())
        .with_context(needs)?
        & sockets.update_groups(&relay.client_indexes());

    let send_buffer = sockets.send_buffer().context("can't read SO_SNDBUF")?;
    check_send_buffer(ServiceV6::NAME, send_buffer, config.servers.len());
    Ok((sockets, complete))
}

fn check_send_buffer(protocol: &str, send_buffer: usize, servers: usize) {
    if let Some(needed) = needed_wmem_max(send_buffer, servers) {
        warn!(
            protocol,
            send_buffer,
            needed_wmem_max = needed,
            "the send buffer is small for this many servers: while some of them are down, messages \
             to the others can be lost; raise net.core.wmem_max"
        );
    }
}

/// Whether the socket can't be used any more, so that trying again is pointless.
fn is_fatal(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT | libc::EINVAL)
    )
}

/// One protocol: its relay agent and its sockets.
trait Service: Send + 'static {
    const NAME: &str;

    /// What [`Self::update_interfaces`] needs.
    fn read_interfaces(&self) -> io::Result<Vec<Interface>>;
    /// Close the sockets.
    fn close(&mut self);
    /// If the sockets are closed, open them again.
    fn reopen(&mut self) -> Result<()>;
    /// Wait for a message and process it. Cancel safe: what follows the wait is not
    /// interrupted. While the sockets are closed, no message comes.
    fn relay_one(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// After an error the sockets must not be used any more.
    fn update_interfaces(&mut self, interfaces: &[Interface]) -> Result<()>;
    fn log_counters(&mut self);
    /// Called once, when nothing more is relayed.
    fn stop(&mut self) {
        self.log_counters();
    }
}

struct ServiceV4 {
    config: V4,
    sockets: Option<Sockets>,
    relay: Relay,
}

impl ServiceV4 {
    fn new(config: V4, interfaces: &[Interface]) -> Result<Self> {
        Ok(Self {
            sockets: Some(open_sockets(&config)?),
            relay: Relay::new(config.clone(), interfaces, Instant::now()),
            config,
        })
    }
}

impl Service for ServiceV4 {
    const NAME: &str = "DHCPv4";

    fn read_interfaces(&self) -> io::Result<Vec<Interface>> {
        read_mtu(&self.config, read_interfaces(false)?)
    }

    fn close(&mut self) {
        self.sockets = None;
    }

    fn reopen(&mut self) -> Result<()> {
        if self.sockets.is_none() {
            self.sockets = Some(open_sockets(&self.config)?);
            info!("DHCPv4 is relayed again");
        }
        Ok(())
    }

    async fn relay_one(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let Some(sockets) = &self.sockets else {
            return std::future::pending().await;
        };
        let (len, meta) = sockets.udp.recv(buf).await?;
        if let Some(message) = buf.get_mut(..len) {
            self.relay.handle(message, &meta, Instant::now(), sockets);
        }
        Ok(())
    }

    fn update_interfaces(&mut self, interfaces: &[Interface]) -> Result<()> {
        self.relay.update_interfaces(interfaces);
        Ok(())
    }

    fn log_counters(&mut self) {
        self.relay.log_counters();
    }
}

struct ServiceV6 {
    config: V6,
    taps: Taps,
    tap_timer: Interval,
    sockets: Option<SocketsV6>,
    control: ControlBuffer,
    relay: RelayV6,
    /// the delegated prefixes, if they are to be known
    bindings: Option<Bindings>,
}

impl ServiceV6 {
    fn new(config: V6, interfaces: &[Interface]) -> Result<Self> {
        let mut relay = RelayV6::new(config.clone(), interfaces, Instant::now());
        // before the first message can arrive, so that its frame isn't missed
        let mut taps = Taps::default();
        taps.update(&relay.link_layer_links(), Instant::now())
            .with_context(|| {
                format!(
                    "client_interfaces[].v6.client_link_layer_address: `true`, the default, needs a \
                     packet socket on each client interface, and with it CAP_NET_RAW, and a limit of \
                     open files above {}; `false` works without",
                    config.client_interfaces.len().saturating_mul(2)
                )
            })?;
        let (sockets, complete) = open_sockets_v6(&config, &relay)?;
        ensure!(
            complete,
            "DHCPv6 can't be relayed on every client interface, see the warnings. A limit of \
             open files above their number is needed, for many interfaces a higher \
             net.core.optmem_max, and before Linux 5.7 CAP_NET_RAW"
        );
        // after the port, which only one relay agent can have
        let bindings = Bindings::start(&config, interfaces, &mut relay)?;
        let mut tap_timer = time::interval(READ_INTERVAL);
        tap_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Ok(Self {
            bindings,
            sockets: Some(sockets),
            control: ControlBuffer::default(),
            taps,
            tap_timer,
            relay,
            config,
        })
    }
}

impl ServiceV6 {
    fn handle_event(&mut self, event: Event) {
        if let (Some(bindings), Some(pd)) = (&mut self.bindings, self.relay.pd()) {
            bindings.handle(event, pd);
        }
    }
}

impl Service for ServiceV6 {
    const NAME: &str = "DHCPv6";

    fn read_interfaces(&self) -> io::Result<Vec<Interface>> {
        read_interfaces(true)
    }

    fn close(&mut self) {
        self.sockets = None;
    }

    fn reopen(&mut self) -> Result<()> {
        if self.sockets.is_none() {
            let (sockets, complete) = open_sockets_v6(&self.config, &self.relay)?;
            self.sockets = Some(sockets);
            // not an error, unlike at the start: `update_interfaces` tries again
            if complete {
                info!("DHCPv6 is relayed again");
            } else {
                info!("DHCPv6 is relayed again, but not on every client interface");
            }
        }
        Ok(())
    }

    async fn relay_one(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let received = async {
            match &self.sockets {
                Some(sockets) => {
                    let received = sockets.recv(buf, &mut self.control).await?;
                    Ok::<_, io::Error>((sockets, received))
                }
                None => std::future::pending().await,
            }
        };
        let (sockets, (len, meta)) = tokio::select! {
            received = received => received?,
            event = Bindings::next(&mut self.bindings) => {
                self.handle_event(event);
                return Ok(());
            }
            _ = self.tap_timer.tick(), if !self.taps.is_empty() => {
                self.taps.read(Instant::now());
                return Ok(());
            }
        };
        if let Some(message) = buf.get(..len) {
            let now = Instant::now();
            self.relay
                .handle(message, &meta, now, sockets, &mut self.taps);
        }
        Ok(())
    }

    fn update_interfaces(&mut self, interfaces: &[Interface]) -> Result<()> {
        self.relay.update_interfaces(interfaces);
        if let Some(bindings) = &mut self.bindings {
            bindings.update_interfaces(interfaces);
        }
        // Before the groups, as at the start. It has logged which link has no tap, once. This
        // runs again after `INTERFACE_INTERVAL`; until then, option 79 is missing there.
        let links = self.relay.link_layer_links();
        if let Err(err) = self.taps.update(&links, Instant::now()) {
            debug!(%err, "still can't see all link-layer addresses");
        }
        if let Some(sockets) = &mut self.sockets {
            // Both return whether every link is served. If not, they have logged which, and
            // this runs again after `INTERFACE_INTERVAL`.
            sockets
                .update_links(&self.relay.client_links())
                .context("UDP port 547 may not be ours alone")?;
            sockets.update_groups(&self.relay.client_indexes());
        }
        Ok(())
    }

    fn log_counters(&mut self) {
        self.relay.log_counters();
        if let Some(bindings) = &mut self.bindings {
            bindings.log_counters();
        }
    }

    fn stop(&mut self) {
        self.log_counters();
        if let (Some(bindings), Some(pd)) = (&mut self.bindings, self.relay.pd()) {
            bindings.stop(pd);
        }
    }
}

/// Relay one protocol until `stop` changes. If its sockets become unusable, that ends
/// it only if it is `alone`: otherwise the other one goes on, and this one tries to
/// open new ones.
async fn serve<S: Service>(
    mut service: S,
    alone: bool,
    mut stop: watch::Receiver<()>,
) -> Result<()> {
    let mut interface_timer = time::interval(INTERFACE_INTERVAL);
    interface_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut counter_timer = time::interval(COUNTER_INTERVAL);
    counter_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buf = vec![0; BUFFER_SIZE];
    // Runs until `stop` changes or, if `alone`, until the sockets are unusable. Every turn
    // waits for an event, and after another receive error for `RECEIVE_RETRY`, so it can't
    // spin. Closed sockets give no event until the interface timer opens new ones.
    let result = loop {
        tokio::select! {
            _ = stop.changed() => break Ok(()),
            _ = interface_timer.tick() => {
                let updated = match service.read_interfaces() {
                    Ok(interfaces) => service.update_interfaces(&interfaces),
                    Err(err) => {
                        warn!(
                            protocol = S::NAME,
                            %err,
                            "can't read the interfaces; keeping the last state"
                        );
                        Ok(())
                    }
                };
                if let Err(err) = updated {
                    service.close();
                    if alone {
                        break Err(err);
                    }
                    error!("{err:#}; opening new sockets");
                }
                if let Err(err) = service.reopen() {
                    error!("{err:#}; trying again");
                }
            }
            _ = counter_timer.tick() => service.log_counters(),
            received = service.relay_one(&mut buf) => match received {
                Ok(()) => {}
                Err(err) if is_fatal(&err) => {
                    if alone {
                        break Err(err).context("the UDP socket is unusable");
                    }
                    error!(protocol = S::NAME, %err, "the UDP socket is unusable; opening a new one");
                    service.close();
                }
                Err(err) => {
                    error!(protocol = S::NAME, %err, "can't receive; trying again");
                    time::sleep(RECEIVE_RETRY).await;
                }
            },
        }
    };
    service.stop();
    result
}

/// The servers, as they are logged.
fn servers(config: &Config) -> Vec<IpAddr> {
    let v4 = config.v4.iter().flat_map(|v4| &v4.servers);
    let v6 = config.v6.iter().flat_map(|v6| match &v6.servers[..] {
        [] => &[ALL_DHCP_SERVERS],
        servers => servers,
    });
    v4.map(|&addr| addr.into())
        .chain(v6.map(|&addr| addr.into()))
        .collect()
}

async fn relay(config: Config, interfaces: Vec<Interface>) -> Result<()> {
    let servers = servers(&config);
    let alone = config.v4.is_none() || config.v6.is_none();
    // open everything before anything is relayed: a failure ends the program
    let v4 = config.v4.map(|v4| ServiceV4::new(v4, &interfaces));
    let v4 = v4.transpose()?;
    let v6 = config.v6.map(|v6| ServiceV6::new(v6, &interfaces));
    let v6 = v6.transpose()?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        ?servers,
        "dora-relay started"
    );

    let (stop, stopped) = watch::channel(());
    let mut tasks = JoinSet::new();
    if let Some(v4) = v4 {
        tasks.spawn(serve(v4, alone, stopped.clone()));
    }
    if let Some(v6) = v6 {
        tasks.spawn(serve(v6, alone, stopped));
    }
    let mut result = tokio::select! {
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
        // none ends by itself, except with an error
        Some(ended) = tasks.join_next() => ended.context("a task failed").flatten(),
    };
    // fails only if no task is left that could stop
    let _ = stop.send(());
    while let Some(ended) = tasks.join_next().await {
        result = result.and(ended.context("a task failed").flatten());
    }
    info!("dora-relay stopped");
    result
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Its socket is unusable at first. Records what is called.
    struct Broken(Arc<Mutex<Vec<&'static str>>>, Socket);

    #[derive(PartialEq)]
    enum Socket {
        Unusable,
        Closed,
        New,
    }

    impl Service for Broken {
        const NAME: &str = "test";

        fn read_interfaces(&self) -> io::Result<Vec<Interface>> {
            Ok(vec![])
        }

        fn close(&mut self) {
            self.0.lock().unwrap().push("close");
            self.1 = Socket::Closed;
        }

        fn reopen(&mut self) -> Result<()> {
            if self.1 == Socket::Closed {
                self.0.lock().unwrap().push("reopen");
                self.1 = Socket::New;
            }
            Ok(())
        }

        async fn relay_one(&mut self, _: &mut [u8]) -> io::Result<()> {
            if self.1 != Socket::Unusable {
                return std::future::pending().await;
            }
            Err(io::Error::from_raw_os_error(libc::EBADF))
        }

        fn update_interfaces(&mut self, _: &[Interface]) -> Result<()> {
            Ok(())
        }

        fn log_counters(&mut self) {}
    }

    /// Alone, an unusable socket ends the program, so that a service manager can start
    /// it again. Otherwise only this protocol pauses.
    #[test]
    fn an_unusable_socket() {
        let calls = Arc::new(Mutex::new(vec![]));
        let run = |alone, limit| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let service = Broken(Arc::clone(&calls), Socket::Unusable);
            runtime.block_on(async {
                let (_stop, stopped) = watch::channel(());
                time::timeout(limit, serve(service, alone, stopped)).await
            })
        };
        let result = run(true, INTERFACE_INTERVAL);
        assert!(result.expect("it ends").is_err());
        assert!(calls.lock().unwrap().is_empty());

        let result = run(false, INTERFACE_INTERVAL + Duration::from_secs(2));
        assert!(result.is_err(), "it goes on");
        assert_eq!(*calls.lock().unwrap(), ["close", "reopen"]);
    }
}
