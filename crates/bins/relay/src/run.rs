use std::{
    io,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use clap::Parser;
use relay_agent::{
    Config, Relay,
    config::ClientReply,
    iface,
    socket::{BUFFER_SIZE, DhcpSocket, PacketSocket, Sockets, needed_wmem_max},
};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{self, MissedTickBehavior},
};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// How often the interfaces and their addresses are read again.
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
}

pub fn main() -> Result<()> {
    let args = Args::parse();
    let filter = EnvFilter::try_new(&args.dora_log).context("invalid log level")?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let path = args.config_path.display();
    let yaml = std::fs::read_to_string(&args.config_path)
        .with_context(|| format!("can't read the config {path}"))?;
    let interfaces = iface::interfaces().context("can't read the interfaces of this host")?;
    let config =
        Config::new(&yaml, &interfaces).with_context(|| format!("invalid config {path}"))?;
    let warnings = config.warnings(&interfaces);
    if args.check {
        for warning in &warnings {
            println!("warning: {warning}");
        }
        println!("{path} is valid");
        return Ok(());
    }

    for warning in &warnings {
        warn!("{warning}");
    }

    // one task, so messages wait nowhere but in the receive buffer of the socket
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(relay(config, interfaces))
}

fn open_sockets(config: &Config) -> Result<Sockets> {
    let udp = DhcpSocket::bind().context(
        "can't open UDP port 67; it needs CAP_NET_BIND_SERVICE, and no DHCP server or other relay \
         agent on this host",
    )?;
    let packet = match config.v4.client_reply {
        ClientReply::Unicast => Some(PacketSocket::open().context(
            "v4.client_reply: `unicast` needs a packet socket, and with it CAP_NET_RAW; `broadcast` \
             works without",
        )?),
        ClientReply::Broadcast => None,
    };

    let send_buffer = udp.send_buffer().context("can't read SO_SNDBUF")?;
    if let Some(needed) = needed_wmem_max(send_buffer, config.v4.servers.len()) {
        warn!(
            send_buffer,
            needed_wmem_max = needed,
            "the send buffer is small for this many servers: while some of them are down, messages \
             to the others can be lost; raise net.core.wmem_max"
        );
    }
    Ok(Sockets { udp, packet })
}

/// Whether the socket can't be used any more, so that trying again is pointless.
fn is_fatal(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT | libc::EINVAL)
    )
}

async fn relay(config: Config, interfaces: Vec<iface::Interface>) -> Result<()> {
    let sockets = open_sockets(&config)?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut interface_timer = time::interval(INTERFACE_INTERVAL);
    interface_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut counter_timer = time::interval(COUNTER_INTERVAL);
    counter_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        servers = ?config.v4.servers,
        "dora-relay started"
    );
    let mut relay = Relay::new(config, &interfaces, Instant::now());
    let mut buf = vec![0; BUFFER_SIZE];
    // Runs until a signal or until the socket is unusable. Every turn waits for an
    // event, and after another receive error for `RECEIVE_RETRY`, so it can't spin.
    let result = loop {
        tokio::select! {
            _ = terminate.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            _ = interface_timer.tick() => match iface::interfaces() {
                Ok(interfaces) => relay.update_interfaces(&interfaces),
                Err(err) => warn!(%err, "can't read the interfaces; keeping the last state"),
            },
            _ = counter_timer.tick() => relay.log_counters(),
            received = sockets.udp.recv(&mut buf) => match received {
                Ok((len, meta)) => {
                    if let Some(message) = buf.get_mut(..len) {
                        relay.handle(message, &meta, Instant::now(), &sockets);
                    }
                }
                Err(err) if is_fatal(&err) => {
                    break Err(err).context("the UDP socket is unusable");
                }
                Err(err) => {
                    error!(%err, "can't receive; trying again");
                    time::sleep(RECEIVE_RETRY).await;
                }
            },
        }
    };
    relay.log_counters();
    info!("dora-relay stopped");
    result
}
