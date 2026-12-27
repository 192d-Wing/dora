//! What surrounds the table of delegated prefixes: its state file, the control socket, the
//! probes, the filters, and the `bindings` command.
//!
//! The table itself belongs to the DHCPv6 task. File and socket have a thread each, which
//! only get copies, so relaying never waits for the disk or for whoever has connected. The
//! filters have one too, see [`crate::filter`].

use std::{
    future,
    io::{self, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::mpsc as sync,
    thread,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use relay_agent::{
    RelayV6,
    config::{NextHopChange, PrefixDelegation, V6, wire},
    iface::Interface,
    pd::{
        Pd,
        control::{self, ClientId, ControlSocket, Ipv6Net, Listed, Request, Response, Selector},
        filter::{Settings, State},
        probe::Probes,
        store::{self, Slot, Snapshot},
    },
};
use tokio::{
    sync::mpsc,
    time::{Interval, MissedTickBehavior, interval},
};
use tracing::{debug, error, info, warn};

use crate::filter::{self, Filter, View};

/// How often the table is saved if it changed, and old next hops are asked.
const TICK: Duration = Duration::from_secs(1);
/// How long the end of the program waits for the state file and the filters, and the control
/// socket after it can't accept a connection.
const PATIENCE: Duration = Duration::from_secs(5);
/// Saved bindings that don't fit the config and are logged one by one.
const MAX_PROBLEMS: usize = 10;

/// A request from the control socket.
pub struct Call {
    request: Request,
    /// who asks
    uid: u32,
    answer: sync::SyncSender<Answer>,
}

enum Answer {
    Response(Response),
    Bindings(Snapshot),
}

/// What there is to do for the table.
pub enum Event {
    Tick,
    Call(Call),
}

/// Exists only if the config has prefix delegation.
pub struct Bindings {
    timer: Interval,
    calls: mpsc::Receiver<Call>,
    slot: Slot,
    state_file: PathBuf,
    /// the writing thread ended
    written: sync::Receiver<()>,
    /// `None` with `next_hop_change: follow`
    probes: Option<Probes>,
    /// `None` if both filters are off
    filter: Option<Filter>,
    /// its file is removed at the end
    _socket: ControlSocket,
}

impl Bindings {
    /// Read the state file, and open everything. Must be called within a tokio runtime.
    pub fn start(
        config: &V6,
        interfaces: &[Interface],
        relay: &mut RelayV6,
    ) -> Result<Option<Self>> {
        let settings = Settings::new(config);
        let (Some(config), Some(pd)) = (
            &config.prefix_delegation,
            relay.pd().map(|pd| (pd, config.client_interfaces.iter())),
        ) else {
            return Ok(None);
        };
        let (pd, clients) = pd;
        // before the state file, so that no other relay agent is using that
        let me = control::own_uid().context("can't find out the user of this process")?;
        let socket = ControlSocket::open(&config.control_socket, me).with_context(|| {
            let path = config.control_socket.display();
            format!("prefix_delegation.control_socket: can't open {path}")
        })?;
        let slot = Slot::default();
        load(config, pd, &slot, (me, settings.is_some()))?;
        let probes = match config.next_hop_change {
            NextHopChange::Probe => {
                let names = clients.map(|client| client.name.clone()).collect();
                Some(Probes::new(names).context(
                    "prefix_delegation.next_hop_change: `probe`, the default, needs a raw socket, \
                     and with it CAP_NET_RAW and Linux 4.12; `follow` works without",
                )?)
            }
            NextHopChange::Follow => None,
        };
        // after everything else that can fail, except for threads
        let filter = settings.map(|settings| Filter::start(settings, interfaces, pd));
        let filter = filter.transpose()?;

        let (done, written) = sync::sync_channel(0);
        let (path, jobs) = (config.state_file.clone(), slot.clone());
        thread::Builder::new()
            .name("state-file".to_owned())
            .spawn(move || {
                store::write_all(&path, &jobs, store::save);
                drop(done);
            })?;
        let (caller, calls) = mpsc::channel(1);
        let listener = socket.listener()?;
        let view = filter.as_ref().map(Filter::view);
        thread::Builder::new()
            .name("control-socket".to_owned())
            .spawn(move || accept_all(&listener, me, &caller, view.as_ref()))?;

        let mut timer = interval(TICK);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Ok(Some(Self {
            timer,
            calls,
            slot,
            state_file: config.state_file.clone(),
            written,
            probes,
            filter,
            _socket: socket,
        }))
    }

    /// Wait until there is something to do, without `bindings` for ever. Cancel safe.
    pub async fn next(bindings: &mut Option<Self>) -> Event {
        let Some(this) = bindings else {
            return future::pending().await;
        };
        tokio::select! {
            _ = this.timer.tick() => Event::Tick,
            // the thread that has the sender doesn't end
            Some(call) = this.calls.recv() => Event::Call(call),
        }
    }

    /// Never waits.
    pub fn handle(&mut self, event: Event, pd: &mut Pd) {
        let (now, wall) = (Instant::now(), SystemTime::now());
        match event {
            Event::Tick => {
                if let Some(snapshot) = pd.tick(now, wall, &mut self.probes) {
                    self.slot.put(snapshot);
                }
                self.slot.watch(&self.state_file, now);
                if let Some(filter) = &mut self.filter {
                    filter.update(pd);
                }
            }
            Event::Call(Call {
                request,
                uid,
                answer,
            }) => {
                let result = match request {
                    Request::List => Answer::Bindings(pd.snapshot(now, wall)),
                    Request::Clear(selector) => Answer::Response(clear(pd, &selector, uid)),
                };
                // fails only if the thread has stopped waiting
                if answer.try_send(result).is_err() {
                    debug!("an answer for the control socket came too late");
                }
            }
        }
    }

    /// Take over the current interfaces and their addresses. Never waits.
    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        if let Some(filter) = &mut self.filter {
            filter.update_interfaces(interfaces);
        }
    }

    pub fn log_counters(&mut self) {
        if let Some(filter) = &mut self.filter {
            filter.log_counters();
        }
    }

    /// Save the last changes. To be called at the end: this waits, but not for ever.
    pub fn stop(&mut self, pd: &mut Pd) {
        if let Some(snapshot) = pd.last_snapshot(Instant::now(), SystemTime::now()) {
            self.slot.put(snapshot);
        }
        self.slot.stop();
        if let Some(filter) = &mut self.filter {
            filter.update(pd);
            filter.stop();
        }
        // for both together
        let start = Instant::now();
        let end = start.checked_add(PATIENCE).unwrap_or(start);
        if self.written.recv_timeout(PATIENCE) == Err(sync::RecvTimeoutError::Timeout) {
            error!("the state file is still not written; the last changes may be lost");
        }
        if let Some(filter) = &self.filter {
            filter.wait(end);
        }
    }
}

fn clear(pd: &mut Pd, selector: &Selector, uid: u32) -> Response {
    match pd.clear(selector) {
        Ok(removed) => {
            // not the client identifier, which is nowhere else in the log either
            let what = match selector {
                Selector::Prefix(prefix) => format!("prefix {prefix}"),
                Selector::Client(_) => "a client".to_owned(),
                Selector::Interface(name) => format!("interface {name}"),
                Selector::All => "all".to_owned(),
            };
            info!(uid, %what, removed, "bindings of delegated prefixes were cleared");
            Response::Cleared(removed)
        }
        Err(reason) => Response::Error(reason),
    }
}

/// Take over the bindings from before the restart, and see whether they can be saved. This
/// process runs as the user `me`. If the filters are off, remove their table if there is one.
fn load(
    config: &PrefixDelegation,
    pd: &mut Pd,
    slot: &Slot,
    (me, filtered): (u32, bool),
) -> Result<()> {
    let path = &config.state_file;
    let key = || format!("prefix_delegation.state_file: {}", path.display());
    let saved = store::load(path, me).map_err(|reason| {
        anyhow!(
            "{}: can't be used: {reason}. Without it, nobody knows which prefixes are delegated \
             until the clients renew them. To accept that, move the file away",
            key()
        )
    })?;
    // Saved before the table is made, so that none is forgotten. Without that note no process is
    // started: a host that never had filters needn't have `nft`.
    pd.set_nft_table(filtered || saved.nft_table && !filter::remove());
    let (now, wall) = (Instant::now(), SystemTime::now());
    let (problems, expired) = pd.restore(saved, now, wall);
    for problem in problems.iter().take(MAX_PROBLEMS) {
        warn!("a saved binding is dropped: {problem}");
    }
    if problems.len() > MAX_PROBLEMS {
        warn!(dropped = problems.len(), "more saved bindings are dropped");
    }
    let Some(snapshot) = pd.snapshot_if_changed(now, wall) else {
        return Ok(());
    };
    let restored = snapshot.bindings.len();
    info!(
        restored,
        expired,
        dropped = problems.len(),
        "read the bindings of delegated prefixes"
    );
    match store::save(path, &snapshot) {
        Ok(()) => Ok(()),
        // Relaying is more important. The thread tries again.
        Err(err) if store::is_disk_error(&err) => {
            warn!(path = %path.display(), %err, "can't write the state file now");
            slot.put(snapshot);
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("{}: can't be written", key())),
    }
}

/// Answer one connection after the other, as long as the program runs.
fn accept_all(listener: &UnixListener, me: u32, calls: &mpsc::Sender<Call>, filter: Option<&View>) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) = answer(&stream, me, calls, filter) {
                    debug!(%err, "a connection to the control socket failed");
                }
            }
            Err(err) => {
                warn!(%err, "can't accept connections to the control socket; trying again");
                thread::sleep(PATIENCE);
            }
        }
    }
}

fn answer(
    stream: &UnixStream,
    me: u32,
    calls: &mpsc::Sender<Call>,
    filter: Option<&View>,
) -> io::Result<()> {
    let uid = control::peer_uid(stream)?;
    // the mode of the socket already keeps others out
    if uid != 0 && uid != me {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    control::serve(stream, |request| {
        let (answer, answered) = sync::sync_channel(1);
        let call = Call {
            request,
            uid,
            answer,
        };
        let sent = calls.try_send(call).is_ok();
        match answered.recv_timeout(control::ANSWER_TIME) {
            Ok(Answer::Response(response)) => response,
            Ok(Answer::Bindings(snapshot)) => match filter {
                Some(filter) => Response::bindings(&snapshot, filter.states()),
                None => Response::bindings(&snapshot, |_| (None, None)),
            },
            Err(_) if sent => Response::Error("the relay agent doesn't answer".to_owned()),
            Err(_) => Response::Error("the relay agent is busy or stopping".to_owned()),
        }
    })
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// the prefixes that are delegated to clients, as the running relay agent knows them
    #[clap(subcommand)]
    Bindings(BindingsCommand),
}

#[derive(Subcommand, Debug)]
pub enum BindingsCommand {
    /// show them
    List {
        /// as JSON
        #[clap(long)]
        json: bool,
    },
    /// forget some; the server and the client aren't told
    Clear(Which),
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
pub struct Which {
    /// this prefix, as `list` shows it
    #[clap(long)]
    prefix: Option<Ipv6Net>,
    /// those of the client with this DUID, in hexadecimal
    #[clap(long)]
    client: Option<ClientId>,
    /// those on this client interface
    #[clap(long)]
    interface: Option<String>,
    /// all of them
    #[clap(long)]
    all: bool,
}

impl Which {
    fn selector(self) -> Result<Selector> {
        Ok(match self {
            Self {
                prefix: Some(prefix),
                ..
            } => Selector::Prefix(prefix.trunc()),
            Self {
                client: Some(client),
                ..
            } => Selector::Client(client),
            Self {
                interface: Some(name),
                ..
            } => Selector::Interface(name),
            Self { all: true, .. } => Selector::All,
            _ => bail!("nothing to clear"),
        })
    }
}

/// Run `dora-relay bindings`, with the config that the relay agent has.
pub fn run(command: Command, config: &wire::Config) -> Result<()> {
    let Command::Bindings(command) = command;
    let pd = config.prefix_delegation.as_ref();
    let path: &PathBuf = &pd
        .context("the config has no `prefix_delegation`, so there are no bindings")?
        .control_socket;
    let json = matches!(command, BindingsCommand::List { json: true });
    let request = match command {
        BindingsCommand::List { .. } => Request::List,
        BindingsCommand::Clear(which) => Request::Clear(which.selector()?),
    };
    let response = ask(path, &request)?;
    let mut text = match response {
        Response::Bindings(bindings) if json => control::json(&bindings)?,
        Response::Bindings(bindings) => table(&bindings),
        Response::Cleared(count) => format!("cleared {count}"),
        Response::Error(reason) => bail!("{reason}"),
    };
    text.push('\n');
    match io::stdout().write_all(text.as_bytes()) {
        // whoever reads it has seen enough
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn ask(path: &Path, request: &Request) -> Result<Response> {
    control::ask(path, request).with_context(|| {
        format!(
            "can't ask the relay agent through {}; it has to run, and only root and its own user \
             may ask",
            path.display()
        )
    })
}

fn state_text(state: Option<State>) -> String {
    let text = match state {
        Some(State::Active) => "active",
        Some(State::Pending) => "pending",
        Some(State::NoLinkLayer) => "no-link-layer",
        None => "-",
    };
    text.to_owned()
}

/// The columns of the filters are there only if a binding has a state for them.
fn table(bindings: &[Listed]) -> String {
    let ingress = bindings.iter().any(|b| b.ingress_filter.is_some());
    let loops = bindings.iter().any(|b| b.loop_filter.is_some());
    let mut head = vec![
        "PREFIX",
        "INTERFACE",
        "NEXT HOP",
        "SECONDS LEFT",
        "IAID",
        "LINK LAYER",
    ];
    head.extend(ingress.then_some("INGRESS FILTER"));
    head.extend(loops.then_some("LOOP FILTER"));
    head.push("CLIENT");
    let mut widths = vec![0; head.len()];
    let mut rows = vec![head.into_iter().map(str::to_owned).collect::<Vec<_>>()];
    rows.extend(bindings.iter().map(|binding| {
        let left = binding.remaining_lifetime;
        let mut row = vec![
            binding.prefix.to_string(),
            binding.interface.clone(),
            binding.next_hop.to_string(),
            left.map_or_else(|| "infinite".to_owned(), |left| left.to_string()),
            binding.iaid.to_string(),
            binding.link_layer.clone().unwrap_or_else(|| "-".to_owned()),
        ];
        row.extend(ingress.then(|| state_text(binding.ingress_filter)));
        row.extend(loops.then(|| state_text(binding.loop_filter)));
        row.push(binding.client.clone());
        row
    }));
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.len().max(*width);
        }
    }
    let lines = rows.iter().map(|row| {
        let cells = row.iter().zip(&widths);
        let cells: Vec<_> = cells
            .map(|(cell, width)| format!("{cell:width$}"))
            .collect();
        cells.join("  ").trim_end().to_owned()
    });
    lines.collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use std::{io::Read, net::Shutdown};

    use super::*;

    /// Whoever asks is told that the DHCPv6 task doesn't answer, before the time of the
    /// connection is over.
    #[test]
    fn no_answer() {
        let me = control::own_uid().unwrap();
        let (caller, mut calls) = mpsc::channel(1);
        for expected in ["the relay agent doesn't answer", "the relay agent is busy"] {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            theirs.write_all(b"\"list\"").unwrap();
            theirs.shutdown(Shutdown::Write).unwrap();
            // the first one stays in the channel, so the second finds that full
            answer(&ours, me, &caller, None).unwrap();
            drop(ours);
            let mut response = String::new();
            theirs.read_to_string(&mut response).unwrap();
            assert!(response.contains(expected), "{response}");
        }
        assert!(calls.try_recv().is_ok());
    }

    #[test]
    fn table_has_columns() {
        let listed = Listed {
            prefix: "2001:db8:4000::/56".parse().unwrap(),
            interface: "eth1".to_owned(),
            next_hop: "fe80::1".parse().unwrap(),
            client: "00030001020000000001".to_owned(),
            iaid: 7,
            link_layer: None,
            remaining_lifetime: None,
            ingress_filter: None,
            loop_filter: None,
        };
        let expected = "\
PREFIX              INTERFACE  NEXT HOP  SECONDS LEFT  IAID  LINK LAYER  CLIENT
2001:db8:4000::/56  eth1       fe80::1   infinite      7     -           00030001020000000001";
        assert_eq!(table(std::slice::from_ref(&listed)), expected);
        // only for a filter that is on
        let listed = Listed {
            loop_filter: Some(State::NoLinkLayer),
            ..listed
        };
        let expected = "\
PREFIX              INTERFACE  NEXT HOP  SECONDS LEFT  IAID  LINK LAYER  LOOP FILTER    CLIENT
2001:db8:4000::/56  eth1       fe80::1   infinite      7     -           no-link-layer  00030001020000000001";
        assert_eq!(table(&[listed]), expected);
    }
}
