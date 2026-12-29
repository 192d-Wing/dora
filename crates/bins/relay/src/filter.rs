//! Runs `nft`, which keeps the filters for delegated prefixes in the kernel: one process at a
//! time, on a thread of its own, so relaying never waits for it.
//!
//! The thread works from what has to be in the table and what is there, so nothing piles up
//! while `nft` is slow. If that fails, the table stays as it was: what is new stays blocked,
//! and nothing opens. It also stays when this program ends.

use std::{
    fmt, io,
    path::Path,
    pin::pin,
    process::Stdio,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc as sync,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use relay_agent::{
    iface::Interface,
    pd::filter::{self, Entry, Installed, Outline, Settings, State, Update, Wanted},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    runtime::{self, Runtime},
    sync::watch,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tracing::{debug, error, info, warn};

use crate::routes::Filters;

const NFT: &str = "/usr/sbin/nft";
/// How long one `nft` may take, and a second more for each [`BYTES_PER_SECOND`] of its script.
/// The largest table has about 3 MB. One with 2.5 MB took 2.4 seconds (measured), and has a
/// minute.
const LIMIT: Duration = Duration::from_secs(10);
const BYTES_PER_SECOND: usize = 50_000;
/// How long to wait for it after SIGKILL, until that is logged, and at the start given up.
const KILLED: Duration = Duration::from_secs(5);
/// How often to look whether the table is still there, and to try again after a failure.
const CHECK: Duration = Duration::from_secs(5);
/// The longest pause after an update. Up to that, it is as long as the update took, so that
/// clients that cause many can't keep a processor busy with `nft`.
const MAX_PAUSE: Duration = Duration::from_secs(1);
/// How long the end of the program waits for the thread after it was told to quit. That only
/// has to end one `nft` then, which takes milliseconds, unless the kernel is stuck. Together with
/// the time before, it is less than the 10 seconds that containers get for a stop.
const QUIT: Duration = Duration::from_secs(3);
/// What is kept of each output of `nft`. More than our table without its elements needs.
const MAX_OUTPUT: u64 = 64 * 1024;
/// What is logged of an error message.
const MAX_MESSAGE: usize = 200;

const NEEDS: &str = "prefix_delegation.ingress_filter and loop_filter, which `routes` switches \
                     on, need /usr/sbin/nft, CAP_NET_ADMIN and Linux 5.6";

/// Why `nft` hasn't done its work.
#[derive(Debug)]
enum Failure {
    /// It says no, so nothing has changed.
    Refused(String),
    /// It couldn't be started, or didn't end.
    Broken(String),
    /// It did, but then the table wasn't the one that we wrote.
    Foreign,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "nft refuses it: {reason}"),
            Self::Broken(reason) => f.write_str(reason),
            Self::Foreign => write!(
                f,
                "somebody else deleted or changed the nftables table {} while it was written",
                filter::TABLE
            ),
        }
    }
}

/// Read all of it, so that the writer doesn't wait, and keep the beginning.
async fn read(mut from: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut start = Vec::new();
    (&mut from).take(MAX_OUTPUT).read_to_end(&mut start).await?;
    tokio::io::copy(&mut from, &mut tokio::io::sink()).await?;
    Ok(start)
}

/// The first line of an error message, without control characters.
fn first_line(message: &[u8]) -> String {
    let message = String::from_utf8_lossy(message);
    let line = message.lines().next().unwrap_or("no reason given");
    line.chars()
        .take(MAX_MESSAGE)
        .flat_map(char::escape_debug)
        .collect()
}

/// Whether something already waits for messages to relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The whole program waits for `nft`, so that has to come to an end.
    Start,
    /// Only the thread for `nft` waits.
    Relaying,
}

/// Wait for `end`, that of a process after SIGKILL. At the start for up to [`KILLED`]: only a
/// kernel that is stuck keeps such a process. Returns whether it is gone.
async fn ended<T>(end: impl Future<Output = io::Result<T>>, phase: Phase) -> bool {
    let mut end = pin!(end);
    let mut result = timeout(KILLED, end.as_mut()).await;
    if result.is_err() && phase == Phase::Relaying {
        error!("nft doesn't end, even after SIGKILL; waiting, since only one may run at a time");
        result = Ok(end.await);
    }
    if let Ok(Err(err)) = &result {
        warn!(%err, "can't wait for the end of nft");
    }
    result.is_ok()
}

/// End it, and wait until it is gone. Returns `reason`, or that it isn't gone.
async fn kill(child: &mut Child, phase: Phase, reason: &str) -> Failure {
    if let Err(err) = child.start_kill() {
        warn!(%err, "can't kill nft");
    }
    Failure::Broken(if ended(child.wait(), phase).await {
        reason.to_owned()
    } else {
        format!("{reason}, but doesn't end, even after SIGKILL")
    })
}

fn limit(script: &str) -> Duration {
    let more = u64::try_from(script.len() / BYTES_PER_SECOND).unwrap_or(u64::MAX);
    LIMIT.saturating_add(Duration::from_secs(more))
}

/// Run `nft` with `script` as its input. Returns its output. It is killed after its [`limit`],
/// or if `quit` becomes true, and not even started if it is.
async fn nft(
    args: &[&str],
    script: &str,
    quit: &mut watch::Receiver<bool>,
    phase: Phase,
) -> Result<Vec<u8>, Failure> {
    let broken = |what: &str, err: io::Error| Failure::Broken(format!("can't {what} {NFT}: {err}"));
    // nobody would end it
    if *quit.borrow() {
        let reason = "nft isn't started any more, since the relay agent stops";
        return Err(Failure::Broken(reason.to_owned()));
    }
    let mut child = Command::new(NFT)
        .args(args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| broken("start", err))?;
    let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (Some(mut stdin), Some(stdout), Some(stderr)) = pipes else {
        return Err(kill(&mut child, phase, "nft has no pipes").await);
    };
    let work = async {
        let write = async move {
            // dropped at the end, which closes it
            stdin.write_all(script.as_bytes()).await
        };
        tokio::join!(write, read(stdout), read(stderr), child.wait())
    };
    let finished = tokio::select! {
        finished = timeout(limit(script), work) => finished.map_err(|_| "nft took too long and was killed"),
        _ = quit.wait_for(|quit| *quit) => Err("nft was killed, since the relay agent stops"),
    };
    let (written, output, message, status) = match finished {
        Ok(results) => results,
        Err(reason) => return Err(kill(&mut child, phase, reason).await),
    };
    let status = status.map_err(|err| broken("wait for", err))?;
    let message = message.map_err(|err| broken("read from", err))?;
    if !status.success() {
        let reason = format!("{} ({status})", first_line(&message));
        return Err(Failure::Refused(reason));
    }
    // an end without an error, but also without having read all of the script
    written.map_err(|err| broken("write to", err))?;
    output.map_err(|err| broken("read from", err))
}

/// Wait until `quit` becomes true. False if there is nobody any more who could say it.
async fn quits(quit: &mut watch::Receiver<bool>) -> bool {
    quit.wait_for(|quit| *quit).await.is_ok()
}

fn runtime() -> io::Result<Runtime> {
    runtime::Builder::new_current_thread().enable_all().build()
}

/// Run `nft` once at the start and wait for it, also within a runtime.
fn once(args: &[&str], script: &str) -> Result<(), Failure> {
    let run = || {
        let runtime = runtime().map_err(|err| Failure::Broken(err.to_string()))?;
        let (_go_on, mut quit) = watch::channel(false);
        let run = nft(args, script, &mut quit, Phase::Start);
        runtime.block_on(run).map(|_| ())
    };
    let result = thread::scope(|scope| scope.spawn(run).join());
    result.unwrap_or_else(|_| Err(Failure::Broken("the thread for nft failed".to_owned())))
}

/// Whether the kernel would accept the table. Changes nothing.
pub fn check(settings: &Settings, interfaces: &[Interface]) -> Result<()> {
    let wanted = Wanted {
        links: settings.links(interfaces, &filter::Links::default()),
        entries: Arc::default(),
    };
    let script = settings.complete(&wanted, Instant::now()).script;
    once(&["-c", "-f", "-"], &script).map_err(|err| anyhow!("{err}").context(NEEDS))
}

/// Remove the table that an earlier start with other settings has left. Returns whether that
/// worked.
pub fn remove() -> bool {
    match once(&["-f", "-"], &filter::remove()) {
        Ok(()) => {
            info!("removed the nftables table, since the filters are off now");
            true
        }
        Err(err) => {
            error!(
                %err,
                "can't remove the nftables table of an earlier start. If it is still there, it \
                 drops the traffic of clients. Remove it with `nft delete table {}`",
                filter::TABLE
            );
            false
        }
    }
}

/// Settings of this host that get in the way of the filters.
pub fn host_warnings(settings: &Settings) -> Vec<String> {
    settings.host_warnings(Path::new("/"))
}

/// What the thread tells the others.
#[derive(Debug, Default)]
struct Shared {
    installed: Mutex<Arc<Installed>>,
    failures: AtomicU64,
    /// how often the table was gone or changed
    restored: AtomicU64,
}

/// Tells what is in the table.
#[derive(Debug, Clone)]
pub struct View {
    settings: Arc<Settings>,
    shared: Arc<Shared>,
}

impl View {
    /// The states of both filters for each binding.
    pub fn states(&self) -> impl Fn(&Entry) -> (Option<State>, Option<State>) {
        let installed = self.shared.installed.lock();
        let installed = Arc::clone(&installed.unwrap_or_else(PoisonError::into_inner));
        let now = Instant::now();
        move |entry| self.settings.states(&installed, entry, now)
    }
}

/// The filters, as the DHCPv6 task sees them. Only [`Self::start`] and [`Self::stop`] wait.
pub struct Filter {
    view: View,
    /// `None` after the end
    wanted: Option<watch::Sender<Wanted>>,
    quit: watch::Sender<bool>,
    /// the thread ended
    ended: sync::Receiver<()>,
    /// It was logged that the thread ended too early.
    lost: bool,
    /// the counters that were logged last
    logged: (u64, u64),
}

impl Filter {
    /// Create the table. An error if that isn't possible.
    pub fn start(
        settings: Settings,
        interfaces: &[Interface],
        entries: Arc<[Entry]>,
    ) -> Result<Self> {
        for warning in host_warnings(&settings) {
            warn!("{warning}");
        }
        let settings = Arc::new(settings);
        let shared = Arc::<Shared>::default();
        let wanted = Wanted {
            links: settings.links(interfaces, &filter::Links::default()),
            entries,
        };
        let (quit, quitting) = watch::channel(false);
        let mut worker = Worker {
            settings: Arc::clone(&settings),
            wanted: wanted.clone(),
            installed: Arc::default(),
            listing: None,
            failing: false,
            shared: Arc::clone(&shared),
            quit: quitting,
            phase: Phase::Start,
        };
        let (wanted, changes) = watch::channel(wanted);
        let (done, ended) = sync::sync_channel(0);
        let (starting, started) = sync::sync_channel(1);
        let runtime = runtime()?;
        thread::Builder::new()
            .name("nft".to_owned())
            .spawn(move || {
                runtime.block_on(async {
                    let mut first = worker.update().await;
                    // `nft` works, and `run` tries again
                    if matches!(first, Err(Failure::Foreign)) {
                        worker.report(first);
                        first = Ok(());
                    }
                    let works = first.is_ok();
                    // fails only if nobody waits any more, and then the program ends
                    if starting.send(first).is_ok() && works {
                        worker.run(changes).await;
                    }
                });
                drop(done);
            })?;
        let first = started.recv().context("the thread for nft failed")?;
        first.map_err(|err| anyhow!("{err}").context(NEEDS))?;
        info!("filtering forwarded packets from the interfaces with delegated prefixes");
        Ok(Self {
            view: View { settings, shared },
            wanted: Some(wanted),
            quit,
            ended,
            lost: false,
            logged: (0, 0),
        })
    }

    pub fn view(&self) -> View {
        self.view.clone()
    }

    fn change(&mut self, change: impl FnOnce(&Settings, &mut Wanted) -> bool) {
        let Some(wanted) = &self.wanted else { return };
        if wanted.is_closed() && !std::mem::replace(&mut self.lost, true) {
            error!("the thread for nft failed; the filters don't change any more");
        }
        wanted.send_if_modified(|wanted| change(&self.view.settings, wanted));
    }

    /// For the thread that decides when the bindings get here. The filters end only after this
    /// is dropped.
    pub fn input(&self) -> Option<Filters> {
        let wanted = self.wanted.clone()?;
        Some(Filters {
            view: self.view(),
            wanted,
        })
    }

    pub fn update(&mut self, entries: Arc<[Entry]>) {
        self.change(|_, wanted| {
            wanted.entries = entries;
            true
        });
    }

    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        self.change(|settings, wanted| {
            let links = settings.links(interfaces, &wanted.links);
            let changed = links != wanted.links;
            wanted.links = links;
            changed
        });
    }

    /// Log the counters if they changed.
    pub fn log_counters(&mut self) {
        let shared = &self.view.shared;
        let failures = shared.failures.load(Relaxed);
        let restored = shared.restored.load(Relaxed);
        if self.logged != (failures, restored) {
            self.logged = (failures, restored);
            info!(failures, restored, "filters of delegated prefixes");
        }
    }

    /// Have the last changes written. The table stays.
    pub fn stop(&mut self) {
        self.wanted = None;
    }

    /// Wait for the end after [`Self::stop`], up to `end`.
    pub fn wait(&self, end: Instant) {
        let left = end.saturating_duration_since(Instant::now());
        if self.ended.recv_timeout(left) != Err(sync::RecvTimeoutError::Timeout) {
            return;
        }
        error!(
            "nft still runs, or the kernel is still changing routes; the last changes of the \
             filters may be missing"
        );
        // no process stays behind, unless not even SIGKILL ends it
        self.quit.send_replace(true);
        if self.ended.recv_timeout(QUIT) == Err(sync::RecvTimeoutError::Timeout) {
            error!("the thread for nft can't be ended");
        }
    }
}

/// Lives on the thread.
struct Worker {
    settings: Arc<Settings>,
    wanted: Wanted,
    installed: Arc<Installed>,
    /// The table without its elements, as `nft` showed it after we made it. `None` if it isn't
    /// known what is there: then the table is written as a whole.
    listing: Option<Vec<u8>>,
    failing: bool,
    shared: Arc<Shared>,
    quit: watch::Receiver<bool>,
    phase: Phase,
}

impl Worker {
    /// Rules and sets with their handles, which are others if somebody makes the table again.
    async fn list(&mut self) -> Result<Vec<u8>, Failure> {
        let family_and_name = filter::TABLE.split(' ');
        let args = ["-a", "-s", "-t", "list", "table"].into_iter();
        let args: Vec<_> = args.chain(family_and_name).collect();
        nft(&args, "", &mut self.quit, self.phase).await
    }

    fn set_installed(&mut self, installed: Arc<Installed>) {
        let shared = self.shared.installed.lock();
        *shared.unwrap_or_else(PoisonError::into_inner) = Arc::clone(&installed);
        self.installed = installed;
    }

    async fn apply(&mut self, update: Update) -> Result<(), Failure> {
        let args = ["-f", "-"];
        nft(&args, &update.script, &mut self.quit, self.phase).await?;
        self.set_installed(Arc::new(update.installed));
        Ok(())
    }

    /// Make the table what it has to be, if it isn't.
    async fn update(&mut self) -> Result<(), Failure> {
        if self.listing.is_some() {
            let now = Instant::now();
            let changes = self.settings.changes(&self.installed, &self.wanted, now);
            let Some(update) = changes else {
                return Ok(());
            };
            if !update.whole {
                match self.apply(update).await {
                    Err(Failure::Refused(reason)) => {
                        debug!(reason, "can't change the table; writing it as a whole");
                    }
                    Err(broken) => {
                        // It isn't known how far it came.
                        self.listing = None;
                        return Err(broken);
                    }
                    Ok(()) => return Ok(()),
                }
            }
        }
        self.listing = None;
        let update = self.settings.complete(&self.wanted, Instant::now());
        let ours = Outline::of(&update.script);
        self.apply(update).await?;
        let listing = self.list().await?;
        self.accept(&ours, listing)
    }

    /// Take `listing` as what the table has to look like from now on. Since it was written,
    /// somebody else can have changed it: a firewall that is loaded again, for example. That
    /// must not pass for ours.
    fn accept(&mut self, ours: &Outline, listing: Vec<u8>) -> Result<(), Failure> {
        if Outline::of(&String::from_utf8_lossy(&listing)) != *ours {
            self.set_installed(Arc::default());
            return Err(Failure::Foreign);
        }
        self.listing = Some(listing);
        Ok(())
    }

    /// Whether the table is still the one we made.
    async fn check(&mut self) {
        if self.listing.is_none() {
            return;
        }
        match self.list().await {
            Ok(listing) if self.listing.as_ref() == Some(&listing) => return,
            Ok(_) | Err(Failure::Refused(_)) => {
                self.shared.restored.fetch_add(1, Relaxed);
                error!(
                    "somebody else deleted or changed the nftables table {}; creating it again. \
                     Meanwhile packets with any source can have passed",
                    filter::TABLE
                );
                self.set_installed(Arc::default());
            }
            Err(broken) => self.report(Err(broken)),
        }
        self.listing = None;
    }

    /// Log a failure once, until it works again.
    fn report(&mut self, result: Result<(), Failure>) {
        match result {
            Ok(()) => {
                if std::mem::replace(&mut self.failing, false) {
                    info!("the filters of delegated prefixes are up to date again");
                }
            }
            Err(err) => {
                let counter = match err {
                    Failure::Foreign => &self.shared.restored,
                    Failure::Refused(_) | Failure::Broken(_) => &self.shared.failures,
                };
                counter.fetch_add(1, Relaxed);
                if std::mem::replace(&mut self.failing, true) {
                    debug!(%err, "still can't change the filters of delegated prefixes");
                } else {
                    error!(
                        %err,
                        "can't change the filters of delegated prefixes. With `ingress_filter`, \
                         the traffic of clients with new or renewed prefixes is or will be \
                         dropped. Trying again"
                    );
                }
            }
        }
    }

    /// Runs until `wanted` is closed, or `quit` becomes true. Each turn waits for a change or for
    /// the timer.
    async fn run(&mut self, mut wanted: watch::Receiver<Wanted>) {
        self.phase = Phase::Relaying;
        let mut timer = interval(CHECK);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let (stop, checked) = tokio::select! {
                changed = wanted.changed() => (changed.is_err(), false),
                _ = timer.tick() => {
                    self.check().await;
                    (false, true)
                }
                // whoever has the sender of `wanted` can hang
                true = quits(&mut self.quit) => return,
            };
            self.wanted = wanted.borrow_and_update().clone();
            // after a failure only from time to time, and at the end
            if self.failing && !checked && !stop {
                continue;
            }
            let start = Instant::now();
            let result = self.update().await;
            self.report(result);
            if stop {
                return;
            }
            let pause = start.elapsed().min(MAX_PAUSE);
            tokio::select! {
                // an error if there is nobody any more who could say it
                _ = self.quit.wait_for(|quit| *quit) => return,
                () = sleep(pause) => {}
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::{
        future::{pending, ready},
        sync::{Arc, atomic::Ordering::Relaxed},
        time::{Duration, Instant},
    };

    use relay_agent::{
        config::{V6, wire},
        iface::{AddressV6, Interface},
        pd::filter::{Entry, Links, Outline, Settings, Wanted},
    };
    use tokio::sync::watch;

    use super::{
        Failure, KILLED, LIMIT, Phase, Shared, View, Worker, ended, first_line, limit, nft, runtime,
    };

    const CONFIG: &str = "
upstream_interfaces: [eth0]
prefix_delegation: {ingress_filter: true}
v6: {servers: [{address: '2001:db8:f::10'}]}
client_interfaces:
  - name: eth1
    v6:
      prefix_delegation:
        allowed: [{prefix: '2001:db8:4000::/40', min_length: 56, max_length: 56}]
";

    /// Filters that have these entries.
    pub fn view(config: &V6, host: &[Interface], entries: &[Entry]) -> View {
        let settings = Settings::new(config).unwrap();
        let wanted = Wanted {
            links: settings.links(host, &Links::default()),
            entries: entries.into(),
        };
        let installed = settings.complete(&wanted, Instant::now()).installed;
        let shared = Shared::default();
        *shared.installed.lock().unwrap() = Arc::new(installed);
        View {
            settings: Arc::new(settings),
            shared: Arc::new(shared),
        }
    }

    pub fn iface(name: &str, net: &str) -> Interface {
        Interface {
            name: name.to_owned(),
            index: 1,
            loopback: false,
            ethernet: true,
            point_to_point: false,
            v4: vec![],
            v6: vec![AddressV6 {
                net: net.parse().unwrap(),
                flags: 0,
            }],
            mtu: None,
        }
    }

    /// A reload of the firewall right after the table was written: what `nft` lists then isn't
    /// taken as the table that has to be there.
    #[test]
    fn a_foreign_listing() {
        let host = [
            iface("eth0", "2001:db8::2/64"),
            iface("eth1", "2001:db8:1::1/64"),
        ];
        let config = wire::Config::parse(CONFIG).unwrap().validate(&host);
        let settings = Settings::new(&config.unwrap().v6.unwrap()).unwrap();
        let wanted = Wanted {
            links: settings.links(&host, &Links::default()),
            entries: Arc::default(),
        };
        let update = settings.complete(&wanted, Instant::now());
        let (_quit, quit) = watch::channel(false);
        let mut worker = Worker {
            settings: Arc::new(settings),
            wanted: wanted.clone(),
            installed: Arc::default(),
            listing: None,
            failing: false,
            shared: Arc::default(),
            quit,
            phase: Phase::Relaying,
        };
        let ours = Outline::of(&update.script);
        let installed = Arc::new(update.installed);
        let is_up_to_date = |worker: &Worker| {
            let changes = worker
                .settings
                .changes(&worker.installed, &wanted, Instant::now());
            changes.is_none()
        };
        let foreign = "table inet dora_relay {\n\tchain boot {\n\t}\n}\n";
        for turn in 1..4 {
            worker.set_installed(Arc::clone(&installed));
            assert!(is_up_to_date(&worker));
            let result = worker.accept(&ours, foreign.into());
            assert!(matches!(result, Err(Failure::Foreign)));
            // so it is written as a whole again, but only by the timer
            assert!(worker.listing.is_none() && !is_up_to_date(&worker));
            worker.report(result);
            assert!(worker.failing);
            assert_eq!(worker.shared.restored.load(Relaxed), turn);
        }
        assert_eq!(worker.shared.failures.load(Relaxed), 0);

        worker.set_installed(installed);
        let result = worker.accept(&ours, update.script.clone().into());
        assert!(result.is_ok());
        assert_eq!(worker.listing, Some(update.script.into_bytes()));
        worker.report(result);
        assert!(!worker.failing && is_up_to_date(&worker));
    }

    /// Nothing at the start waits for ever.
    #[test]
    fn a_process_that_never_ends() {
        runtime().unwrap().block_on(async {
            for phase in [Phase::Start, Phase::Relaying] {
                assert!(ended(ready(Ok(())), phase).await);
            }
            let start = Instant::now();
            assert!(!ended(pending::<std::io::Result<()>>(), Phase::Start).await);
            assert!(start.elapsed() >= KILLED);
            // later, another one could run at the same time
            let waiting = ended(pending::<std::io::Result<()>>(), Phase::Relaying);
            let longer = KILLED + Duration::from_secs(1);
            assert!(tokio::time::timeout(longer, waiting).await.is_err());
        });
    }

    /// Once the relay agent stops, no `nft` is started and nothing is waited for.
    #[test]
    fn nothing_after_quit() {
        let host = [
            iface("eth0", "2001:db8::2/64"),
            iface("eth1", "2001:db8:1::1/64"),
        ];
        let config = wire::Config::parse(CONFIG).unwrap().validate(&host);
        let settings = Settings::new(&config.unwrap().v6.unwrap()).unwrap();
        let (quit, quitting) = watch::channel(true);
        let (_wanted, changes) = watch::channel(Wanted::default());
        let mut worker = Worker {
            settings: Arc::new(settings),
            wanted: Wanted::default(),
            installed: Arc::default(),
            // `check` begins with a list
            listing: Some(vec![]),
            failing: false,
            shared: Arc::default(),
            quit: quitting.clone(),
            phase: Phase::Relaying,
        };
        runtime().unwrap().block_on(async {
            let mut quitting = quitting;
            let result = nft(&["--version"], "", &mut quitting, Phase::Relaying).await;
            let Err(Failure::Broken(reason)) = result else {
                panic!("{result:?}");
            };
            assert!(reason.contains("isn't started"), "{reason}");
            // although the channel with the bindings is still open
            let run = tokio::time::timeout(Duration::from_secs(1), worker.run(changes));
            run.await.unwrap();
        });
        // None if it sees `quit` first. Otherwise only the one in `check`, and the one in `update`.
        let failures = worker.shared.failures.load(Relaxed);
        assert!([0, 2].contains(&failures), "{failures}");
        drop(quit);
    }

    #[test]
    fn a_message_for_the_log() {
        assert_eq!(first_line(b""), "no reason given");
        assert_eq!(
            first_line(b"Error: a\x1b[1m\"\nadd x"),
            "Error: a\\u{1b}[1m\\\""
        );
        assert_eq!(first_line(&[b'x'; 5000]).len(), 200);
        assert_eq!(first_line(&[0xff, b'a']), "\u{fffd}a");
    }

    #[test]
    fn more_time_for_more() {
        assert_eq!(limit(""), LIMIT);
        assert_eq!(limit(&" ".repeat(2_500_000)).as_secs(), 60);
    }
}
