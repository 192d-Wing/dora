//! Keeps the routes for delegated prefixes, on a thread of its own: relaying never waits for
//! the kernel.
//!
//! The thread also decides when the filters get the bindings, since a route has to end before
//! its filter entry, and to begin after it. It works from what has to be there and what is
//! there, so nothing piles up while the kernel is slow. The routes stay when this program ends.

use std::{
    path::Path,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc as sync,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Error, Result, anyhow};
use relay_agent::{
    iface::Interface,
    pd::{
        control,
        filter::{Entry, State as FilterState, Wanted as Filtered},
        netlink::RouteSocket,
        routes::{self, Failure, Kernel, Links, Origin, Routes, Settings, States},
    },
};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::{bindings::PATIENCE, filter};

/// How often to look whether our routes are still there, and to try again after a failure. If
/// a link was down, they come back after that.
const CHECK: Duration = Duration::from_secs(5);
/// How often to look for routes of others, and to try again what the kernel has refused.
const CHECK_ALL: Duration = Duration::from_secs(60);
/// How long to remove routes, and then as long again to install them, before looking whether the
/// bindings are others by now, and what is in the table. Lists come on top: one of the table at
/// the beginning, if it is due, and one of our routes at the end, with its changes. On a very slow
/// machine each can take seconds.
const TURN: Duration = Duration::from_secs(1);
/// How long the start may work on routes in all. It can take up to two answers of the kernel
/// longer. What is left then is done while relaying, or at the next start.
const START: Duration = Duration::from_secs(10);
/// How long the thread begins new turns after it was told to stop. With the last one, that leaves
/// the filters some of the time that there is for a stop, unless lists are very slow: the
/// assertion doesn't count those.
const STOP: Duration = Duration::from_secs(2);
const _: () = assert!(STOP.as_secs() + 2 * TURN.as_secs() < PATIENCE.as_secs());

const NEEDS: &str = "prefix_delegation.routes needs CAP_NET_ADMIN";

/// Whether routes can be changed. Changes nothing.
pub fn check(settings: &Settings) -> Result<()> {
    routes::probe(&mut RouteSocket::default(), settings).map_err(|err| explain(&err))
}

/// The kernel says no if the capability is missing. If it doesn't answer, that isn't the reason.
fn explain(failure: &Failure) -> Error {
    anyhow!("{failure}").context(match failure {
        Failure::Refused(_) => NEEDS,
        _ => "prefix_delegation.routes: can't find out whether routes can be changed",
    })
}

/// Settings of this host with which routes have no effect.
pub fn host_warnings(settings: &Settings) -> Vec<String> {
    settings.host_warnings(Path::new("/"))
}

/// When the start has to be done with the routes.
pub fn start_end() -> Instant {
    after(Instant::now(), START)
}

/// Remove the routes of earlier starts with other settings, until `end`. Returns which there can
/// be from now on.
pub fn remove_old(saved: &[Origin], current: Option<Origin>, end: Instant) -> Vec<Origin> {
    routes::remove_old(&mut RouteSocket::default(), saved, current, end)
}

/// What has to be in the table.
#[derive(Debug, Clone, Default)]
struct Wanted {
    entries: Arc<[Entry]>,
    links: Links,
    /// Until when to finish, if the program ends.
    stop: Option<Instant>,
}

/// What the thread and the others tell each other.
#[derive(Debug, Default)]
struct Shared {
    /// and whether it is new
    wanted: Mutex<(Wanted, bool)>,
    changed: Condvar,
    states: Mutex<Arc<States>>,
    failures: AtomicU64,
    restored: AtomicU64,
    refused: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // whole values are written, so none is ever half done
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Wait for a change, or up to `pause`. Returns whether there was one.
    fn next(&self, pause: Duration) -> (Wanted, bool) {
        let guard = lock(&self.wanted);
        let waited = self
            .changed
            .wait_timeout_while(guard, pause, |(_, new)| !*new);
        let (mut guard, _) = waited.unwrap_or_else(PoisonError::into_inner);
        let new = std::mem::take(&mut guard.1);
        (guard.0.clone(), new)
    }
}

/// Tells what the kernel has for each binding.
#[derive(Debug, Clone, Default)]
pub struct View {
    filter: Option<filter::View>,
    routes: Option<Arc<Shared>>,
}

impl View {
    pub fn new(filter: Option<filter::View>, routes: Option<&Handle>) -> Self {
        Self {
            filter,
            routes: routes.map(|routes| Arc::clone(&routes.shared)),
        }
    }

    pub fn states(&self) -> impl Fn(&Entry) -> control::States {
        let filter = self.filter.as_ref().map(filter::View::states);
        let routes = self.routes.as_ref();
        let routes = routes.map(|shared| Arc::clone(&lock(&shared.states)));
        move |entry| {
            let filters = filter.as_ref().map(|states| states(entry));
            let (ingress_filter, loop_filter) = filters.unwrap_or_default();
            control::States {
                ingress_filter,
                loop_filter,
                route: routes.as_ref().map(|states| states.of(entry)),
            }
        }
    }
}

/// The filters, as this thread sees them.
pub struct Filters {
    pub view: filter::View,
    pub wanted: watch::Sender<Filtered>,
}

/// The thread, as the DHCPv6 task sees it. Only [`Self::wait`] waits.
pub struct Handle {
    settings: Settings,
    shared: Arc<Shared>,
    /// the thread ended
    ended: sync::Receiver<()>,
    /// It was logged that the thread ended too early.
    lost: bool,
    logged: [u64; 5],
}

impl Handle {
    fn change(&mut self, change: impl FnOnce(&Settings, &mut Wanted) -> bool) {
        if !self.lost && self.ended.try_recv() == Err(sync::TryRecvError::Disconnected) {
            self.lost = true;
            error!("the thread for routes failed; routes and filters don't change any more");
        }
        let mut wanted = lock(&self.shared.wanted);
        if change(&self.settings, &mut wanted.0) {
            wanted.1 = true;
            self.shared.changed.notify_one();
        }
    }

    pub fn update(&mut self, entries: Arc<[Entry]>) {
        self.change(|_, wanted| {
            wanted.entries = entries;
            true
        });
    }

    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        self.change(|settings, wanted| {
            let links = settings.links(interfaces);
            let changed = links != wanted.links;
            wanted.links = links;
            changed
        });
    }

    /// Log the counters if they changed.
    pub fn log_counters(&mut self) {
        let shared = &self.shared;
        let (active, conflicts) = lock(&shared.states).count();
        let size = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        let failures = shared.failures.load(Relaxed);
        let restored = shared.restored.load(Relaxed);
        let refused = shared.refused.load(Relaxed);
        let now = [size(active), size(conflicts), failures, restored, refused];
        if self.logged != now {
            self.logged = now;
            info!(
                active,
                conflicts, failures, restored, refused, "routes of delegated prefixes"
            );
        }
    }

    /// Have the last changes made. The routes stay.
    pub fn stop(&mut self) {
        let end = after(Instant::now(), STOP);
        self.change(|_, wanted| {
            wanted.stop = Some(end);
            true
        });
    }

    /// Wait for the end after [`Self::stop`], up to `end`.
    pub fn wait(&self, end: Instant) {
        let left = end.saturating_duration_since(Instant::now());
        if self.ended.recv_timeout(left) == Err(sync::RecvTimeoutError::Timeout) {
            error!("the kernel is still changing routes; the last changes may be missing");
        }
    }
}

/// Lives on the thread.
pub struct Worker<K> {
    routes: Routes<K>,
    settings: Settings,
    wanted: Wanted,
    /// what the filters got last
    passed: Arc<[Entry]>,
    failing: bool,
    /// The kernel refuses to remove routes.
    refusing: bool,
    /// when the next binding ends
    next_end: Option<Instant>,
    /// when to look again at our routes, and at all
    check: Instant,
    check_all: Instant,
}

fn after(now: Instant, time: Duration) -> Instant {
    now.checked_add(time).unwrap_or(now)
}

impl Worker<RouteSocket> {
    /// Remove the routes without a binding. To be called before the filters are there: until
    /// then those of the last start are. Takes until `end`; the thread does the rest. An error if
    /// routes can't be changed.
    pub fn new(
        settings: Settings,
        interfaces: &[Interface],
        entries: Arc<[Entry]>,
        end: Instant,
    ) -> Result<Self> {
        check(&settings)?;
        for warning in host_warnings(&settings) {
            warn!("{warning}");
        }
        let kernel = RouteSocket::default();
        Ok(Self::with(kernel, settings, interfaces, entries, end))
    }
}

impl<K: Kernel + Send + 'static> Worker<K> {
    fn with(
        kernel: K,
        settings: Settings,
        interfaces: &[Interface],
        entries: Arc<[Entry]>,
        end: Instant,
    ) -> Self {
        let now = Instant::now();
        let mut this = Self {
            routes: Routes::new(kernel, settings.clone(), now),
            wanted: Wanted {
                entries: Arc::clone(&entries),
                links: settings.links(interfaces),
                stop: None,
            },
            settings,
            // the filters start with these
            passed: entries,
            failing: false,
            refusing: false,
            next_end: None,
            check: now,
            check_all: now,
        };
        let removed = this.routes.look(true, end).and_then(|()| {
            let entries = &this.wanted.entries;
            this.routes.remove_ended(entries, end)
        });
        let now = Instant::now();
        match removed {
            Ok(_) => {
                // each turn removes what is left
                this.check = after(now, CHECK);
                this.check_all = after(now, CHECK_ALL);
            }
            Err(err) => warn!(%err, "can't read or remove the routes of delegated prefixes yet"),
        }
        this
    }

    pub fn spawn(self, filters: Option<Filters>) -> Result<Handle> {
        let shared = Arc::new(Shared {
            wanted: Mutex::new((self.wanted.clone(), true)),
            ..Shared::default()
        });
        let (done, ended) = sync::sync_channel(0);
        let handle = Handle {
            settings: self.settings.clone(),
            shared: Arc::clone(&shared),
            ended,
            lost: false,
            logged: [0; 5],
        };
        thread::Builder::new()
            .name("routes".to_owned())
            .spawn(move || {
                self.run(&shared, filters.as_ref());
                // the filters can end only after this
                drop(filters);
                drop(done);
            })?;
        info!("installing routes for delegated prefixes");
        Ok(handle)
    }

    /// Runs until `stop` is set. Each turn waits for a change or for the pause to end.
    fn run(mut self, shared: &Shared, filters: Option<&Filters>) {
        let mut pause = routes::PAUSE;
        loop {
            let (wanted, new) = shared.next(pause);
            self.wanted = wanted;
            let result = self.turn(filters);
            let next = match result {
                Some(Ok(_)) => self.next_end.map_or(self.check, |end| end.min(self.check)),
                _ => self.check,
            };
            let now = Instant::now();
            // after a failure there is nothing to do until the next check
            let unfinished = matches!(result, Some(Ok(false)));
            let next = next.saturating_duration_since(now);
            pause = routes::pause(pause, new, !unfinished, next);
            if let Some(end) = self.wanted.stop {
                pause = pause.min(end.saturating_duration_since(now));
            }
            if let Some(result) = result {
                self.report(shared, result);
            }
            *lock(&shared.states) = Arc::new(self.routes.states().clone());
            shared.restored.store(self.routes.restored, Relaxed);
            shared.refused.store(self.routes.refused, Relaxed);
            if self
                .wanted
                .stop
                .is_some_and(|end| !unfinished || now >= end)
            {
                self.log_undone();
                return;
            }
        }
    }

    /// At the end: what the next start has to do.
    fn log_undone(&self) {
        let (entries, _) = routes::live(&self.wanted.entries, Instant::now());
        let (to_remove, to_install) = self.routes.undone(&entries);
        if self.failing || to_remove > 0 || to_install > 0 {
            error!(
                to_remove,
                to_install,
                "the relay agent stops before all routes of delegated prefixes are up to date. \
                 Those that are there end with their lifetime; the next start does the rest"
            );
        }
    }

    /// Returns whether everything is done. After a failure it is tried only from time to time,
    /// and at the end; `None` if not now.
    fn turn(&mut self, filters: Option<&Filters>) -> Option<Result<bool, Failure>> {
        let start = Instant::now();
        let later = self.failing && start < self.check && self.wanted.stop.is_none();
        let result = (!later).then(|| self.work(filters, start));
        if !matches!(result, Some(Ok(_))) {
            // the filters don't have to wait for a kernel that doesn't answer about routes
            self.pass(filters);
        }
        if matches!(result, Some(Err(_))) {
            // it isn't known what is there
            self.check = after(Instant::now(), CHECK);
            self.check_all = self.check;
        }
        result
    }

    fn work(&mut self, filters: Option<&Filters>, start: Instant) -> Result<bool, Failure> {
        self.routes.set_links(self.wanted.links.clone());
        let all = start >= self.check_all;
        let looks = all || start >= self.check;
        if looks {
            self.routes.look(all, after(start, routes::LIST_TIME))?;
        }
        // However long that took, there is time for changes before the next one.
        let now = Instant::now();
        if looks {
            self.check = after(now, CHECK);
        }
        if all {
            self.check_all = after(now, CHECK_ALL);
            self.routes.renew_log(now);
        }
        let (entries, next_end) = routes::live(&self.wanted.entries, now);
        self.next_end = next_end;
        let end = after(now, TURN);
        let in_time = self.routes.remove_ended(&entries, end)?;
        self.pass(filters);
        if !in_time {
            return Ok(false);
        }
        let states = filters.map(|filters| filters.view.states());
        let ready = |entry: &Entry| {
            let (ingress, loops) = states.as_ref().map(|of| of(entry)).unwrap_or_default();
            ![ingress, loops].contains(&Some(FilterState::Pending))
        };
        // on a slow machine, the time until here can be as long as a turn
        let end = after(Instant::now(), TURN);
        let done = self.routes.update(&entries, ready, all, end)?;
        Ok(done && !self.routes.states().is_waiting())
    }

    /// Log a failure once, until it works again.
    fn report(&mut self, shared: &Shared, result: Result<bool, Failure>) {
        let failed = result.is_err();
        let before = std::mem::replace(&mut self.failing, failed);
        match result {
            Err(err) => {
                shared.failures.fetch_add(1, Relaxed);
                if before {
                    debug!(%err, "still can't change the routes of delegated prefixes");
                } else {
                    error!(
                        %err,
                        "can't change the routes of delegated prefixes. Those that are there end \
                         with their lifetime. Trying again"
                    );
                }
            }
            Ok(_) if before => info!("the routes of delegated prefixes can be changed again"),
            Ok(_) => {}
        }
        // each turn tries all of them again
        match self.refusal(failed) {
            Some(Err(reason)) => error!(
                reason,
                "can't remove a route of a delegated prefix. It ends with its lifetime, and its \
                 filter entry stays until then. Trying again"
            ),
            Some(Ok(())) => info!("routes of delegated prefixes can be removed again"),
            None => {}
        }
    }

    /// Why the kernel refuses to remove routes, or that it doesn't any more. Only if that is new.
    fn refusal(&mut self, failed: bool) -> Option<std::result::Result<(), String>> {
        match self.routes.take_refusal() {
            Some(reason) => {
                let before = std::mem::replace(&mut self.refusing, true);
                (!before).then_some(Err(reason))
            }
            None if failed => None,
            None => std::mem::take(&mut self.refusing).then_some(Ok(())),
        }
    }

    /// Give the filters the present bindings, and keep those that have ended but still have a
    /// route.
    fn pass(&mut self, filters: Option<&Filters>) {
        let wanted = &self.wanted.entries;
        if Arc::ptr_eq(&self.passed, wanted) {
            return;
        }
        let entries = self.routes.with_unremoved(wanted, &self.passed);
        if entries != self.passed
            && let Some(filters) = filters
        {
            filters.wanted.send_modify(|wanted| {
                wanted.entries = Arc::clone(&entries);
            });
        }
        self.passed = entries;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use relay_agent::{
        config::{V6, wire},
        iface::Interface,
        pd::{
            control,
            filter::{Entry, Wanted as Filtered},
            routes::{Change, Failure, Kernel, Route, Settings, State},
        },
    };
    use tokio::sync::watch;

    use super::{Filters, NEEDS, Shared, View, Worker, explain, lock};
    use crate::filter::tests::{iface, view};

    const CONFIG: &str = "
upstream_interfaces: [eth0]
prefix_delegation: {routes: {}}
v6: {servers: [{address: '2001:db8:f::10'}]}
client_interfaces:
  - name: eth1
    v6:
      prefix_delegation:
        allowed: [{prefix: '2001:db8:4000::/40', min_length: 56, max_length: 56}]
";

    fn host() -> [Interface; 2] {
        [
            iface("eth0", "2001:db8::2/64"),
            iface("eth1", "2001:db8:1::1/64"),
        ]
    }

    fn config() -> V6 {
        let config = wire::Config::parse(CONFIG).unwrap().validate(&host());
        config.unwrap().v6.unwrap()
    }

    fn entry() -> Entry {
        Entry {
            prefix: "2001:db8:4000::/56".parse().unwrap(),
            client: 0,
            next_hop: "fe80::1".parse().unwrap(),
            link_layer: None,
            expires: None,
        }
    }

    #[derive(Default)]
    struct Table {
        routes: Vec<Route>,
        /// says no to every deletion
        refuses: bool,
        /// For each deletion that worked: how many bindings the filters had been given.
        deleted: Vec<usize>,
    }

    /// A routing table that also sees what the filters get.
    #[derive(Clone)]
    struct Fake {
        table: Arc<Mutex<Table>>,
        filtered: watch::Receiver<Filtered>,
    }

    impl Fake {
        fn given(&self) -> usize {
            self.filtered.borrow().entries.len()
        }

        fn routes(&self) -> usize {
            lock(&self.table).routes.len()
        }
    }

    impl Kernel for Fake {
        fn list(
            &mut self,
            _: u32,
            _: Option<u8>,
            _: Instant,
            found: impl FnMut(Route),
        ) -> Result<bool, Failure> {
            lock(&self.table).routes.iter().copied().for_each(found);
            Ok(true)
        }

        fn change(&mut self, change: Change, _: u32, route: &Route) -> Result<(), Failure> {
            let mut table = lock(&self.table);
            if change != Change::Delete {
                table.routes.push(*route);
                return Ok(());
            }
            if table.refuses {
                return Err(Failure::Refused("no".to_owned()));
            }
            table.routes.retain(|other| other != route);
            table.deleted.push(self.given());
            Ok(())
        }
    }

    /// A thread for one binding that hasn't begun, and its table. `ready` is whether the filters
    /// have the entry.
    fn worker(ready: bool) -> (Worker<Fake>, Filters, Fake) {
        let entries: Arc<[Entry]> = vec![entry()].into();
        let (wanted, filtered) = watch::channel(Filtered {
            entries: Arc::clone(&entries),
            ..Filtered::default()
        });
        let config = config();
        let installed = if ready { &entries[..] } else { &[] };
        let filters = Filters {
            view: view(&config, &host(), installed),
            wanted,
        };
        let fake = Fake {
            table: Arc::default(),
            filtered,
        };
        let settings = Settings::new(&config).unwrap();
        let end = Instant::now() + Duration::from_secs(3600);
        let worker = Worker::with(fake.clone(), settings, &host(), entries, end);
        (worker, filters, fake)
    }

    /// Only the last bindings count, and nothing is queued.
    #[test]
    fn the_last_change_counts() {
        let shared = Shared::default();
        for count in [1, 2] {
            let mut wanted = lock(&shared.wanted);
            wanted.0.entries = vec![entry(); count].into();
            wanted.1 = true;
        }
        let long = Duration::from_secs(60);
        let (wanted, new) = shared.next(long);
        assert_eq!((wanted.entries.len(), new), (2, true));
        let start = Instant::now();
        let (wanted, new) = shared.next(Duration::from_millis(10));
        assert_eq!((wanted.entries.len(), new), (2, false));
        assert!(start.elapsed() < long);
    }

    /// `list` shows nothing about what is off.
    #[test]
    fn states_in_the_list() {
        let states = View::default().states()(&entry());
        assert_eq!(states, control::States::default());
        let view = View {
            filter: None,
            routes: Some(Arc::default()),
        };
        assert_eq!(view.states()(&entry()).route, Some(State::Pending));
    }

    #[test]
    fn why_it_cannot_start() {
        let refused = Failure::Refused("not permitted".to_owned());
        assert_eq!(
            format!("{:#}", explain(&refused)),
            format!("{NEEDS}: {refused}")
        );
        let broken = Failure::Broken("no answer".to_owned());
        let text = format!("{:#}", explain(&broken));
        assert!(!text.contains("CAP_NET_ADMIN") && text.ends_with("no answer"));
    }

    /// The route begins after its filter entry.
    #[test]
    fn waits_for_the_filters() {
        for ready in [false, true] {
            let (mut worker, filters, fake) = worker(ready);
            assert_eq!(worker.turn(Some(&filters)), Some(Ok(ready)));
            assert_eq!(fake.routes(), usize::from(ready));
        }
    }

    /// The route ends before its filter entry. If the kernel refuses to remove it, the entry
    /// stays, and that is logged once.
    #[test]
    fn goes_before_the_filter_entry() {
        let (mut worker, filters, fake) = worker(true);
        assert_eq!(worker.turn(Some(&filters)), Some(Ok(true)));
        lock(&fake.table).refuses = true;
        worker.wanted.entries = Arc::default();
        let mut refusals = Vec::new();
        for _ in 0..3 {
            assert_eq!(worker.turn(Some(&filters)), Some(Ok(true)));
            assert_eq!((fake.routes(), fake.given()), (1, 1));
            refusals.push(worker.refusal(false));
        }
        let reason = Failure::Refused("no".to_owned()).to_string();
        assert_eq!(refusals, [Some(Err(reason)), None, None]);
        // a turn that has failed says nothing about it
        assert_eq!(worker.refusal(true), None);

        lock(&fake.table).refuses = false;
        assert_eq!(worker.turn(Some(&filters)), Some(Ok(true)));
        assert_eq!((fake.routes(), fake.given()), (0, 0));
        // the filters still had the entry then
        assert_eq!(lock(&fake.table).deleted, [1]);
        assert_eq!(worker.refusal(false), Some(Ok(())));
        assert_eq!(worker.refusal(false), None);
    }

    /// At a stop the thread goes on while there is work, but only until its time is over.
    #[test]
    fn the_end() {
        for ready in [true, false] {
            let (mut worker, filters, fake) = worker(ready);
            let start = Instant::now();
            let time = Duration::from_millis(if ready { 3_600_000 } else { 300 });
            worker.wanted.stop = Some(start + time);
            let shared = Shared {
                wanted: Mutex::new((worker.wanted.clone(), true)),
                ..Shared::default()
            };
            worker.run(&shared, Some(&filters));
            assert_eq!(start.elapsed() < time, ready);
            assert_eq!(fake.routes(), usize::from(ready));
        }
    }
}
