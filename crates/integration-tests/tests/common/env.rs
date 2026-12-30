use std::{
    env,
    process::{Child, Command, Stdio},
    thread,
};

use integration_tests::{bin_path, block_on};

/// Which store a test's dora processes run against.
#[derive(Debug)]
pub(crate) enum Backend {
    /// The split services (`dora-api` + `dora-v4`) on a transient Postgres
    /// database, schema applied by `dora-migrate` first.
    Postgres { db_name: String },
    /// The single-process `dora-embedded` binary on a redb file. The daemon
    /// runs under sudo, so the file is root-owned and cleaned up with sudo too.
    Redb { path: String },
}

impl Backend {
    /// A string unique to this test's processes that appears in their `-d`
    /// argument, so `pkill -f` can find the orphaned dora children.
    fn process_marker(&self) -> &str {
        match self {
            Backend::Postgres { db_name } => db_name,
            Backend::Redb { path } => path,
        }
    }
}

#[derive(Debug)]
pub(crate) struct DhcpServerEnv {
    // Postgres: one process per service (the API for the health endpoint and
    // the v4 server). Embedded: a single dora-embedded process.
    daemons: Vec<Child>,
    backend: Backend,
    config: String,
    /// where each DHCPv4 server listens; `dora-embedded` takes only the first
    v4_addrs: Vec<String>,
    /// also start `dora-v6`, on port 547; `dora-embedded` does if the config has `v6`
    v6: bool,
    /// where the output of `dora-embedded` goes, if not to that of the test
    log: Option<String>,
    netns: String,
    veth_cli: String,
    // veth_srv: String,
    // srv_ip: String,
}

/// The address the tests with a unicast client use.
const UNICAST_ADDR: &str = "0.0.0.0:9900";

impl DhcpServerEnv {
    pub(crate) fn start(
        config: &str,
        db: &str,
        netns: &str,
        veth_cli: &str,
        veth_srv: &str,
        srv_ip: &str,
    ) -> Self {
        Self::start_on(
            &[UNICAST_ADDR],
            config,
            db,
            netns,
            veth_cli,
            veth_srv,
            srv_ip,
        )
    }

    /// Like [`start`](Self::start), with one DHCPv4 server on each of
    /// `v4_addrs`, all on the same database. On port 67 the server replies as in
    /// production: broadcast, to the relay agent or to the client's address.
    pub(crate) fn start_on(
        v4_addrs: &[&str],
        config: &str,
        db: &str,
        netns: &str,
        veth_cli: &str,
        veth_srv: &str,
        srv_ip: &str,
    ) -> Self {
        Self::with_postgres(v4_addrs, config, db, netns, veth_cli).serve(veth_srv, srv_ip, || {})
    }

    /// The servers on port 67, with links and routes that `prepare` adds to the
    /// namespace before they start: they read the interfaces only then.
    pub(crate) fn start_with_links(
        embedded: bool,
        config: &str,
        name: &str,
        prepare: impl FnOnce(),
    ) -> Self {
        let (addr, netns, veth_cli) = ("0.0.0.0:67", "dora_test", "dhcpcli");
        let server = if embedded {
            Self::with_redb(addr, config, name, netns, veth_cli)
        } else {
            Self::with_postgres(&[addr], config, name, netns, veth_cli)
        };
        server.serve("dhcpsrv", "192.168.2.1", prepare)
    }

    /// `dora-embedded` on port 67 with its output in a file, for [`log`](Self::log).
    pub(crate) fn start_logged(config: &str, name: &str, prepare: impl FnOnce()) -> Self {
        let mut server = Self::with_redb("0.0.0.0:67", config, name, "dora_test", "dhcpcli");
        server.log = Some(format!("{}/{name}.log", env!("CARGO_TARGET_TMPDIR")));
        server.serve("dhcpsrv", "192.168.2.1", prepare)
    }

    /// What a server of [`start_logged`](Self::start_logged) has written.
    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.log.as_ref().expect("a log")).unwrap()
    }

    /// The same with a DHCPv6 server on port 547. The config needs `v6`.
    pub(crate) fn start_v6_logged(config: &str, name: &str, prepare: impl FnOnce()) -> Self {
        let mut server = Self::with_redb("0.0.0.0:67", config, name, "dora_test", "dhcpcli");
        server.log = Some(format!("{}/{name}.log", env!("CARGO_TARGET_TMPDIR")));
        server.v6 = true;
        server.serve("dhcpsrv", "192.168.2.1", prepare)
    }

    /// The servers of [`start_with_links`](Self::start_with_links) with a DHCPv6 server on
    /// port 547. The config needs `v6`.
    pub(crate) fn start_v6_with_links(
        embedded: bool,
        config: &str,
        name: &str,
        prepare: impl FnOnce(),
    ) -> Self {
        let (netns, veth_cli) = ("dora_test", "dhcpcli");
        let mut server = if embedded {
            Self::with_redb("0.0.0.0:67", config, name, netns, veth_cli)
        } else {
            Self::with_postgres(&[], config, name, netns, veth_cli)
        };
        server.v6 = true;
        server.serve("dhcpsrv", "192.168.2.1", prepare)
    }

    fn with_postgres(
        v4_addrs: &[&str],
        config: &str,
        db: &str,
        netns: &str,
        veth_cli: &str,
    ) -> Self {
        // Clean up any leftover resources from previous failed tests
        // This is necessary because if start() panics before returning Self,
        // Drop won't run and resources won't be cleaned up
        remove_test_veth_nics(veth_cli);
        remove_test_net_namespace(netns);

        // dora is Postgres-only, so provision a transient database for this test.
        // The harness creates it over the admin `DATABASE_URL` (localhost), while
        // the dora process — which runs inside the network namespace and cannot
        // reach the host's loopback — connects to the same server over the veth at
        // `DORA_TEST_DB_HOST` (the host side of the veth pair). Both addresses hit
        // the same Postgres, so the database created here is visible to dora.
        let db_name = pg_db_name(db);
        block_on(ip_manager::postgres::create_test_database(&db_name))
            .expect("failed to create test database");

        Self {
            daemons: Vec::new(),
            backend: Backend::Postgres { db_name },
            config: config.to_owned(),
            v4_addrs: v4_addrs.iter().map(ToString::to_string).collect(),
            v6: false,
            log: None,
            netns: netns.to_owned(),
            veth_cli: veth_cli.to_owned(),
            // veth_srv: veth_srv.to_owned(),
            // srv_ip: srv_ip.to_owned(),
        }
    }

    /// Create the namespace and its links, and start the services in it.
    ///
    /// `self` exists before any of that, so that it owns every resource from the
    /// earliest point. If any step below panics (a service dies at startup,
    /// readiness times out, migrate fails), unwinding drops it and its Drop
    /// tears down the netns/veth/DB and kills the daemons. Constructing Self
    /// only after readiness would leak all of that on the failure path.
    fn serve(mut self, veth_srv: &str, srv_ip: &str, prepare: impl FnOnce()) -> Self {
        create_test_net_namespace(&self.netns);
        create_test_veth_nics(&self.netns, srv_ip, &self.veth_cli, veth_srv);
        prepare();
        if let Backend::Postgres { db_name } = &self.backend {
            // schema first — the services assume it exists.
            run_migrate(&self.netns, &pg_url_for(db_name));
        }
        self.daemons = self.spawn_daemons();
        self.wait_ready();
        self
    }

    /// Like [`start`](Self::start), but runs the single-process `dora-embedded`
    /// binary on a fresh redb file (`name` keys the file) instead of the split
    /// Postgres services. No database to provision and no migrate step.
    pub(crate) fn start_embedded(
        config: &str,
        name: &str,
        netns: &str,
        veth_cli: &str,
        veth_srv: &str,
        srv_ip: &str,
    ) -> Self {
        Self::start_embedded_on(
            UNICAST_ADDR,
            config,
            name,
            netns,
            veth_cli,
            veth_srv,
            srv_ip,
        )
    }

    /// Like [`start_embedded`](Self::start_embedded), with the DHCPv4 server on
    /// `v4_addr`.
    pub(crate) fn start_embedded_on(
        v4_addr: &str,
        config: &str,
        name: &str,
        netns: &str,
        veth_cli: &str,
        veth_srv: &str,
        srv_ip: &str,
    ) -> Self {
        Self::with_redb(v4_addr, config, name, netns, veth_cli).serve(veth_srv, srv_ip, || {})
    }

    fn with_redb(v4_addr: &str, config: &str, name: &str, netns: &str, veth_cli: &str) -> Self {
        remove_test_veth_nics(veth_cli);
        remove_test_net_namespace(netns);

        let path = redb_path(name);
        // leftover from a failed run: the daemon ran as root, so remove as root
        remove_redb_file(&path);

        Self {
            daemons: Vec::new(),
            backend: Backend::Redb { path },
            config: config.to_owned(),
            v4_addrs: vec![v4_addr.to_owned()],
            v6: false,
            log: None,
            netns: netns.to_owned(),
            veth_cli: veth_cli.to_owned(),
        }
    }

    /// Stop the dora processes with `signal` (`TERM` or `KILL`), leave the
    /// store in place, start them again and wait until they serve. This is how
    /// the embedded tests prove leases survive a restart and a crash.
    pub(crate) fn restart(&mut self, signal: &str) {
        for daemon in &mut self.daemons {
            stop_dhcp_server(daemon);
        }
        let marker = self.backend.process_marker().to_owned();
        run_cmd_ignore_failure(&format!("{SUDO} pkill -{signal} -f {marker}"));
        // wait for the orphaned dora children to be gone (and the redb file
        // lock released) before starting the replacement
        for _ in 0..40 {
            let alive = Command::new("pgrep")
                .args(["-f", &marker])
                .stdout(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(250));
        }
        self.daemons = self.spawn_daemons();
        self.wait_ready();
    }

    fn wait_ready(&mut self) {
        wait_ready(&self.netns, &self.v4_addrs, &mut self.daemons);
        if self.v6 {
            wait_for_udp_port(&self.netns, 547, &mut self.daemons);
        }
    }

    /// `GET` a management-API path inside the namespace and return the body.
    /// The API is started with `DORA_API_ALLOW_UNAUTHENTICATED`.
    pub(crate) fn api_get(&self, path: &str) -> String {
        let url = format!("http://127.0.0.1:3333{path}");
        let out = netns_command(&self.netns, "curl", &["-sf", "--max-time", "2", &url])
            .output()
            .expect("failed to run curl");
        assert!(out.status.success(), "GET {path} failed: {:?}", out.status);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `POST` a JSON body to a management-API path; it must succeed.
    pub(crate) fn api_post(&self, path: &str, body: &str) {
        let url = format!("http://127.0.0.1:3333{path}");
        let args = [
            "-sf",
            "--max-time",
            "5",
            "-H",
            "content-type: application/json",
            "-d",
            body,
            &url,
        ];
        let out = netns_command(&self.netns, "curl", &args)
            .output()
            .expect("failed to run curl");
        assert!(out.status.success(), "POST {path} failed: {:?}", out.status);
    }

    fn spawn_daemons(&self) -> Vec<Child> {
        match &self.backend {
            Backend::Postgres { db_name } => {
                let url = pg_url_for(db_name);
                spawn_services(&self.config, &self.netns, &url, &self.v4_addrs, self.v6)
            }
            Backend::Redb { path } => {
                let log = self.log.as_deref();
                spawn_embedded(&self.config, &self.netns, path, &self.v4_addrs[0], log)
            }
        }
    }
}

/// The redb file for an embedded test, under cargo's per-crate temp dir.
fn redb_path(name: &str) -> String {
    format!("{}/dora_it_{name}.redb", env!("CARGO_TARGET_TMPDIR"))
}

/// The embedded daemon runs under sudo, so its store file is root-owned.
fn remove_redb_file(path: &str) {
    run_cmd_ignore_failure(&format!("{SUDO} rm -f {path} {path}.lock"));
}

impl Drop for DhcpServerEnv {
    fn drop(&mut self) {
        // Each daemon is a `sudo` wrapper, so killing it reaps sudo but leaves the
        // real dora child orphaned (SIGKILL to sudo isn't forwarded). Kill + reap
        // the wrappers, then kill the orphaned dora processes by their unique
        // per-test DB name (present in each dora process's `-d` argument). The
        // netns is network-only, so the host `pkill` sees them. Best-effort.
        for daemon in &mut self.daemons {
            stop_dhcp_server(daemon);
        }
        run_cmd_ignore_failure(&format!(
            "{SUDO} pkill -TERM -f {}",
            self.backend.process_marker()
        ));
        remove_test_veth_nics(&self.veth_cli);
        remove_test_net_namespace(&self.netns);
        match &self.backend {
            Backend::Postgres { db_name } => {
                // the daemons are dead, so their connections are gone; WITH
                // (FORCE) in drop_test_database evicts any that lingers.
                if let Err(err) = block_on(ip_manager::postgres::drop_test_database(db_name)) {
                    eprintln!("failed to drop test database {db_name}: {err:?}");
                }
            }
            Backend::Redb { path } => {
                // give the killed process a moment to release the file, then
                // remove it as root (it was created by the sudo'd daemon)
                thread::sleep(std::time::Duration::from_millis(200));
                remove_redb_file(path);
            }
        }
    }
}

/// Derive a valid Postgres identifier from the test's legacy `.db` filename,
/// e.g. `basic.db` -> `dora_it_basic_db`. Non-alphanumeric bytes become `_`.
///
/// The name is deterministic (not per-run unique), so two dora-bin tests using
/// the same config filename share a database name. That is safe only because the
/// dora-bin package is pinned to nextest's single-threaded `serial-integration`
/// group (see .config/nextest.toml) and `start()` drops+recreates the database;
/// concurrent runs would otherwise clobber each other.
fn pg_db_name(db: &str) -> String {
    let sanitized: String = db
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("dora_it_{}", sanitized.to_ascii_lowercase())
}

/// Build the connection URL dora (inside the netns) uses to reach Postgres: take
/// the admin `DATABASE_URL`'s credentials but point at `DORA_TEST_DB_HOST` (the
/// host end of the veth, reachable from the namespace) and the per-test database.
///
/// In CI the `postgres:16` service publishes `5432`, so Docker's DNAT accepts the
/// connection on the veth host IP. For a LOCAL run, Postgres must listen on (and
/// accept from) `DORA_TEST_DB_HOST` — a stock `localhost`-only Postgres will
/// refuse dora's connection even though the harness creates the DB fine over
/// localhost. Set `DORA_TEST_DB_HOST` to a reachable address if 192.168.2.99 is
/// not bound.
fn pg_url_for(db_name: &str) -> String {
    let base = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://dora:dora@localhost:5432/dora".to_string());
    // credentials portion, i.e. everything before the '@' host segment
    let creds = base.split('@').next().unwrap_or("postgres://dora:dora");
    let host = env::var("DORA_TEST_DB_HOST").unwrap_or_else(|_| "192.168.2.99".to_string());
    format!("{creds}@{host}/{db_name}")
}

const SUDO: &str = "sudo";

fn create_test_net_namespace(netns: &str) {
    // Clean up any existing namespace first (from failed test runs)
    run_cmd_ignore_failure(&format!("{SUDO} ip netns del {netns}"));
    run_cmd(&format!("{SUDO} ip netns add {netns}"));
    // A fresh namespace has loopback down; bring it up so dora's management API
    // on 127.0.0.1 is reachable for the readiness probe in start_dhcp_server.
    // (DHCP itself uses the veth, so this doesn't affect the datapath.)
    run_cmd(&format!("{SUDO} ip netns exec {netns} ip link set lo up"));
}

fn remove_test_net_namespace(netns: &str) {
    run_cmd_ignore_failure(&format!("{SUDO} ip netns del {netns}"));
}

fn create_test_veth_nics(netns: &str, srv_ip: &str, veth_cli: &str, veth_srv: &str) {
    // Clean up any existing veth interfaces first (from failed test runs)
    run_cmd_ignore_failure(&format!("{SUDO} ip link del {veth_cli}"));
    run_cmd(&format!(
        "{SUDO} ip link add {veth_cli} type veth peer name {veth_srv}",
    ));
    run_cmd(&format!("{SUDO} ip link set {veth_cli} up"));
    run_cmd(&format!("{SUDO} ip link set {veth_srv} netns {netns}",));
    run_cmd(&format!(
        "{SUDO} ip netns exec {netns} ip link set {veth_srv} up",
    ));
    run_cmd(&format!(
        "{SUDO} ip netns exec {netns} ip addr add {srv_ip}/24 dev {veth_srv}",
    ));
    // TODO: remove this eventually
    run_cmd(&format!(
        "{SUDO} ip addr add 192.168.2.99/24 dev {veth_cli}"
    ));
}

fn remove_test_veth_nics(veth_cli: &str) {
    run_cmd_ignore_failure(&format!("{SUDO} ip link del {veth_cli}"));
}

/// Run a command inside the test namespace (`sudo ip netns exec <netns> …`),
/// returning a `Command` ready to `.spawn()`/`.status()`. Arguments are passed
/// as discrete argv entries — never a space-split string — so a path containing
/// a space (e.g. `CARGO_MANIFEST_DIR` under a spaced checkout) stays a single
/// argument.
fn netns_command(netns: &str, program: &str, args: &[&str]) -> Command {
    netns_command_env(netns, &[], program, args)
}

/// [`netns_command`] with environment variables for the child. `sudo` resets
/// the environment, so they are injected with `env` on the sudo side.
fn netns_command_env(netns: &str, envs: &[(&str, &str)], program: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(SUDO);
    if !envs.is_empty() {
        cmd.arg("env");
        for (k, v) in envs {
            cmd.arg(format!("{k}={v}"));
        }
    }
    cmd.args(["ip", "netns", "exec", netns, program]);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd
}

/// Run `dora-migrate` against the per-test database and wait for it to finish.
///
/// The services no longer migrate on startup, so the schema has to exist before
/// they connect. Runs inside the test namespace so it reaches Postgres over the
/// same veth the servers use.
fn run_migrate(netns: &str, db_url: &str) {
    let migrate = bin_path("dora-migrate");
    let status = netns_command(netns, &migrate, &["-d", db_url, "--dora-log", "info"])
        .status()
        .expect("failed to run dora-migrate");
    assert!(status.success(), "dora-migrate failed: {status:?}");
}

/// Spawn the services for a test — `dora-api` (for the health endpoint the
/// readiness probe hits) and `dora-v4` — both inside the namespace against the
/// shared database. Spawn-only: the caller is responsible for readiness. Kept
/// separate from readiness so `DhcpServerEnv::start` can register the children
/// with Drop before waiting on them (see the note in `start`).
/// The API is unauthenticated so tests can read `/v1/leases`.
/// With `v6`, `dora-v6` too.
fn spawn_services(
    config: &str,
    netns: &str,
    db_url: &str,
    v4_addrs: &[String],
    v6: bool,
) -> Vec<Child> {
    let config_path = format!("{}/tests/test_configs/{config}", env!("CARGO_MANIFEST_DIR"));

    let spawn = |bin: &str, extra: &[&str]| -> Child {
        let mut args = vec![
            "-d",
            db_url,
            "--config-path",
            config_path.as_str(),
            "--threads",
            "2",
            "--dora-log",
            "debug",
        ];
        args.extend_from_slice(extra);
        netns_command_env(
            netns,
            &[("DORA_API_ALLOW_UNAUTHENTICATED", "true")],
            bin,
            &args,
        )
        .spawn()
        .unwrap_or_else(|e| panic!("Failed to start {bin}: {e}"))
    };

    // the API provides the readiness signal; the v4 servers serve the datapath.
    let mut services = vec![spawn(&bin_path("dora-api"), &[])];
    for addr in v4_addrs {
        services.push(spawn(&bin_path("dora-v4"), &["--v4-addr", addr]));
    }
    if v6 {
        services.push(spawn(&bin_path("dora-v6"), &[]));
    }
    services
}

/// Spawn the single `dora-embedded` process (API + v4 + v6 in one) inside the
/// namespace on the redb file at `path`. The API is unauthenticated so tests
/// can read `/v1/leases`.
fn spawn_embedded(
    config: &str,
    netns: &str,
    path: &str,
    v4_addr: &str,
    log: Option<&str>,
) -> Vec<Child> {
    let config_path = format!("{}/tests/test_configs/{config}", env!("CARGO_MANIFEST_DIR"));
    let db_url = format!("redb://{path}");
    let bin = bin_path("dora-embedded");
    let mut command = netns_command_env(
        netns,
        &[
            ("DORA_API_ALLOW_UNAUTHENTICATED", "true"),
            ("NO_COLOR", "1"),
        ],
        &bin,
        &[
            "-d",
            &db_url,
            "--config-path",
            config_path.as_str(),
            "--threads",
            "2",
            "--dora-log",
            "debug",
            "--v4-addr",
            v4_addr,
        ],
    );
    if let Some(log) = log {
        let file = std::fs::File::create(log).unwrap();
        command.stdout(file.try_clone().unwrap()).stderr(file);
    }
    let child = command
        .spawn()
        .unwrap_or_else(|e| panic!("Failed to start {bin}: {e}"));
    vec![child]
}

/// Block until the services are ready to serve, or bail via panic if one dies.
fn wait_ready(netns: &str, v4_addrs: &[String], children: &mut [Child]) {
    // Wait until the API is serving before the test sends. Both services connect
    // to Postgres at startup, so readiness is not instant and a fixed sleep is
    // fragile under CI load. Poll the API health endpoint (it binds
    // 127.0.0.1:3333 inside the namespace). Bounded so a service that never comes
    // up still falls through to the liveness check below.
    for _ in 0..40 {
        assert_alive(children);
        let ready = netns_command(
            netns,
            "curl",
            &["-sf", "--max-time", "1", "http://127.0.0.1:3333/health"],
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
        if ready {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(250));
    }
    assert_alive(children);

    // The API's health only proves the API process is up. dora-v4 is a SEPARATE
    // process and may not have bound its UDP socket yet, so gate on the v4
    // listener too before the test starts sending (otherwise the first DISCOVER
    // races the bind). Falls through after the bound so the client's own retry
    // loop still covers a very late bind.
    for addr in v4_addrs {
        let port = addr.rsplit(':').next().and_then(|port| port.parse().ok());
        wait_for_udp_port(netns, port.expect("port of the v4 address"), children);
    }
}

/// Panic if any service has already exited (used as a liveness gate during the
/// readiness wait).
fn assert_alive(children: &mut [Child]) {
    for child in children {
        if let Ok(Some(ret)) = child.try_wait() {
            panic!("a dora service exited before becoming ready: {ret:?}");
        }
    }
}

/// Poll until a UDP socket is listening on `port` inside the namespace (via
/// `ss`), or a bounded number of tries elapse. Panics if a service dies first.
fn wait_for_udp_port(netns: &str, port: u16, children: &mut [Child]) {
    let needle = format!(":{port} ");
    for _ in 0..40 {
        assert_alive(children);
        if let Ok(out) = netns_command(netns, "ss", &["-H", "-u", "-l", "-n"]).output()
            && String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|l| l.contains(&needle))
        {
            return;
        }
        thread::sleep(std::time::Duration::from_millis(250));
    }
    // Not observed listening: either the port genuinely never bound, or `ss` is
    // unavailable in the namespace. Don't fail (the client's retry loop still
    // covers a late bind), but make it visible instead of a silent "ready".
    eprintln!(
        "warning: UDP :{port} not observed listening in netns {netns} within the readiness \
         window; proceeding (client retries may still cover a late bind)"
    );
}

fn stop_dhcp_server(daemon: &mut Child) {
    // best-effort: the process may already be gone. kill() then wait() to reap
    // the `sudo` wrapper (avoids a zombie); never panic from Drop.
    let _ = daemon.kill();
    let _ = daemon.wait();
}

pub(crate) fn run_cmd(cmd: &str) -> String {
    let cmds: Vec<&str> = cmd.split(' ').collect();
    let output = Command::new(cmds[0])
        .args(&cmds[1..])
        .output()
        .unwrap_or_else(|_| panic!("failed to execute command {cmd}"));
    if !output.status.success() {
        panic!("{}", String::from_utf8_lossy(&output.stderr));
    }

    String::from_utf8(output.stdout).expect("Failed to convert file command output to String")
}

pub(crate) fn run_cmd_ignore_failure(cmd: &str) -> String {
    let cmds: Vec<&str> = cmd.split(' ').collect();
    match Command::new(cmds[0]).args(&cmds[1..]).output() {
        Ok(o) => String::from_utf8(o.stdout).unwrap_or_default(),
        Err(e) => {
            eprintln!("Failed to execute command {cmd}: {e}");
            "".to_string()
        }
    }
}
