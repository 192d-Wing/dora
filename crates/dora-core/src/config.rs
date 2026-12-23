//! dhcp server configs

pub mod cli {
    //! Parse from either cli or env var

    /// default dhcpv6 multicast group
    pub static ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr =
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
    /// dhcpv6 multicast group of all servers in the site, where relay agents send
    /// to by default (RFC 8415 §7.1, §19)
    pub static ALL_DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3);
    // pub static ALL_ROUTERS_MULTICAST: &str = "[ff01::2]";
    // pub static ALL_NODES_MULTICAST: &str = "[ff01::1]";
    /// Default dhcpv4 addr
    pub static DEFAULT_V4_ADDR: &str = "0.0.0.0:67"; // default dhcpv4 port is 67
    /// Default dhcpv6 addr
    pub static DEFAULT_V6_ADDR: &str = "[::]:547"; // default dhcpv6 port is 547
    /// Default external api.
    ///
    /// Binds to loopback only. The external API serves diagnostics endpoints
    /// (including `/config` and `/v1/leases`) with no authentication, so it must
    /// not be exposed on a routable interface by default. Operators who need
    /// remote access can override `--external-api`/`EXTERNAL_API` and put an
    /// authenticating proxy in front of it.
    pub static DEFAULT_EXTERNAL_API: &str = "127.0.0.1:3333";
    /// how often (seconds) to re-read the management API TLS files for rotation
    pub const DEFAULT_TLS_RELOAD_SECS: u64 = 30;
    /// Default channel size for mpsc chans
    pub const DEFAULT_CHANNEL_SIZE: usize = 10_000;
    /// Max live messages -- Changing this value will effect memory
    /// usage in dora. The more live messages we hold onto the more memory will be
    /// used. At some point, the timeout will be hit and setting the live msg count
    /// higher will not affect % of timeouts
    pub const DEFAULT_MAX_LIVE_MSGS: usize = 1_000;
    /// Default timeout, we must respond within this window or we will time out
    pub const DEFAULT_TIMEOUT: u64 = 3;
    /// tokio worker thread name
    pub static DEFAULT_THREAD_NAME: &str = "dora-dhcp-worker";
    /// the default path to config
    pub static DEFAULT_CONFIG_PATH: &str = "/var/lib/dora/config.yaml";
    /// update default polling interval
    pub const DEFAULT_POLL: u64 = 60;
    /// default database connection string (Postgres). Override in production via
    /// `--database-url` / `DATABASE_URL` (e.g. `postgres://usg-dora-db/dora`).
    pub const DEFAULT_DATABASE_URL: &str = "postgres://dora:dora@localhost/dora";
    /// default store for the single-process `dora-embedded` binary: an embedded
    /// redb file (`redb:///abs/path`, three slashes).
    pub const DEFAULT_EMBEDDED_DATABASE_URL: &str = "redb:///var/lib/dora/dora.redb";
    /// default dora id
    pub const DEFAULT_DORA_ID: &str = "dora_id";
    /// default log level. Can use this argument or DORA_LOG env var
    pub const DEFAULT_DORA_LOG: &str = "info";

    use std::{
        net::{Ipv6Addr, SocketAddr},
        path::PathBuf,
        time::Duration,
    };

    pub use clap::{CommandFactory, FromArgMatches, Parser};
    use dhcproto::{v4, v6};

    /// Load `.env` from the current directory into the environment, without
    /// overriding variables that are already set.
    ///
    /// Parent directories are not searched: the file can switch off the
    /// management API's authentication, and a parent (`/tmp`, say) may be
    /// writable by others.
    pub fn load_dotenv() -> Result<(), dotenvy::Error> {
        dotenvy::from_path(".env")
    }

    #[derive(Parser, Debug, Clone, PartialEq, Eq)]
    #[clap(author, name = "dora", bin_name = "dora", about, long_about = None)]
    /// parses from cli & environment var. Each binary calls [`load_dotenv`] first.
    pub struct Config {
        /// path to dora's config
        #[clap(
            short,
            long,
            value_parser,
            env,
            default_value = DEFAULT_CONFIG_PATH
        )]
        pub config_path: PathBuf,
        /// the v4 address to listen on
        #[clap(long, env, value_parser, default_value = DEFAULT_V4_ADDR)]
        pub v4_addr: SocketAddr,
        /// the v6 address to listen on
        #[clap(long, env, value_parser, default_value = DEFAULT_V6_ADDR)]
        pub v6_addr: SocketAddr,
        /// the management HTTP API address to listen on
        #[clap(long, env, value_parser, default_value = DEFAULT_EXTERNAL_API)]
        pub external_api: SocketAddr,
        /// path to the management API TLS server certificate chain (PEM).
        /// TLS is enabled when this and --external-api-tls-key are both set;
        /// otherwise the API serves plaintext (intended behind a TLS proxy).
        #[clap(long, env, value_parser)]
        pub external_api_tls_cert: Option<PathBuf>,
        /// path to the management API TLS server private key (PEM)
        #[clap(long, env, value_parser)]
        pub external_api_tls_key: Option<PathBuf>,
        /// path to client-certificate trust anchors (PEM); enables optional mTLS
        /// (a verified client cert authenticates a request, else the bearer token)
        #[clap(long, env, value_parser)]
        pub external_api_tls_client_ca: Option<PathBuf>,
        /// how often (seconds) to re-read the TLS files and hot-reload on rotation
        #[clap(long, env, value_parser, default_value_t = DEFAULT_TLS_RELOAD_SECS)]
        pub external_api_tls_reload_secs: u64,
        /// default timeout, dora will respond within this window or drop
        #[clap(long, env, value_parser, default_value_t = DEFAULT_TIMEOUT)]
        pub timeout: u64,
        /// max live messages before new messages will begin to be dropped
        #[clap(long, env, value_parser, default_value_t = DEFAULT_MAX_LIVE_MSGS)]
        pub max_live_msgs: usize,
        /// channel size for various mpsc chans
        #[clap(long, env, value_parser, default_value_t = DEFAULT_CHANNEL_SIZE)]
        pub channel_size: usize,
        /// How many threads are spawned, default is the # of logical CPU cores
        #[clap(long, env, value_parser)]
        pub threads: Option<usize>,
        /// Worker thread name
        #[clap(long, env, value_parser, default_value = DEFAULT_THREAD_NAME)]
        pub thread_name: String,
        /// ID of this instance
        #[clap(long, env, value_parser, default_value = DEFAULT_DORA_ID)]
        pub dora_id: String,
        /// set the log level. All valid RUST_LOG arguments are accepted
        #[clap(long, env, value_parser, default_value = DEFAULT_DORA_LOG)]
        pub dora_log: String,
        /// Lease/state store URL. The scheme selects the backend:
        /// `postgres://user:pass@host:5432/dbname` for the split services
        /// (schema applied by `dora-migrate`), or `redb:///abs/path/dora.redb`
        /// for the single-process `dora-embedded` binary.
        #[clap(short, long, env, value_parser, default_value = DEFAULT_DATABASE_URL)]
        pub database_url: String,
    }

    impl Config {
        /// Create new timeout as `Duration`
        pub fn timeout(&self) -> Duration {
            Duration::from_secs(self.timeout)
        }

        /// are we bound to the default dhcpv4 port?
        pub fn is_default_port_v4(&self) -> bool {
            self.v4_addr.port() == v4::SERVER_PORT
        }

        /// are we bound to the default dhcpv6 port?
        pub fn is_default_port_v6(&self) -> bool {
            self.v6_addr.port() == v6::SERVER_PORT
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn database_url_short_and_long_flags() {
            let short = Config::try_parse_from(["dora", "-d", "redb:///tmp/a.redb"]).unwrap();
            assert_eq!(short.database_url, "redb:///tmp/a.redb");
            let long =
                Config::try_parse_from(["dora", "--database-url", "postgres://u@h/d"]).unwrap();
            assert_eq!(long.database_url, "postgres://u@h/d");
            // (no default assertion: CI exports DATABASE_URL, which clap picks up)
        }
    }
}

pub mod trace {
    //! tracing configuration
    use anyhow::Result;
    use tracing_subscriber::{
        Layer,
        filter::EnvFilter,
        fmt::{
            self,
            format::{Format, PrettyFields},
        },
        prelude::__tracing_subscriber_SubscriberExt,
        util::SubscriberInitExt,
    };

    use std::{path::Path, str};

    use crate::env::parse_var_with_err;

    /// log as "json" or "standard" (unstructured)
    static DEFAULT_LOG_FORMAT: &str = "standard";

    /// Configuration for `tokio` runtime
    #[derive(Debug)]
    pub struct Config {
        /// formatting to apply to logs
        pub log_frmt: String,
    }

    fn forensic_layer<S>() -> Option<impl Layer<S>>
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        let path_str = std::env::var("DORA_FORENSIC_LOG_PATH").ok()?;
        let path = Path::new(&path_str);
        let dir = path.parent().unwrap_or(Path::new("."));
        let filename = path
            .file_name()
            .unwrap_or(std::ffi::OsStr::new("forensic.log"));
        let file_appender = tracing_appender::rolling::daily(dir, filename);
        let filter = EnvFilter::new("forensic_log=info");
        Some(
            fmt::layer()
                .json()
                .with_writer(file_appender)
                .with_filter(filter),
        )
    }

    impl Config {
        /// Make new runtime config
        pub fn parse(dora_log: &str) -> Result<Self> {
            let log_frmt: String = parse_var_with_err("LOG_FORMAT", DEFAULT_LOG_FORMAT)?;

            // Log level comes from DORA_LOG
            let filter = EnvFilter::try_new(dora_log)
                .or_else(|_| EnvFilter::try_new("info"))?
                .add_directive("hyper=off".parse()?);

            match &log_frmt[..] {
                "json" => {
                    tracing_subscriber::registry()
                        .with(filter)
                        .with(fmt::layer().json())
                        .with(forensic_layer())
                        .init();
                }
                "pretty" => {
                    tracing_subscriber::registry()
                        .with(filter)
                        .with(
                            fmt::layer()
                                .event_format(
                                    Format::default().pretty().with_source_location(false),
                                )
                                .fmt_fields(PrettyFields::new()),
                        )
                        .with(forensic_layer())
                        .init();
                }
                _ => {
                    tracing_subscriber::registry()
                        .with(filter)
                        .with(fmt::layer())
                        .with(forensic_layer())
                        .init();
                }
            }

            Ok(Self { log_frmt })
        }
    }
}
