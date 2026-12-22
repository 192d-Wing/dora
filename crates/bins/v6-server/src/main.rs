//! `dora-v6` — the DHCPv6 server service.
//!
//! Owns the v6 datapath only. If the shared config has no v6 section there is
//! nothing for this service to do, so it logs a warning and exits cleanly — that
//! way the same config can be handed to all three services in a split deployment
//! without the v6 service crashing when v6 is unconfigured.
use std::sync::Arc;

use anyhow::Result;
use dora_core::{
    Register, Server,
    config::{
        cli::{self, Parser},
        trace,
    },
    dhcproto::v6,
    tokio,
    tracing::*,
};
use dora_runtime::{
    Shared, bootstrap, build_runtime, flatten, shutdown_signal, spawn_state_refresher,
};
use leases_v6::LeasesV6;
use message_type::MsgType;

#[cfg(not(target_env = "musl"))]
use jemallocator::Jemalloc;

#[cfg(not(target_env = "musl"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() -> Result<()> {
    // Load `.env` BEFORE clap parses: the `env` attributes read the process
    // environment at parse time, and dotenvy never overrides a variable that is
    // already set, so an explicit environment still wins (#64). The outcome is
    // logged once tracing is up.
    let dotenv = dotenv::dotenv();
    let config = cli::Config::parse();
    let trace_config = trace::Config::parse(&config.dora_log)?;
    // not `config`: the database URL in it may hold a password
    debug!(?trace_config);
    match dotenv {
        Ok(path) => debug!(?path, ".env loaded"),
        Err(err) => debug!(?err, ".env file not loaded"),
    }

    let rt = build_runtime(&config)?;
    rt.block_on(async move {
        match tokio::spawn(async move { start(config).await }).await {
            Err(err) => error!(?err, "failed to start server"),
            Ok(Err(err)) => error!(?err, "exited with error"),
            Ok(_) => debug!("exiting..."),
        }
    });

    Ok(())
}

async fn start(config: cli::Config) -> Result<()> {
    let shared = bootstrap(&config).await?;

    if !shared.dhcp_cfg.has_v6() {
        warn!("config has no v6 section; v6 server has nothing to do, idling until shutdown");
        // Don't exit(0): as a standalone Deployment that reads as a completed
        // container and gets restarted in a tight CrashLoopBackOff. Park until
        // Ctrl-C / the shared token is cancelled so the pod stays Running/idle
        // (matching the old combined process, which stayed alive for v4/api).
        return shutdown_signal(shared.token.clone()).await;
    }

    // keep this process's in-memory mode + reservations converged with changes
    // the (separate-process) management API writes to the database.
    spawn_state_refresher(&shared);
    let Shared {
        dhcp_cfg,
        ip_mgr,
        mode,
        reservations,
        token,
    } = shared;

    info!("starting v6 server");
    dhcp_cfg.v6().persist_server_id()?;
    let mut v6: Server<v6::Message> =
        Server::new(config.clone(), dhcp_cfg.v6().interfaces().to_owned())?;
    info!("starting v6 plugins");
    MsgType::new(Arc::clone(&dhcp_cfg))?
        .with_mode(mode.clone())
        .register(&mut v6);
    LeasesV6::new(Arc::clone(&dhcp_cfg), Arc::clone(&ip_mgr))
        .with_reservations(reservations.clone())
        .register(&mut v6);

    if dhcp_cfg.forensic_log().is_some_and(|f| f.enabled) {
        info!("forensic logging enabled");
        v6.postresponse(forensic_log::ForensicLog);
    }

    flatten(tokio::spawn(v6.start(shutdown_signal(token.clone())))).await
}
