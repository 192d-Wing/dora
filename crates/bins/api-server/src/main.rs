//! `dora-api` — the management / observability HTTP API service.
//!
//! Owns the external API only. It shares the database with the DHCP services and
//! exposes health, metrics, mode control, and runtime-reservation management. No
//! DHCP server runs here, so this binary wires Ctrl-C to the shared token itself
//! (the DHCP services do that via their `shutdown_signal`).
use std::sync::Arc;

use anyhow::{Context, Result};
use dora_core::{
    config::{
        cli::{self, Parser},
        trace,
    },
    tokio::{self, signal},
    tracing::*,
};
use dora_runtime::{Shared, bootstrap, build_runtime, flatten, run, spawn_state_refresher};
use external_api::{ExternalApi, Health};

#[cfg(not(target_env = "musl"))]
use jemallocator::Jemalloc;

#[cfg(not(target_env = "musl"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() -> Result<()> {
    // BEFORE clap parses: the `env` attributes read the process environment at
    // parse time (#64). The outcome is logged once tracing is up.
    let dotenv = cli::load_dotenv();
    let config = cli::Config::parse();
    let trace_config = trace::Config::parse(&config.dora_log)?;
    // not `config`: the database URL in it may hold a password
    debug!(?trace_config);
    match dotenv {
        Ok(()) => info!("loaded .env from the current directory"),
        Err(err) => debug!(?err, ".env file not loaded"),
    }

    let rt = build_runtime(&config)?;
    rt.block_on(run(start(config)))
}

async fn start(config: cli::Config) -> Result<()> {
    let shared = bootstrap(&config).await?;
    // see the changes made through other replicas
    spawn_state_refresher(&shared);
    let Shared {
        dhcp_cfg,
        ip_mgr,
        mode,
        reservations,
        token,
    } = shared;

    let mut api = ExternalApi::new(
        config.external_api,
        Arc::clone(&dhcp_cfg),
        Arc::clone(&ip_mgr),
    )
    .with_mode(mode.clone())
    .with_reservations(reservations.clone());
    // in-process TLS (+ optional mTLS)
    if let Some(tls) = external_api::tls::TlsConfig::from_options(
        config.external_api_tls_cert.clone(),
        config.external_api_tls_key.clone(),
        config.external_api_tls_client_ca.clone(),
        std::time::Duration::from_secs(config.external_api_tls_reload_secs),
    )? {
        api = api.with_tls(tls);
    }
    debug!("changing health to good");
    api.sender()
        .send(Health::Good)
        .await
        .context("error occurred in changing health status to Good")?;

    // No DHCP server is listening for Ctrl-C in this process, so wire it to the
    // shared token here; cancelling the token stops the API.
    {
        let token = token.clone();
        tokio::spawn(async move {
            if signal::ctrl_c().await.is_ok() {
                token.cancel();
            }
        });
    }

    flatten(api.start(token.clone())).await
}
