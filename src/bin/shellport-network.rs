//! Run exactly one reviewed operation. Keep the adapter's process-wide
//! signal handlers and credentials out of the GUI. The parent writes one
//! start byte and holds the pipe open for the lifetime of the service.

use anyhow::{Result, ensure};
use clap::Parser;
use shellguard_protocol::HandshakeProtocol;
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    thread,
    time::Duration,
};

#[derive(Parser)]
struct Client {
    #[arg(long)]
    config_dir: PathBuf,
    #[arg(long)]
    connect: SocketAddr,
    #[arg(short = 'i', long)]
    identity: PathBuf,
    #[arg(long)]
    certificate: PathBuf,
    #[cfg(feature = "ml-kem")]
    #[arg(long)]
    ml_kem: bool,
    #[command(flatten)]
    service: shellguard_network::Service,
}

fn main() -> Result<()> {
    let client = Client::parse();
    let protocol = HandshakeProtocol::WireGuard;
    #[cfg(feature = "ml-kem")]
    let protocol = if client.ml_kem {
        HandshakeProtocol::TailscaleHybrid
    } else {
        protocol
    };

    let mut start = [0];
    io::stdin().read_exact(&mut start)?;
    ensure!(start == *b"1", "invalid service launch");
    thread::Builder::new().name("parent".into()).spawn(|| {
        // No follow-up commands. EOF also covers an unexpected GUI exit.
        // Wake the adapter so it can retire sockets and unlink staging files.
        let _ = io::stdin().read_exact(&mut [0]);
        let _ = signal_hook::low_level::raise(signal_hook::consts::SIGTERM);
        // Bound shutdown even if a local filesystem operation stalls.
        thread::sleep(Duration::from_secs(2));
        std::process::exit(1);
    })?;
    client.service.connect(
        &client.config_dir,
        client.connect,
        &client.identity,
        &client.certificate,
        protocol,
    )
}
