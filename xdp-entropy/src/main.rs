use anyhow::{Context, Result};
use aya::programs::{Xdp, XdpFlags};
use aya::Ebpf;
use clap::Parser;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "xdp-entropy",
    about = "Attach XDP source-port entropy injector"
)]
struct Cli {
    #[arg(short, long, default_value = "eth0")]
    iface: String,

    #[arg(
        short,
        long,
        default_value = "./target/bpfel-unknown-none/release/xdp-entropy-ebpf"
    )]
    ebpf_obj: String,

    #[arg(
        short = 'm',
        long,
        default_value = "generic",
        value_parser = ["generic", "native"]
    )]
    mode: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut bpf = Ebpf::load_file(&cli.ebpf_obj)
        .with_context(|| format!("failed to load eBPF object from {}", cli.ebpf_obj))?;

    let program: &mut Xdp = bpf
        .program_mut("xdp_entropy_injection")
        .context("program xdp_entropy_injection not found in object")?
        .try_into()
        .context("program is not an XDP program")?;

    program.load().context("failed to load XDP program")?;

    let flags = match cli.mode.as_str() {
        "native" => XdpFlags::DRV_MODE,
        _ => XdpFlags::SKB_MODE,
    };

    let link_id = program
        .attach(&cli.iface, flags)
        .with_context(|| format!("failed to attach XDP to {}", cli.iface))?;

    println!(
        "Attached xdp_entropy_injection to {} in {} mode",
        cli.iface, cli.mode
    );
    println!("Press Ctrl-C to detach and exit.");

    let running = Arc::new(AtomicBool::new(true));
    let stop = Arc::clone(&running);

    ctrlc::set_handler(move || {
        stop.store(false, Ordering::Relaxed);
    })
    .context("failed to install Ctrl-C handler")?;

    while running.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
    }

    program
        .detach(link_id)
        .context("failed to detach XDP program")?;
    println!("Detached xdp_entropy_injection from {}", cli.iface);

    Ok(())
}
