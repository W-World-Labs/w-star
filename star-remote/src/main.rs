use clap::{Parser, Subcommand};

use star_remote::engine::{BenchConfig, run_quic_loopback_bench};
use star_remote::ffmpeg_hw::{HardwareCapabilities, build_capture_encode_args};
use star_remote::host_daemon::{HostDaemonConfig, run_host_daemon};

#[derive(Parser)]
#[command(
    name = "star-remote",
    version,
    about = "Star Remote — standalone ultra-low-latency remote desktop host/viewer engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Detect local OS screen capture and hardware video encoder capabilities
    ProbeHw {
        /// Preview the generated ultra-low-latency FFmpeg command for this host
        #[arg(long)]
        show_cmd: bool,
        #[arg(long, default_value_t = 60)]
        fps: u32,
        #[arg(long, default_value_t = 20)]
        bitrate_mbps: u64,
    },
    /// Run a real QUIC (BBR + RFC 9221 Datagram) closed-loop 60fps remote desktop benchmark
    Bench {
        #[arg(long, default_value_t = 60)]
        fps: u32,
        #[arg(long, default_value_t = 45)]
        frames: u32,
        #[arg(long, default_value_t = 20)]
        bitrate_mbps: u64,
        /// Simulated packet loss percentage (0..=15) to verify adaptive FEC & redundant HID
        #[arg(long, default_value_t = 3)]
        loss_pct: u8,
    },
    /// Run the authenticated host daemon bound to your W-ID account via a per-machine token
    Host {
        /// Star control plane URL (e.g. https://star.myfastools.com)
        #[arg(
            long,
            env = "STAR_CONTROL_URL",
            default_value = "https://star.myfastools.com"
        )]
        control: String,
        /// Per-machine token minted by `star machines add` or the Web UI
        #[arg(long, env = "STAR_MACHINE_TOKEN")]
        machine_token: String,
        /// Local UDP service port to bridge (default 47998 = Sunshine/Moonlight video)
        #[arg(long, default_value_t = 47998)]
        local_udp_port: u16,
        /// Heartbeat cadence in seconds (default 5)
        #[arg(long, default_value_t = 5)]
        heartbeat_secs: u64,
        /// Target pacing bitrate ceiling in Mbps (0 disables pacing)
        #[arg(long, default_value_t = 25)]
        bitrate_mbps: u64,
        /// Disable XOR FEC redundancy
        #[arg(long)]
        no_fec: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::ProbeHw {
            show_cmd,
            fps,
            bitrate_mbps,
        } => {
            let caps = HardwareCapabilities::detect();
            println!("OS                  : {}", caps.os);
            println!("Capture Backend     : {}", caps.capture_backend);
            println!("FFmpeg Available    : {}", caps.ffmpeg_available);
            println!(
                "Encoders Detected   : {}",
                if caps.available_encoders.is_empty() {
                    "none (synthetic fallback)".to_string()
                } else {
                    caps.available_encoders
                        .iter()
                        .map(|e| e.ffmpeg_name())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            if let Some(rec) = caps.recommended_encoder {
                println!(
                    "Recommended Encoder : {} (hardware={})",
                    rec.ffmpeg_name(),
                    rec.is_hardware()
                );
                if show_cmd {
                    let args = build_capture_encode_args(
                        rec,
                        fps,
                        bitrate_mbps.saturating_mul(1_000_000),
                        None,
                    );
                    println!("\nZero-latency capture+encode command:");
                    println!("  ffmpeg {}", args.join(" "));
                }
            }
        }
        Commands::Bench {
            fps,
            frames,
            bitrate_mbps,
            loss_pct,
        } => {
            let report = run_quic_loopback_bench(BenchConfig {
                fps,
                total_frames: frames,
                bitrate_mbps,
                simulated_loss_pct: loss_pct.min(15),
                width: 1920,
                height: 1080,
            })
            .await?;
            print!("{}", report.format_hud());
        }
        Commands::Host {
            control,
            machine_token,
            local_udp_port,
            heartbeat_secs,
            bitrate_mbps,
            no_fec,
        } => {
            run_host_daemon(HostDaemonConfig {
                control_url: control,
                machine_token,
                local_udp_port,
                heartbeat_secs,
                bitrate_mbps,
                fec_enabled: !no_fec,
            })
            .await?;
        }
    }
    Ok(())
}
