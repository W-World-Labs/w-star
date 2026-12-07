pub mod datagram;
pub mod error;
pub mod fec;
pub mod media;
pub mod metrics;
pub mod mux;
pub mod p2p;
pub mod pacing;
pub mod transport;

pub use error::TunnelError;
pub use fec::{AdaptiveFecPolicy, FecDecoder, FecEncoder, FecStats};
pub use media::{
    AdaptiveJitterBuffer, AssembledFrame, ChannelKind, FrameStageTimings, MediaPacketHeader,
    PipelineSummary, PipelineTelemetry,
};
pub use metrics::{LinkMetrics, LinkSnapshot};
pub use mux::{Multiplexer, MuxStream, MuxStreamReader, MuxStreamWriter};
pub use p2p::{ActivePath, HybridDatagramPath};
pub use pacing::Pacer;
pub use transport::Transport;

/// Install the ring provider before any `rustls-no-provider` HTTP client is built.
///
/// Star deliberately shares ring across Reqwest, QUIC, KCP/TLS, and WebSocket
/// instead of linking another provider into the release binaries. Rustls only
/// permits one process-wide provider; a failed install therefore means another
/// valid provider won the race and is safe to keep using.
pub fn install_rustls_crypto_provider() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod crypto_provider_tests {
    #[test]
    fn installs_a_process_wide_rustls_provider() {
        super::install_rustls_crypto_provider();
        assert!(tokio_rustls::rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
