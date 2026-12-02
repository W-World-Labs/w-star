//! Graceful-shutdown signal future (`shutdown` feature).
//!
//! Ported verbatim from the survey's ONLY real implementation,
//! legacy consumer's `shutdown_signal` (every other axum consumer used bare
//! `axum::serve(listener, app).await.unwrap()` with NO graceful shutdown).
//!
//! This is the one piece that touches ZERO axum types — only `tokio::signal` —
//! so it is fully axum-version-agnostic. The 0.7 holdouts can adopt it TODAY,
//! before any axum bump, by enabling only the `shutdown` feature:
//!
//! ```ignore
//! axum::serve(listener, app)
//!     .with_graceful_shutdown(w_web_kit::shutdown_signal())
//!     .await?;
//! ```
//!
//! Resolves on either Ctrl-C (SIGINT) or, on unix, SIGTERM (so `systemd stop` /
//! `docker stop` / `w stop` drain in-flight requests instead of hard-killing).

/// Await Ctrl-C (SIGINT) or, on unix, SIGTERM — whichever arrives first.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            return;
        };
        signal.recv().await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // NOTE: signal handling in tokio is PROCESS-GLOBAL. A test that actually
    // raises SIGTERM/SIGINT to this process would (a) risk killing the test
    // binary before a handler is installed and (b) leave a pending signal that a
    // concurrently-running test's `shutdown_signal()` would then observe,
    // producing cross-test flakiness. So we do NOT raise a real signal here.
    //
    // Instead we assert the property that matters and is safe to test: with NO
    // signal delivered, the future stays pending. The SIGINT/SIGTERM *delivery*
    // path is identical to legacy consumer's shipped (and battle-tested)
    // `shutdown_signal`, from which this is a verbatim port, and is exercised
    // for real every time a fleet service is `systemctl stop`/`docker stop`ed.

    #[tokio::test]
    async fn signal_future_stays_pending_without_a_signal() {
        // Race the shutdown future against a short timer; the timer must win
        // because no SIGINT/SIGTERM is delivered during the test.
        tokio::select! {
            _ = shutdown_signal() => panic!("shutdown_signal resolved without a signal"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_stream_can_be_registered() {
        // Verify the unix SIGTERM branch's registration succeeds (the part that
        // could fail at runtime). We register the same stream `shutdown_signal`
        // uses, without raising the signal, then drop it.
        let stream = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        assert!(stream.is_ok(), "SIGTERM stream should register");
    }
}
