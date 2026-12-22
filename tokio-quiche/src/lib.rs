// Copyright (C) 2025, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#![allow(clippy::collapsible_match)]

//! Bridging the gap between [quiche] and [tokio].
//!
//! tokio-quiche connects [quiche::Connection]s and [quiche::h3::Connection]s to
//! tokio's event loop. Users have the choice between implementing their own,
//! custom [`ApplicationOverQuic`] or using the ready-made
//! [H3Driver](crate::http3::driver::H3Driver) for HTTP/3 clients and servers.
//!
//! # Starting an HTTP/3 Server
//!
//! A server [`listen`]s on a UDP socket for QUIC connections and spawns a new
//! tokio task to handle each individual connection.
//!
//! ```
//! use futures::stream::StreamExt;
//! use tokio_quiche::http3::settings::Http3Settings;
//! use tokio_quiche::listen;
//! use tokio_quiche::metrics::DefaultMetrics;
//! use tokio_quiche::quic::SimpleConnectionIdGenerator;
//! use tokio_quiche::ConnectionParams;
//! use tokio_quiche::ServerH3Driver;
//!
//! # async fn example() -> tokio_quiche::QuicResult<()> {
//! let socket = tokio::net::UdpSocket::bind("0.0.0.0:443").await?;
//! let mut listeners =
//!     listen([socket], ConnectionParams::default(), DefaultMetrics)?;
//! let mut accept_stream = &mut listeners[0];
//!
//! while let Some(conn) = accept_stream.next().await {
//!     let (driver, mut controller) =
//!         ServerH3Driver::new(Http3Settings::default());
//!     conn?.start(driver);
//!
//!     tokio::spawn(async move {
//!         // `controller` is the handle to our established HTTP/3 connection.
//!         // For example, inbound requests are available as H3Events via:
//!         let event = controller.event_receiver_mut().recv().await;
//!     });
//! }
//! # Ok(())
//! # }
//! ```
//!
//! For client-side use cases, check out our [`connect`](crate::quic::connect)
//! API.
//!
//! # Feature Flags
//!
//! tokio-quiche supports a number of feature flags to enable experimental
//! features, performance enhancements, and additional telemetry.
//!
//! Enabled by default:
//!
//! - `qlog-gzip`: Forwards to the `qlog` crate's `gzip` feature so QLOG output
//!   can be emitted as `.sqlog.gz` via `flate2`.
//! - `qlog-zstd`: Forwards to the `qlog` crate's `zstd` feature so QLOG output
//!   can be emitted as `.sqlog.zst`. Pulls in the `zstd` crate (C dependency
//!   via `zstd-sys`).
//!
//! Both compression features may be enabled together; the algorithm
//! is selected per connection at runtime via
//! [`settings::QuicSettings::qlog_compression`]. Disable both with
//! `default-features = false` to opt out of the extra dependencies;
//! the default `QlogCompression::None` keeps writing raw `.sqlog`
//! files in that configuration.
//!
//! Off by default:
//!
//! - `congestion_window_unchecked_available`: Expose quiche's congestion
//!   control algorithm that provides no congestion-window protection.
//! - `rpk`: Support for raw public keys (RPK) in QUIC handshakes (via
//!   [boring]).
//! - `gcongestion`: Replace quiche's original congestion control implementation
//!   with one adapted from google/quiche.
//! - `zero-copy`: Deprecated. Zero-copy sends are now always enabled. This
//!   feature is kept for backwards compatibility and only enables
//!   `gcongestion`.
//! - `perf-quic-listener-metrics`: Extra telemetry for QUIC handshake
//!   durations, including protocol overhead and network delays.
//! - `tokio-task-metrics`: Scheduling & poll duration histograms for tokio
//!   tasks.
//! - `fast-apple-datapath`: Batch UDP sends and receives on macOS with
//!   `sendmsg_x` and `recvmsg_x` once a socket opts in through
//!   `Socket::apply_max_capabilities()`. Both are private Apple system calls
//!   whose interface may change between macOS releases, and the App Store only
//!   allows public APIs.
//!
//! Other parts of the crate are enabled by separate build flags instead, to be
//! controlled by the final binary:
//!
//! - `--cfg capture_keylogs`: Optional `SSLKEYLOGFILE` capturing for QUIC
//!   connections.

pub extern crate quiche;

pub mod buf_factory;
pub mod http3;
pub mod metrics;
pub mod quic;
mod result;
pub mod settings;
pub mod socket;

pub use datagram_socket;

use foundations::telemetry::settings::LogVerbosity;
use futures::Stream;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Once;
use std::task::Context;
use std::task::Poll;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::metrics::Metrics;
use crate::socket::QuicListener;

pub use crate::http3::driver::ClientH3Controller;
pub use crate::http3::driver::ClientH3Driver;
pub use crate::http3::driver::ServerH3Controller;
pub use crate::http3::driver::ServerH3Driver;
pub use crate::http3::ClientH3Connection;
pub use crate::http3::ServerH3Connection;
pub use crate::quic::connection::ApplicationOverQuic;
pub use crate::quic::connection::ClientMigrationOutcome;
pub use crate::quic::connection::ConnectionIdGenerator;
pub use crate::quic::connection::InitialQuicConnection;
pub use crate::quic::connection::QuicConnection;
pub use crate::result::BoxError;
pub use crate::result::QuicResult;
pub use crate::settings::ConnectionParams;
pub use crate::settings::ZeroRttStream;

#[doc(hidden)]
pub use crate::result::QuicResultExt;

/// A stream of accepted [`InitialQuicConnection`]s from a [`listen`] call.
///
/// Errors from processing the client's QUIC initials can also be emitted on
/// this stream. These do not indicate that the listener itself has failed.
pub struct QuicConnectionStream<M>
where
    M: Metrics,
{
    incoming: ReceiverStream<io::Result<InitialQuicConnection<UdpSocket, M>>>,
    listener_task: Option<JoinHandle<io::Result<()>>>,
    terminal_result: Option<QuicListenerTaskResult>,
    terminated: bool,
}

/// The terminal result of a QUIC listener task.
///
/// This result becomes available only after its [`QuicConnectionStream`] has
/// returned `None`. Errors yielded before then apply to individual QUIC
/// initials and are not listener failures.
#[derive(Debug)]
pub enum QuicListenerTaskResult {
    /// The listener task exited without an error.
    Completed,

    /// The listener task returned an I/O error.
    Failed(io::Error),

    /// The listener task was cancelled.
    Cancelled {
        /// The runtime-local task identifier.
        task_id: tokio::task::Id,
    },

    /// The listener task panicked.
    Panicked {
        /// The runtime-local task identifier.
        task_id: tokio::task::Id,
    },

    /// The listener task failed for an unclassified join reason.
    JoinFailed {
        /// The runtime-local task identifier.
        task_id: tokio::task::Id,
    },
}

impl fmt::Display for QuicListenerTaskResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed => f.write_str("listener task completed"),
            Self::Failed(error) => {
                write!(f, "listener task failed: {error}")
            },
            Self::Cancelled { task_id } => {
                write!(f, "listener task {task_id} was cancelled")
            },
            Self::Panicked { task_id } => {
                write!(f, "listener task {task_id} panicked")
            },
            Self::JoinFailed { task_id } => {
                write!(f, "listener task {task_id} join failed")
            },
        }
    }
}

impl Error for QuicListenerTaskResult {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Failed(error) => Some(error),
            _ => None,
        }
    }
}

impl<M> QuicConnectionStream<M>
where
    M: Metrics,
{
    pub(crate) fn new(
        incoming: mpsc::Receiver<io::Result<InitialQuicConnection<UdpSocket, M>>>,
        listener_task: JoinHandle<io::Result<()>>,
    ) -> Self {
        Self {
            incoming: ReceiverStream::new(incoming),
            listener_task: Some(listener_task),
            terminal_result: None,
            terminated: false,
        }
    }

    /// Takes the listener task's result after this stream has returned `None`.
    pub fn take_terminal_result(&mut self) -> Option<QuicListenerTaskResult> {
        if !self.terminated {
            return None;
        }

        self.terminal_result.take()
    }

    /// Receives the next accepted connection or per-Initial error.
    pub async fn recv(
        &mut self,
    ) -> Option<io::Result<InitialQuicConnection<UdpSocket, M>>> {
        futures::StreamExt::next(self).await
    }

    fn poll_listener_task(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.terminal_result.is_some() {
            return Poll::Ready(());
        }

        let Some(listener_task) = self.listener_task.as_mut() else {
            return Poll::Ready(());
        };

        let result = match Pin::new(listener_task).poll(cx) {
            Poll::Ready(result) => result,
            Poll::Pending => return Poll::Pending,
        };

        self.listener_task = None;
        self.terminal_result = Some(match result {
            Ok(Ok(())) => QuicListenerTaskResult::Completed,
            Ok(Err(error)) => QuicListenerTaskResult::Failed(error),
            Err(error) if error.is_cancelled() =>
                QuicListenerTaskResult::Cancelled {
                    task_id: error.id(),
                },
            Err(error) if error.is_panic() => QuicListenerTaskResult::Panicked {
                task_id: error.id(),
            },
            Err(error) => QuicListenerTaskResult::JoinFailed {
                task_id: error.id(),
            },
        });

        Poll::Ready(())
    }
}

impl<M> Stream for QuicConnectionStream<M>
where
    M: Metrics,
{
    type Item = io::Result<InitialQuicConnection<UdpSocket, M>>;

    fn poll_next(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        match Pin::new(&mut this.incoming).poll_next(cx) {
            Poll::Ready(Some(incoming)) => Poll::Ready(Some(incoming)),
            Poll::Ready(None) => match this.poll_listener_task(cx) {
                Poll::Ready(()) => {
                    this.terminated = true;
                    Poll::Ready(None)
                },
                Poll::Pending => Poll::Pending,
            },
            Poll::Pending => match this.poll_listener_task(cx) {
                Poll::Ready(()) => {
                    match Pin::new(&mut this.incoming).poll_next(cx) {
                        Poll::Ready(None) => {
                            this.terminated = true;
                            Poll::Ready(None)
                        },
                        incoming => incoming,
                    }
                },
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

/// Starts listening for inbound QUIC connections on the given
/// [`QuicListener`]s.
///
/// Each socket starts a separate tokio task to process and route inbound
/// packets. This task emits connections on the respective
/// [`QuicConnectionStream`] after receiving the client's QUIC initial and
/// (optionally) validating its IP address.
///
/// The task shuts down when the returned stream is closed (or dropped) and all
/// previously-yielded connections are closed.
pub fn listen_with_capabilities<M>(
    sockets: impl IntoIterator<Item = QuicListener>, params: ConnectionParams,
    metrics: M,
) -> io::Result<Vec<QuicConnectionStream<M>>>
where
    M: Metrics,
{
    if params.settings.capture_quiche_logs {
        capture_quiche_logs();
    }

    sockets
        .into_iter()
        .map(|s| crate::quic::start_listener(s, &params, metrics.clone()))
        .collect()
}

/// Starts listening for inbound QUIC connections on the given `sockets`.
///
/// Each socket is converted into a [`QuicListener`] with defaulted socket
/// parameters. The listeners are then passed to [`listen_with_capabilities`].
pub fn listen<S, M>(
    sockets: impl IntoIterator<Item = S>, params: ConnectionParams, metrics: M,
) -> io::Result<Vec<QuicConnectionStream<M>>>
where
    S: TryInto<QuicListener, Error = io::Error>,
    M: Metrics,
{
    let quic_sockets: Vec<QuicListener> = sockets
        .into_iter()
        .map(|s| {
            #[cfg_attr(
                not(any(target_os = "linux", windows)),
                expect(unused_mut)
            )]
            let mut socket = s.try_into()?;
            #[cfg(any(target_os = "linux", windows))]
            socket.apply_max_capabilities();
            Ok(socket)
        })
        .collect::<io::Result<_>>()?;

    listen_with_capabilities(quic_sockets, params, metrics)
}

static GLOBAL_LOGGER_ONCE: Once = Once::new();

/// Forward Quiche logs into the slog::Drain currently used by Foundations
///
/// # Warning
///
/// This should **only be used for local debugging**. Quiche can potentially
/// emit lots (and lots, and lots) of logs (the TRACE level emits a log record
/// on every packet and frame) and you can very easily overwhelm your logging
/// pipeline.
///
/// # Note
///
/// Quiche uses the `env_logger` crate, which uses `log` under the hood. `log`
/// requires that you only set the global logger once. That means that we have
/// to register the logger at `listen()` time for servers - for clients, we
/// should register loggers when the `quiche::Connection` is established.
pub(crate) fn capture_quiche_logs() {
    GLOBAL_LOGGER_ONCE.call_once(|| {
        use foundations::telemetry::log as foundations_log;
        use log::Level as std_level;

        let curr_logger =
            Arc::clone(&foundations_log::slog_logger()).read().clone();
        let scope_guard = slog_scope::set_global_logger(curr_logger);

        // Convert slog::Level from Foundations settings to log::Level
        let normalized_level = match foundations_log::verbosity() {
            LogVerbosity::Critical | LogVerbosity::Error => std_level::Error,
            LogVerbosity::Warning => std_level::Warn,
            LogVerbosity::Info => std_level::Info,
            LogVerbosity::Debug => std_level::Debug,
            LogVerbosity::Trace => std_level::Trace,
        };

        slog_stdlog::init_with_level(normalized_level).unwrap();

        // Dropping the scope guard replaces the slog Drain with
        // `slog::Discard`. The `log` crate cannot reset the global
        // logger, so retain the guard for the process lifetime.
        let _scope_guard = std::mem::ManuallyDrop::new(scope_guard);
    });
}

#[cfg(test)]
mod listener_stream_tests {
    use super::*;
    use crate::metrics::DefaultMetrics;
    use futures::StreamExt;

    #[tokio::test]
    async fn separates_initial_errors_from_listener_failure() {
        let (sender, incoming) = mpsc::channel::<
            io::Result<InitialQuicConnection<UdpSocket, DefaultMetrics>>,
        >(1);
        assert!(sender
            .send(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid initial",
            )))
            .await
            .is_ok());
        drop(sender);

        let listener_task = tokio::spawn(async {
            Err::<(), _>(io::Error::from_raw_os_error(13))
        });
        let mut stream = QuicConnectionStream::new(incoming, listener_task);

        let Some(Err(initial_error)) = stream.next().await else {
            panic!("missing initial error");
        };
        assert_eq!(initial_error.kind(), io::ErrorKind::InvalidData);
        assert!(stream.take_terminal_result().is_none());

        assert!(stream.next().await.is_none());
        let Some(QuicListenerTaskResult::Failed(listener_error)) =
            stream.take_terminal_result()
        else {
            panic!("missing listener failure");
        };
        assert_eq!(listener_error.raw_os_error(), Some(13));
    }

    #[tokio::test]
    async fn ready_listener_task_does_not_spin_while_sender_is_open() {
        let (sender, incoming) = mpsc::channel::<
            io::Result<InitialQuicConnection<UdpSocket, DefaultMetrics>>,
        >(1);
        let listener_task = tokio::spawn(async { Ok(()) });
        while !listener_task.is_finished() {
            tokio::task::yield_now().await;
        }
        let mut stream = QuicConnectionStream::new(incoming, listener_task);

        assert!(futures::poll!(stream.next()).is_pending());
        assert!(stream.take_terminal_result().is_none());

        drop(sender);
        assert!(stream.next().await.is_none());
        assert!(matches!(
            stream.take_terminal_result(),
            Some(QuicListenerTaskResult::Completed)
        ));
    }
}
