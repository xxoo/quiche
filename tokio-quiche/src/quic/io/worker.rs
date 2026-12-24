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

use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;
#[cfg(feature = "perf-quic-listener-metrics")]
use std::time::SystemTime;

use super::connection_stage::Close;
use super::connection_stage::ConnectionStage;
use super::connection_stage::ConnectionStageContext;
use super::connection_stage::Handshake;
use super::connection_stage::RunningApplication;
use super::gso::*;
use super::utilization_estimator::BandwidthReporter;

use crate::metrics::labels;
use crate::metrics::Metrics;
use crate::quic::connection::ApplicationOverQuic;
use crate::quic::connection::ClientMigrationOutcome;
use crate::quic::connection::ClientMigrationRequest;
use crate::quic::connection::ConnectionEndpointState;
use crate::quic::connection::HandshakeError;
use crate::quic::connection::HandshakeInfo;
use crate::quic::connection::Incoming;
use crate::quic::connection::QuicConnectionStats;
use crate::quic::connection::RouteCleanupGuard;
use crate::quic::connection::SharedConnectionIdGenerator;
use crate::quic::hooks::peer_ip_matches;
use crate::quic::hooks::ConnectionHook;
use crate::quic::router::ConnectionMapCommand;
use crate::quic::DscpHandle;
use crate::quic::QuicheConnection;
use crate::socket::MigratableUdpSocket;
use crate::BoxError;
use crate::QuicResult;

use boring::ssl::SslRef;
use datagram_socket::DatagramSocketSend;
use datagram_socket::DatagramSocketSendExt;
use datagram_socket::MaybeConnectedSocket;
use datagram_socket::QuicAuditStats;
use foundations::telemetry::log;
use foundations::telemetry::metrics::Gauge;
use foundations::telemetry::metrics::GaugeGuard;
use quiche::ConnectionId;
use quiche::Error as QuicheError;
use quiche::SendInfo;
use tokio::select;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::time;

// Number of incoming packets to be buffered in the incoming channel.
pub(crate) const INCOMING_QUEUE_SIZE: usize = 2048;

// Check if there are any incoming packets while sending data every this number
// of sent packets
pub(crate) const CHECK_INCOMING_QUEUE_RATIO: usize = INCOMING_QUEUE_SIZE / 16;

const RELEASE_TIMER_THRESHOLD: Duration = Duration::from_micros(250);

/// Stop queuing GSO packets, if packet size is below this threshold.
const GSO_THRESHOLD: usize = 1_000;

/// Size of each full egress buffer borrowed for a send burst.
///
/// Matches the maximum quiche buffer size so GSO batching is unaffected while
/// a connection is actively sending. Unlike a persistent per-connection
/// buffer, this memory is returned to the per-worker [`SEND_BUF_POOL`] before
/// the worker sleeps. The free list retains it for reuse (rather than truly
/// freeing it) but no idle connection owns an egress buffer.
const SEND_BUFFER_SIZE: usize = crate::buf_factory::BufFactory::MAX_BUF_SIZE;

/// Size of a temporary egress buffer when pooling is disabled.
///
/// The cold handshake and connection-close paths generate a single datagram at
/// a time. When pooling is enabled, they borrow a full-size buffer from
/// [`SEND_BUF_POOL`]; otherwise a one-MTU buffer is enough.
const TRANSIENT_SEND_BUFFER_SIZE: usize = 1500;

/// Allocates a zero-initialized egress buffer on the heap.
///
/// This is the cold path that fills [`SEND_BUF_POOL`] on a miss; steady-state
/// bursts borrow a recycled buffer via [`PooledSendBuf::acquire`] and never
/// hit this. The buffer is boxed (never a stack array) so that holding it
/// across the `.await` in [`IoWorker::flush_buffer_to_socket`] keeps the
/// worker's futures small and avoids uncontrolled stack growth.
fn alloc_send_buffer() -> Box<[u8]> {
    vec![0u8; SEND_BUFFER_SIZE].into_boxed_slice()
}

thread_local! {
    /// Per-runtime-worker free-list of egress scratch buffers.
    ///
    /// A buffer is borrowed for a single send burst and returned on drop, so
    /// its pages stay resident across bursts (no per-burst page fault or
    /// kernel zero-fill) while no idle connection retains a buffer: the pool
    /// holds at most [`SEND_BUF_POOL_CAP`] buffers per worker thread,
    /// independent of the connection count.
    static SEND_BUF_POOL: std::cell::RefCell<Vec<Box<[u8]>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Upper bound on egress buffers parked per worker thread. The natural
/// high-water mark is the number of connection tasks simultaneously suspended
/// at a flush `.await` on one runtime thread; returns beyond the cap are freed
/// so a burst spike cannot pin unbounded memory to a thread.
///
/// This is a fixed per-worker-thread reservation, independent of the
/// connection count: up to `SEND_BUF_POOL_CAP * SEND_BUFFER_SIZE`
/// (16 * 64 KiB = 1 MiB) per runtime worker thread. The pool is not shrunk
/// once grown, so after a burst it stays at its high-water mark for the
/// process lifetime.
const SEND_BUF_POOL_CAP: usize = 16;

/// Egress scratch buffer borrowed from the per-thread [`SEND_BUF_POOL`] and
/// returned to it on drop.
///
/// Behaves like the `Box<[u8]>` it replaces via `Deref`/`DerefMut`, so idle
/// connections still retain no egress buffer, but the backing pages are
/// recycled instead of re-faulted (and re-zeroed by the kernel) every burst.
struct PooledSendBuf(Box<[u8]>);

impl PooledSendBuf {
    fn acquire() -> Self {
        let buf = SEND_BUF_POOL
            .with(|pool| pool.borrow_mut().pop())
            .unwrap_or_else(|| {
                // Pool miss (cold path): allocate a fresh buffer and record it.
                // Re-using a parked buffer (the hot path) does not touch any
                // counter.
                crate::metrics::quic::send_buffer_pool_allocated().inc();
                alloc_send_buffer()
            });
        // No re-zeroing on reuse: quiche writes only the bytes it emits and
        // the flush path transmits solely `send_buf[..bytes_written]`, so any
        // stale bytes left by a previous burst are never sent.
        Self(buf)
    }
}

impl Drop for PooledSendBuf {
    fn drop(&mut self) {
        // Move the buffer out, leaving an empty (non-allocating) boxed slice
        // behind, so it can be returned to the pool. Storing a plain
        // `Box<[u8]>` rather than an `Option` keeps `Deref`/`DerefMut`
        // panic-free.
        let buf = std::mem::take(&mut self.0);
        // Returns to *this* thread's pool. With tokio work-stealing a task may
        // migrate across the flush `.await`, so a buffer can be acquired on one
        // worker and returned on another; this is benign, and the per-thread
        // cap keeps the total bounded by `cap * workers`.
        SEND_BUF_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < SEND_BUF_POOL_CAP {
                pool.push(buf);
            } else {
                // Pool already at capacity (cold path, only under burst
                // spikes): drop the buffer instead of parking it, and record
                // the discard. Returning to a non-full pool (the hot path)
                // does not touch any counter.
                crate::metrics::quic::send_buffer_pool_discarded().inc();
            }
        });
    }
}

impl std::ops::Deref for PooledSendBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for PooledSendBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Egress buffer used briefly outside the main write loop.
///
/// This preserves the runtime pooling switch for handshake and close paths:
/// pooling borrows a full-size recycled buffer, while disabling it allocates a
/// small one-off buffer.
enum TransientSendBuf {
    Pooled(PooledSendBuf),
    Unpooled(Box<[u8]>),
}

impl TransientSendBuf {
    fn acquire(pool_send_buffer: bool) -> Self {
        if pool_send_buffer {
            Self::Pooled(PooledSendBuf::acquire())
        } else {
            Self::Unpooled(
                vec![0u8; TRANSIENT_SEND_BUFFER_SIZE].into_boxed_slice(),
            )
        }
    }
}

impl AsRef<[u8]> for TransientSendBuf {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Pooled(buf) => &buf[..],
            Self::Unpooled(buf) => &buf[..],
        }
    }
}

impl AsMut<[u8]> for TransientSendBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Pooled(buf) => &mut buf[..],
            Self::Unpooled(buf) => &mut buf[..],
        }
    }
}

pub struct WriterConfig {
    pub pending_cid: Option<ConnectionId<'static>>,
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub with_gso: bool,
    pub pacing_offload: bool,
    pub with_pktinfo: bool,
    #[cfg(target_os = "linux")]
    pub(crate) ingress: Option<Arc<crate::socket::ingress::ReplySockets>>,
    pub fixed_peer_ip: Option<std::net::IpAddr>,
    /// Whether the worker borrows its egress buffer from a per-worker-thread
    /// pool for each send burst. When `false`, the worker keeps a persistent
    /// per-connection buffer for its lifetime instead.
    pub pool_send_buffer: bool,
}

#[derive(Default)]
pub(crate) struct WriteState {
    conn_established: bool,
    // A receive can produce a flight later, after an async TLS callback.
    handshake_flight_pending: bool,
    bytes_written: usize,
    segment_size: usize,
    num_pkts: usize,
    tx_time: Option<Instant>,
    has_pending_data: bool,
    // If pacer schedules packets too far into the future, we want to pause
    // sending, until the future arrives
    next_release_time: Option<Instant>,
    // The selected source and destination addresses for the current write
    // cycle.
    selected_path: Option<(SocketAddr, SocketAddr)>,
    // Iterator over the network paths that haven't been flushed yet.
    pending_paths: Vec<(SocketAddr, SocketAddr)>,
    #[cfg(target_os = "linux")]
    ingress_paths: Vec<IngressPath>,
}

#[cfg(target_os = "linux")]
struct IngressPath {
    endpoints: (SocketAddr, SocketAddr),
    ifindex: std::num::NonZeroU32,
    socket: Arc<tokio::net::UdpSocket>,
    unavailable: bool,
}

pub(crate) struct IoWorkerParams<Tx, M> {
    pub(crate) socket: MaybeConnectedSocket<Tx>,
    pub(crate) shutdown_tx: mpsc::Sender<()>,
    pub(crate) cfg: WriterConfig,
    pub(crate) audit_log_stats: Arc<QuicAuditStats>,
    pub(crate) write_state: WriteState,
    pub(crate) dscp_handle: Option<DscpHandle>,
    pub(crate) conn_map_cmd_tx: mpsc::UnboundedSender<ConnectionMapCommand>,
    pub(crate) route_cleanup: Option<RouteCleanupGuard>,
    pub(crate) cid_generator: Option<SharedConnectionIdGenerator>,
    pub(crate) client_migration_rx:
        Option<mpsc::UnboundedReceiver<ClientMigrationRequest>>,
    pub(crate) client_migration_socket: Option<MigratableUdpSocket>,
    pub(crate) endpoint_state: ConnectionEndpointState,
    #[cfg(feature = "perf-quic-listener-metrics")]
    pub(crate) init_rx_time: Option<SystemTime>,
    pub(crate) metrics: M,
    pub(crate) handshake_info: HandshakeInfo,
    pub(crate) active_conn_guard: GaugeGuard<Gauge>,
}

fn notify_path_events(
    connection_hook: Option<&(dyn ConnectionHook + Send + Sync + 'static)>,
    qconn: &mut QuicheConnection,
) {
    while let Some(path_event) = qconn.path_event_next() {
        if let Some(hook) = connection_hook {
            hook.on_path_event(qconn, &path_event);
        }
    }
}

pub(crate) struct IoWorker<Tx, M, S> {
    socket: MaybeConnectedSocket<Tx>,
    /// A field that signals to the listener task that the connection has gone
    /// away (nothing is sent here, listener task just detects the sender
    /// has dropped)
    shutdown_tx: mpsc::Sender<()>,
    cfg: WriterConfig,
    audit_log_stats: Arc<QuicAuditStats>,
    write_state: WriteState,
    dscp_handle: Option<DscpHandle>,
    conn_map_cmd_tx: mpsc::UnboundedSender<ConnectionMapCommand>,
    route_cleanup: Option<RouteCleanupGuard>,
    cid_generator: Option<SharedConnectionIdGenerator>,
    client_migration_rx: Option<mpsc::UnboundedReceiver<ClientMigrationRequest>>,
    client_migration_socket: Option<MigratableUdpSocket>,
    endpoint_state: ConnectionEndpointState,
    #[cfg(feature = "perf-quic-listener-metrics")]
    init_rx_time: Option<SystemTime>,
    metrics: M,
    /// The handshake deadline is enforced by the worker until the handshake
    /// completes, regardless of the connection stage. With 0-RTT early data,
    /// the application is started before the handshake completes, and a peer
    /// that never completes it could otherwise keep the connection in early
    /// data indefinitely.
    handshake_info: HandshakeInfo,
    conn_stage: S,
    bw_estimator: BandwidthReporter,
    /// Decrements the connections-in-memory gauge when the worker or its future
    /// is dropped.
    active_conn_guard: GaugeGuard<Gauge>,
}

async fn recv_client_migration(
    rx: &mut Option<mpsc::UnboundedReceiver<ClientMigrationRequest>>,
) -> Option<ClientMigrationRequest> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn recv_incoming(
    fixed_peer_ip: Option<std::net::IpAddr>, qconn: &mut QuicheConnection,
    mut pkt: Incoming,
) -> QuicResult<bool> {
    if !peer_ip_matches(fixed_peer_ip, pkt.peer_addr.ip()) {
        return Ok(false);
    }

    let recv_info = quiche::RecvInfo {
        from: pkt.peer_addr,
        to: pkt.local_addr,
    };

    if let Some(gro) = pkt.gro {
        for dgram in pkt.buf.chunks_mut(gro as usize) {
            qconn.recv(dgram, recv_info)?;
        }
    } else {
        qconn.recv(&mut pkt.buf, recv_info)?;
    }

    Ok(true)
}

impl<Tx, M, S> IoWorker<Tx, M, S>
where
    Tx: DatagramSocketSend + Send,
    M: Metrics,
    S: ConnectionStage,
{
    pub(crate) fn new(params: IoWorkerParams<Tx, M>, conn_stage: S) -> Self {
        let bw_estimator =
            BandwidthReporter::new(params.metrics.utilized_bandwidth());

        log::trace!("Creating IoWorker with stage: {conn_stage:?}");

        Self {
            socket: params.socket,
            shutdown_tx: params.shutdown_tx,
            cfg: params.cfg,
            audit_log_stats: params.audit_log_stats,
            write_state: params.write_state,
            dscp_handle: params.dscp_handle,
            conn_map_cmd_tx: params.conn_map_cmd_tx,
            route_cleanup: params.route_cleanup,
            cid_generator: params.cid_generator,
            client_migration_rx: params.client_migration_rx,
            client_migration_socket: params.client_migration_socket,
            endpoint_state: params.endpoint_state,
            #[cfg(feature = "perf-quic-listener-metrics")]
            init_rx_time: params.init_rx_time,
            metrics: params.metrics,
            handshake_info: params.handshake_info,
            active_conn_guard: params.active_conn_guard,
            conn_stage,
            bw_estimator,
        }
    }

    async fn fill_available_scids(&mut self, qconn: &mut QuicheConnection) {
        self.fill_available_scids_with(qconn, random_u128).await;
    }

    async fn fill_available_scids_with(
        &mut self, qconn: &mut QuicheConnection,
        mut next_reset_token: impl FnMut() -> u128,
    ) {
        if qconn.scids_left() == 0 {
            return;
        }
        let Some(cid_generator) = self.cid_generator.clone() else {
            return;
        };
        let Some(owner) = self
            .route_cleanup
            .as_ref()
            .map(|cleanup| cleanup.owner().clone())
        else {
            return;
        };

        let current_cid = qconn.source_id().into_owned();
        for _ in 0..qconn.scids_left() {
            // We don't emit stateless resets, so any unguessable value is fine
            let reset_token = next_reset_token();
            let new_cid = cid_generator.new_connection_id();
            let (result_tx, result_rx) = oneshot::channel();
            let newly_tracked =
                self.route_cleanup.as_mut().is_some_and(|route_cleanup| {
                    route_cleanup.track(new_cid.clone())
                });
            if !newly_tracked {
                // The generator repeated one of this owner's live CIDs.
                continue;
            }
            // Tracking before the asynchronous command makes cancellation
            // enqueue an owner-scoped unmap after the map command.
            if self
                .conn_map_cmd_tx
                .send(ConnectionMapCommand::MapCid {
                    owner: owner.clone(),
                    existing_cid: current_cid.clone(),
                    new_cid: new_cid.clone(),
                    result: result_tx,
                })
                .is_err()
            {
                if let Some(route_cleanup) = &mut self.route_cleanup {
                    route_cleanup.forget(&new_cid);
                }
                // The connection map is gone, so no new CID can be routed.
                return;
            }

            match result_rx.await {
                Ok(true) => {},
                Ok(false) => {
                    if let Some(route_cleanup) = &mut self.route_cleanup {
                        route_cleanup.forget(&new_cid);
                    }
                    continue;
                },
                Err(_) => {
                    // Router shutdown drops the entire map. No mapping remains
                    // to clean, and the CID was never added to quiche.
                    if let Some(route_cleanup) = &mut self.route_cleanup {
                        route_cleanup.forget(&new_cid);
                    }
                    return;
                },
            }

            if qconn.new_scid(&new_cid, reset_token, false).is_err() {
                // The route was confirmed first. Roll it back when quiche no
                // longer has capacity or rejects the generated CID.
                self.unmap_cid(new_cid);
                return;
            }
        }
    }

    fn unmap_cid(&mut self, cid: ConnectionId<'static>) {
        let owner = self
            .route_cleanup
            .as_ref()
            .map(|cleanup| cleanup.owner().clone());
        if let Some(route_cleanup) = &mut self.route_cleanup {
            route_cleanup.forget(&cid);
        }
        // If the connection map is gone, the ID is already "unmapped"
        let _ = self
            .conn_map_cmd_tx
            .send(ConnectionMapCommand::UnmapCid { cid, owner });
    }

    fn retire_pending_cid(&mut self) {
        if let Some(cid) = self.cfg.pending_cid.take() {
            self.unmap_cid(cid);
        }
    }

    async fn refresh_connection_ids(&mut self, qconn: &mut QuicheConnection) {
        // The application can start in 0-RTT. Late early-data packets
        // still use the Initial DCID until the handshake completes.
        if qconn.is_established() {
            self.retire_pending_cid();
        }

        // Top up the connection's active CIDs
        self.fill_available_scids(qconn).await;

        // Remove retired CIDs from the ingress router
        while let Some(retired_cid) = qconn.retired_scid_next() {
            self.unmap_cid(retired_cid);
        }
    }

    fn handle_client_migration(
        &mut self, qconn: &mut QuicheConnection, request: ClientMigrationRequest,
    ) {
        let outcome = self.try_client_migration(
            qconn,
            request.socket,
            request.local_addr,
            request.peer_addr,
        );

        let _ = request.response.send(outcome);
    }

    fn try_client_migration(
        &mut self, qconn: &mut QuicheConnection, socket: tokio::net::UdpSocket,
        local_addr: SocketAddr, peer_addr: SocketAddr,
    ) -> QuicResult<ClientMigrationOutcome> {
        let Some(client_migration_socket) = &self.client_migration_socket else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "connection is not migratable",
            )
            .into());
        };

        if peer_addr != self.cfg.peer_addr {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "migrated UDP socket peer address {peer_addr} does not \
                     match connection peer address {}",
                    self.cfg.peer_addr
                ),
            )
            .into());
        }

        if !qconn.is_established() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "connection migration requires an established QUIC connection",
            )
            .into());
        }

        if qconn.is_closed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "connection is already closed",
            )
            .into());
        }

        if qconn
            .peer_transport_params()
            .is_some_and(|params| params.disable_active_migration)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "peer disabled active migration",
            )
            .into());
        }

        qconn
            .probe_path(local_addr, peer_addr)
            .map_err(|error| Box::new(error) as BoxError)?;
        qconn
            .migrate_source(local_addr)
            .map_err(|error| Box::new(error) as BoxError)?;

        let previous_local_addr =
            client_migration_socket.replace(socket, local_addr, peer_addr)?;
        self.cfg.local_addr = local_addr;
        self.endpoint_state.set_local_addr(local_addr);
        self.write_state.selected_path = None;
        self.write_state.pending_paths.clear();
        self.write_state.has_pending_data = true;
        qconn.revalidate_pmtu();

        Ok(ClientMigrationOutcome {
            previous_local_addr,
            local_addr,
            peer_addr,
            datagram_payload_max: qconn.dgram_max_writable_len(),
        })
    }

    async fn work_loop<A: ApplicationOverQuic>(
        &mut self, qconn: &mut QuicheConnection,
        ctx: &mut ConnectionStageContext<A>,
    ) -> QuicResult<()> {
        const DEFAULT_SLEEP: Duration = Duration::from_secs(60);
        let mut current_deadline: Option<Instant> = None;
        let mut client_migration_rx = self.client_migration_rx.take();
        let sleep = time::sleep(DEFAULT_SLEEP);
        tokio::pin!(sleep);

        // Without pooling, the IO worker owns one egress buffer for the entire
        // connection, including idle periods. With pooling, this remains `None`
        // and each send burst borrows a buffer from the per-worker pool.
        let mut persistent_send_buf: Option<Box<[u8]>> =
            (!self.cfg.pool_send_buffer).then(alloc_send_buffer);

        loop {
            let now = Instant::now();

            self.write_state.has_pending_data = true;

            // Transient egress buffer for this wakeup's send burst when pooling
            // is enabled. Borrowed from the per-worker pool on demand (see
            // below) and returned after the burst, before the worker sleeps in
            // the `select!` further down, so idle connections still hold no
            // egress buffer. Stays `None` when a persistent buffer is used.
            let mut pooled_send_buf: Option<PooledSendBuf> = None;

            while self.write_state.has_pending_data {
                let mut packets_sent = 0;

                // Drain received packets periodically because they contain ACKs
                // and the bounded receive queue stalls new packets when full.
                let mut did_recv = false;
                while let Some(pkt) = ctx
                    .in_pkt
                    .take()
                    .or_else(|| ctx.incoming_pkt_receiver.try_recv().ok())
                {
                    did_recv |= self.process_incoming(qconn, pkt)?;
                }

                // Deliver transport-generated events before the application can
                // consume them.
                notify_path_events(ctx.connection_hook.as_deref(), qconn);

                self.conn_stage.on_read(did_recv, qconn, ctx)?;

                // Deliver events generated by application reads or writes.
                notify_path_events(ctx.connection_hook.as_deref(), qconn);
                self.refresh_connection_ids(qconn).await;

                if self.write_state.next_release_time.is_some() {
                    self.refresh_gcongestion_release_time(qconn, now);
                }

                let can_release = match self.write_state.next_release_time {
                    None => true,
                    Some(next_release) =>
                        next_release
                            .checked_duration_since(now)
                            .unwrap_or_default() <
                            RELEASE_TIMER_THRESHOLD,
                };

                self.write_state.has_pending_data &= can_release;

                if did_recv && !qconn.is_established() {
                    self.write_state.handshake_flight_pending = true;
                }

                while self.write_state.has_pending_data &&
                    packets_sent < CHECK_INCOMING_QUEUE_RATIO
                {
                    // Use the persistent per-connection buffer when pooling is
                    // disabled. Otherwise borrow a buffer from the per-worker
                    // pool on the first gather of this send burst and reuse it
                    // for the remainder of the burst; it is returned at the end
                    // of the enclosing block (below), before the worker sleeps,
                    // so idle connections hold no egress buffer.
                    let send_buf: &mut [u8] =
                        if let Some(buf) = persistent_send_buf.as_deref_mut() {
                            buf
                        } else {
                            &mut pooled_send_buf
                                .get_or_insert_with(PooledSendBuf::acquire)[..]
                        };

                    self.gather_data_from_quiche_conn(qconn, send_buf, false)?;

                    // Break if the connection is closed
                    if qconn.is_closed() {
                        self.client_migration_rx = client_migration_rx;
                        return Ok(());
                    }

                    let mut flush_operation_token =
                        TrackMidHandshakeFlush::new(self.metrics.clone());

                    self.flush_buffer_to_socket(&send_buf[..]).await;

                    flush_operation_token.mark_complete();

                    packets_sent += self.write_state.num_pkts;

                    if let ControlFlow::Break(reason) =
                        self.conn_stage.on_flush(qconn, ctx)
                    {
                        self.client_migration_rx = client_migration_rx;
                        return reason;
                    }
                }
            }

            // Return the borrowed egress buffer to the per-worker pool before
            // sleeping so it is not held while the connection is idle. The
            // persistent buffer (when pooling is disabled) is intentionally
            // kept across sleeps for the connection's lifetime.
            drop(pooled_send_buf);

            self.bw_estimator.update(qconn, now);

            self.audit_log_stats
                .set_max_bandwidth(self.bw_estimator.max_bandwidth);
            self.audit_log_stats.set_max_loss_pct(
                (self.bw_estimator.max_loss_pct * 100_f32).round() as u8,
            );

            let new_deadline = min_of_some(
                qconn.timeout_instant(),
                self.write_state.next_release_time,
            );
            let new_deadline =
                min_of_some(new_deadline, self.handshake_deadline(qconn));

            if new_deadline != current_deadline {
                current_deadline = new_deadline;

                sleep
                    .as_mut()
                    .reset(new_deadline.unwrap_or(now + DEFAULT_SLEEP).into());
            }

            let incoming_recv = &mut ctx.incoming_pkt_receiver;
            let application = &mut ctx.application;

            select! {
                biased;
                () = &mut sleep => {
                    // It's very important that we keep the timeout arm at the top of this loop so
                    // that we poll it every time we need to. Since this is a biased `select!`, if
                    // we put this behind another arm, we could theoretically starve the sleep arm
                    // and hang connections.
                    //
                    // See https://docs.rs/tokio/latest/tokio/macro.select.html#fairness for more
                    qconn.on_timeout();

                    self.write_state.next_release_time = None;
                    current_deadline = None;
                    sleep.as_mut().reset((now + DEFAULT_SLEEP).into());
                }
                Some(pkt) = incoming_recv.recv() => ctx.in_pkt = Some(pkt),
                Some(request) = recv_client_migration(&mut client_migration_rx),
                    if client_migration_rx.is_some() =>
                {
                    self.handle_client_migration(qconn, request);
                    self.write_state.next_release_time = None;
                    current_deadline = None;
                    sleep.as_mut().reset((now + DEFAULT_SLEEP).into());
                }
                directive = self.wait_for_data_or_handshake(qconn, application) => {
                    match directive? {
                        WaitForDataOrHandshakeDirective::Flush(send_buf) => {
                            // The handshake data was gathered into this
                            // on-demand buffer; flush it here (outside the
                            // select! so the flush cannot be cancelled), then
                            // return it to the pool or drop it.
                            self.flush_buffer_to_socket(send_buf.as_ref()).await;
                        }
                        WaitForDataOrHandshakeDirective::Noop => {}
                    }
                },
            };

            if let Err(error) = self.enforce_handshake_deadline(qconn) {
                self.client_migration_rx = client_migration_rx;
                return Err(error);
            }
        }
    }

    #[cfg(feature = "perf-quic-listener-metrics")]
    fn measure_complete_handshake_time(&mut self) {
        if let Some(init_rx_time) = self.init_rx_time.take() {
            if let Ok(delta) = init_rx_time.elapsed() {
                self.metrics
                    .handshake_time_seconds(
                        labels::QuicHandshakeStage::HandshakeResponse,
                    )
                    .observe(delta.as_nanos() as u64);
            }
        }
    }

    /// Refreshes a cached wait from the active gcongestion path's current
    /// pacer.
    fn refresh_gcongestion_release_time(
        &mut self, qconn: &QuicheConnection, now: Instant,
    ) {
        // Reads and application callbacks can change the active path or pacing
        // decision. Preserve the separate legacy pacer's retry semantics.
        if !qconn.gcongestion_enabled().unwrap_or(false) {
            return;
        }

        self.write_state.next_release_time = qconn
            .get_next_release_time()
            .and_then(|release| release.time(now))
            .and_then(|release| {
                let horizon = qconn.max_release_into_future();
                if release.duration_since(now) >= horizon {
                    Some(release - horizon)
                } else {
                    None
                }
            });
    }

    /// Gathers one or more packets from quiche into `send_buf`.
    ///
    /// A single-packet gather leaves a full buffer available for the next
    /// packet instead of generating a short packet in the remaining tail.
    fn gather_data_from_quiche_conn(
        &mut self, qconn: &mut QuicheConnection, send_buf: &mut [u8],
        single_packet: bool,
    ) -> QuicResult<usize> {
        let mut segment_size = None;
        let mut send_info = None;

        self.write_state.num_pkts = 0;
        self.write_state.bytes_written = 0;

        self.write_state.selected_path = None;

        let now = Instant::now();

        let send_buf = {
            let trunc = UDP_MAX_GSO_PACKET_SIZE.min(send_buf.len());
            &mut send_buf[..trunc]
        };

        #[cfg(feature = "gcongestion")]
        let gcongestion_enabled = true;

        #[cfg(not(feature = "gcongestion"))]
        let gcongestion_enabled = qconn.gcongestion_enabled().unwrap_or(false);

        // CONNECTION_CLOSE bypasses the congestion window in quiche. The
        // close stage has just one flush, so a future pacer deadline would
        // silently discard it instead of deferring normal traffic.
        let closing = qconn.local_error().is_some();
        let initial_release_decision = if gcongestion_enabled && !closing {
            let initial_release_decision = qconn.get_next_release_time();

            if let Some(future_release_time) =
                initial_release_decision.as_ref().and_then(|v| v.time(now))
            {
                let max_into_fut = qconn.max_release_into_future();

                if future_release_time.duration_since(now) >= max_into_fut {
                    // Wake when the packet enters the release horizon. A
                    // fixed retry interval can oversleep that boundary and
                    // repeatedly leave a rate-limited sender underutilized.
                    self.write_state.next_release_time =
                        Some(future_release_time - max_into_fut);
                    self.write_state.has_pending_data = false;
                    return Ok(0);
                }
            }

            initial_release_decision
        } else {
            None
        };

        let handshake_bytes_before = self
            .write_state
            .handshake_flight_pending
            .then(|| qconn.stats().handshake_sent_bytes);

        let buffer_write_outcome = loop {
            let outcome = self.write_packet_to_buffer(
                qconn,
                send_buf,
                &mut send_info,
                segment_size,
            );

            let packet_size = match outcome {
                Ok(0) => break Ok(0),

                Ok(bytes_written) => bytes_written,

                Err(e) => break Err(e),
            };

            // Flush after one packet when GSO is disabled or the caller needs
            // each packet to start with a full buffer.
            if single_packet || !self.cfg.with_gso {
                break outcome;
            }

            // Never ask quiche to write to an empty tail. The legacy
            // pacer can additionally restrict the batch to its send quantum.
            let max_send_size = send_buf.len();
            #[cfg(not(feature = "gcongestion"))]
            let max_send_size = if gcongestion_enabled {
                max_send_size
            } else {
                tune_max_send_size(
                    segment_size,
                    qconn.send_quantum(),
                    max_send_size,
                )
            };

            let buffer_is_full = self.write_state.num_pkts ==
                UDP_MAX_SEGMENT_COUNT ||
                self.write_state.bytes_written >= max_send_size;

            if buffer_is_full {
                break outcome;
            }

            // Flush to network when the newly generated packet size is
            // different from previously written packet, as GSO needs packets
            // to have the same size, except for the last one in the buffer.
            // The last packet may be smaller than the previous size.
            match segment_size {
                Some(size)
                    if packet_size != size || packet_size < GSO_THRESHOLD =>
                    break outcome,
                None => segment_size = Some(packet_size),
                _ => (),
            }

            if gcongestion_enabled {
                // Start a new batch if the next packet has a different release
                // time or cannot be part of a burst.
                if let Some(initial_release_decision) = initial_release_decision {
                    match qconn.get_next_release_time() {
                        Some(release)
                            if release.can_burst() ||
                                release.time_eq(
                                    &initial_release_decision,
                                    now,
                                ) => {},
                        _ => break outcome,
                    }
                }
            }
        };

        let tx_time = if closing || !self.pacing_enabled(qconn) {
            None
        } else if gcongestion_enabled {
            initial_release_decision.and_then(|v| v.time(now))
        } else {
            send_info.map(|v| v.at)
        };

        self.write_state.conn_established = qconn.is_established();

        // A failed gather can advance the byte counter even if the batch is
        // never sent.
        let count_flight = !self.write_state.conn_established &&
            buffer_write_outcome.is_ok() &&
            handshake_bytes_before.is_some_and(|before| {
                qconn.stats().handshake_sent_bytes > before
            });

        if count_flight {
            self.audit_log_stats.increment_handshake_flights();
        }

        if count_flight || self.write_state.conn_established {
            self.write_state.handshake_flight_pending = false;
        }

        self.write_state.tx_time = tx_time;
        self.write_state.segment_size =
            segment_size.unwrap_or(self.write_state.bytes_written);

        if !gcongestion_enabled {
            if let Some(time) = tx_time {
                const DEFAULT_MAX_INTO_FUTURE: Duration =
                    Duration::from_millis(1);
                if time
                    .checked_duration_since(now)
                    .map(|d| d > DEFAULT_MAX_INTO_FUTURE)
                    .unwrap_or(false)
                {
                    self.write_state.next_release_time =
                        Some(now + DEFAULT_MAX_INTO_FUTURE.mul_f32(0.8));
                    self.write_state.has_pending_data = false;
                    return Ok(0);
                }
            }
        }

        buffer_write_outcome
    }

    /// Selects a network path, if none already selected.
    ///
    /// This will return the first path available in the write state's
    /// `pending_paths` iterator. If that is empty a new iterator will be
    /// created by querying quiche itself.
    ///
    /// A wildcard server can receive migration probes on a different local
    /// address. A client has just one active UDP socket.
    fn select_path(
        &mut self, qconn: &QuicheConnection,
    ) -> Option<(SocketAddr, SocketAddr)> {
        if self.write_state.selected_path.is_some() {
            return self.write_state.selected_path;
        }

        if self.write_state.pending_paths.is_empty() {
            let from = self.cfg.local_addr;
            self.write_state.pending_paths.extend(
                qconn
                    .send_paths()
                    .filter(|(local, _)| qconn.is_server() || *local == from),
            );
            self.write_state.pending_paths.reverse();
        }
        self.write_state.pending_paths.pop()
    }

    #[cfg(not(feature = "gcongestion"))]
    fn pacing_enabled(&self, qconn: &QuicheConnection) -> bool {
        self.cfg.pacing_offload && qconn.pacing_enabled()
    }

    #[cfg(feature = "gcongestion")]
    fn pacing_enabled(&self, _qconn: &QuicheConnection) -> bool {
        self.cfg.pacing_offload
    }

    fn write_packet_to_buffer(
        &mut self, qconn: &mut QuicheConnection, send_buf: &mut [u8],
        send_info: &mut Option<SendInfo>, segment_size: Option<usize>,
    ) -> QuicResult<usize> {
        let mut send_buf = &mut send_buf[self.write_state.bytes_written..];
        if send_buf.len() > segment_size.unwrap_or(usize::MAX) {
            // Never let the buffer be longer than segment size, for GSO to
            // function properly.
            send_buf = &mut send_buf[..segment_size.unwrap_or(usize::MAX)];
        }

        // On the first call to `select_path()` a path will be chosen based on
        // the local address the connection initially landed on. Once a path is
        // selected following calls to `select_path()` will return it, until it
        // is reset at the start of the next write cycle.
        //
        // The path is then passed to `send_on_path()` which will only generate
        // packets meant for that path, this way a single GSO buffer will only
        // contain packets that belong to the same network path, which is
        // required because the from/to addresses for each `sendmsg()` call
        // apply to the whole GSO buffer.
        let (from, to) = self.select_path(qconn).unzip();

        match qconn.send_on_path(send_buf, from, to) {
            Ok((packet_size, info)) => {
                let _ = send_info.get_or_insert(info);

                self.write_state.bytes_written += packet_size;
                self.write_state.num_pkts += 1;

                let from = send_info.as_ref().map(|info| info.from);
                let to = send_info.as_ref().map(|info| info.to);

                self.write_state.selected_path = from.zip(to);

                self.write_state.has_pending_data = true;

                Ok(packet_size)
            },

            Err(QuicheError::Done) => {
                // After a successful write, Done may only mean the next
                // packet did not fit the GSO segment or remaining buffer.
                // Flush, then try this path with a fresh buffer. Done on
                // an empty buffer leaves no selected path to requeue.
                self.write_state
                    .pending_paths
                    .extend(self.write_state.selected_path);
                self.write_state.has_pending_data =
                    !self.write_state.pending_paths.is_empty();

                Ok(0)
            },

            Err(e) => {
                let error_code = if let Some(local_error) = qconn.local_error() {
                    local_error.error_code
                } else {
                    let internal_error_code =
                        quiche::WireErrorCode::InternalError as u64;
                    let _ = qconn.close(false, internal_error_code, &[]);

                    internal_error_code
                };

                self.audit_log_stats
                    .set_sent_conn_close_transport_error_code(error_code as i64);

                Err(Box::new(e))
            },
        }
    }

    async fn flush_buffer_to_socket(&mut self, send_buf: &[u8]) {
        if self.write_state.bytes_written > 0 {
            let current_send_buf = &send_buf[..self.write_state.bytes_written];

            let (from, to) = self.write_state.selected_path.unzip();

            let to = to.unwrap_or(self.cfg.peer_addr);
            #[cfg(target_os = "linux")]
            let ingress_slot = if self.cfg.ingress.is_some() {
                let Some(slot) =
                    self.write_state.ingress_paths.iter().position(|path| {
                        Some(path.endpoints) == self.write_state.selected_path
                    })
                else {
                    self.metrics.write_errors(labels::QuicWriteError::Err).inc();
                    return;
                };
                Some(slot)
            } else {
                None
            };
            #[cfg(target_os = "linux")]
            let pinned = ingress_slot
                .map(|i| self.write_state.ingress_paths[i].socket.as_ref());
            #[cfg(not(target_os = "linux"))]
            let pinned: Option<&tokio::net::UdpSocket> = None;
            let from = from.filter(|_| pinned.is_some() || self.cfg.with_pktinfo);

            let dscp = self.dscp_handle.as_ref().and_then(DscpHandle::get);
            let tx_time = self.write_state.tx_time;
            // Don't bypass the socket wrapper when control messages cannot be
            // applied.
            let needs_cmsg =
                cfg!(all(target_os = "linux", not(feature = "fuzzing"))) &&
                    (dscp.is_some() || from.is_some() || tx_time.is_some());

            let send_res = if let (Some(udp_socket), true) = (
                pinned.or_else(|| self.socket.as_udp_socket()),
                pinned.is_some() || self.cfg.with_gso || needs_cmsg,
            ) {
                // Only UDP supports GSO and per-packet control messages.
                let segment_size =
                    self.cfg.with_gso.then_some(self.write_state.segment_size);
                match send_to(
                    udp_socket,
                    to,
                    from,
                    current_send_buf,
                    segment_size,
                    tx_time,
                    dscp,
                    self.metrics
                        .write_errors(labels::QuicWriteError::WouldBlock),
                    self.metrics.send_to_wouldblock_duration_s(),
                )
                .await
                {
                    // Routes that can't segment, such as those without
                    // checksum offload before Linux 6.11 or through IPsec,
                    // fail every segmented send with EIO. The kernel sent
                    // nothing, so resend unsegmented.
                    #[cfg(all(target_os = "linux", not(feature = "fuzzing")))]
                    Err(e)
                        if segment_size.is_some() &&
                            e.raw_os_error() == Some(libc::EIO) =>
                    {
                        log::debug!("UDP segmentation failed with EIO, sending one datagram per call"; "peer_addr" => to);
                        self.cfg.with_gso = false;
                        self.metrics.gso_fallback_count().inc();
                        send_unsegmented(
                            udp_socket,
                            to,
                            from,
                            current_send_buf,
                            self.write_state.segment_size,
                            tx_time,
                            dscp,
                            self.metrics
                                .write_errors(labels::QuicWriteError::WouldBlock),
                            self.metrics.send_to_wouldblock_duration_s(),
                        )
                        .await
                    },
                    res => res,
                }
            } else {
                self.socket.send_to(current_send_buf, to).await
            };

            #[cfg(feature = "perf-quic-listener-metrics")]
            self.measure_complete_handshake_time();

            #[cfg(target_os = "linux")]
            if let Some(i) = ingress_slot {
                let path = &mut self.write_state.ingress_paths[i];
                if let Err(error) = &send_res {
                    if !path.unavailable {
                        log::warn!("QUIC ingress reply path unavailable";
                            "ifindex" => path.ifindex.get(), "local" => path.endpoints.0,
                            "peer" => path.endpoints.1, "error" => error);
                    }
                }
                path.unavailable = send_res.is_err();
            }
            match send_res {
                Ok(n) =>
                    if n < self.write_state.bytes_written {
                        self.metrics
                            .write_errors(labels::QuicWriteError::Partial)
                            .inc();
                    },

                Err(_) => {
                    self.metrics.write_errors(labels::QuicWriteError::Err).inc();
                },
            }
        }
    }

    /// The deadline before which the handshake must complete, if it hasn't
    /// completed yet.
    fn handshake_deadline(&self, qconn: &QuicheConnection) -> Option<Instant> {
        if qconn.is_established() {
            return None;
        }

        self.handshake_info.deadline()
    }

    /// Closes the connection if the handshake didn't complete before its
    /// deadline.
    fn enforce_handshake_deadline(
        &self, qconn: &mut QuicheConnection,
    ) -> QuicResult<()> {
        if !qconn.is_established() && self.handshake_info.is_expired() {
            let err = quiche::WireErrorCode::ApplicationError as u64;
            let _ = qconn.close(false, err, &[]);
            return Err(HandshakeError::Timeout.into());
        }

        Ok(())
    }

    /// Process the incoming packet
    fn process_incoming(
        &mut self, qconn: &mut QuicheConnection, pkt: Incoming,
    ) -> QuicResult<bool> {
        // Check every packet so a busy peer cannot bypass the deadline.
        self.enforce_handshake_deadline(qconn)?;
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.cfg.ingress.as_ref() {
            let path = (pkt.local_addr, pkt.peer_addr);
            let Some(index) = pkt.ingress_ifindex else {
                return Ok(false);
            };
            if let Some(existing) = self
                .write_state
                .ingress_paths
                .iter()
                .find(|p| p.endpoints == path)
            {
                // An unverified packet (or a delayed packet on another NIC)
                // may not redirect this path, even if it carries a known CID.
                if existing.ifindex != index {
                    return Ok(false);
                }
            } else {
                let accepted = recv_incoming(self.cfg.fixed_peer_ip, qconn, pkt)?;
                if accepted && qconn.is_path_validated(path.0, path.1).is_ok() {
                    self.write_state.ingress_paths.retain(|p| {
                        qconn
                            .is_path_validated(p.endpoints.0, p.endpoints.1)
                            .is_ok()
                    });
                    let socket = match pool.writer(path.0, index) {
                        Ok(socket) => socket,
                        Err(error)
                            if self.write_state.ingress_paths.is_empty() =>
                            return Err(error.into()),
                        Err(error) => {
                            // A candidate cannot take down an established path.
                            self.metrics
                                .write_errors(labels::QuicWriteError::Err)
                                .inc();
                            log::warn!("Cannot probe QUIC ingress reply path"; "error" => error);
                            return Ok(accepted);
                        },
                    };
                    self.write_state.ingress_paths.push(IngressPath {
                        endpoints: path,
                        ifindex: index,
                        socket,
                        unavailable: false,
                    });
                }
                return Ok(accepted);
            }
        }
        recv_incoming(self.cfg.fixed_peer_ip, qconn, pkt)
    }

    // Process application data after establishment. Before then, a BoringSSL
    // wakeup might require quiche to send handshake packets.
    //
    // TODO(erittenhouse): Decouple `wait_for_data` from the application.
    // `wait_for_quiche` depends on IOW methods, preventing a default
    // `ConnectionStage` implementation.
    //
    // # Cancel safety
    //
    // This future is polled as an arm of the `select!` in `Self::work_loop`, so
    // it must be cancel-safe. Another arm may complete first and drop it at any
    // `.await`. `ApplicationOverQuic::wait_for_data` is also cancel-safe, and
    // the handshake branch retains only its local `send_buf` across `.await`.
    // Cancellation returns or frees that buffer. The next poll gathers its
    // bytes again. Preserve this property when modifying the function.
    async fn wait_for_data_or_handshake<A: ApplicationOverQuic>(
        &mut self, qconn: &mut QuicheConnection, quic_application: &mut A,
    ) -> QuicResult<WaitForDataOrHandshakeDirective> {
        if quic_application.should_act() {
            // Poll the application to make progress.
            //
            // Once the connection has been established (i.e. the handshake is
            // complete), we only poll the application.
            //
            // The exception is 0-RTT in TLS 1.3, where the full handshake is
            // still in progress but we have 0-RTT keys to process early data.
            // This means TLS callbacks might only be polled on the next timeout
            // or when a packet is received from the peer.
            quic_application.wait_for_data(qconn).await?;
            Ok(WaitForDataOrHandshakeDirective::Noop)
        } else {
            // Poll quiche to make progress on handshake callbacks, gathering
            // any handshake packets into an on-demand buffer that the caller
            // flushes. `wait_for_quiche()` returns it only after generating a
            // packet, so pending handshake waits do not retain a buffer.
            let send_buf = self.wait_for_quiche(qconn).await?;
            Ok(WaitForDataOrHandshakeDirective::Flush(send_buf))
        }
    }

    /// Check if Quiche has any packets to send
    ///
    /// If yes: fills buffer and updates self.write_state.bytes_written
    /// If no: Poll::Pending
    ///
    /// # Example
    ///
    /// This function can be used, for example, to drive an asynchronous TLS
    /// handshake. Each call to `gather_data_from_quiche_conn` attempts to
    /// progress the handshake via a call to `quiche::Connection.send()` -
    /// once one of the `gather_data_from_quiche_conn()` calls writes to the
    /// send buffer, we signal to the caller which has to take care of flushing
    ///
    /// # Cancel safety
    ///
    /// This future is awaited (indirectly) as an arm of the `select!` in
    /// [`Self::work_loop`], so it MUST be cancel safe. The `poll_fn` below
    /// holds no state across polls other than what lives in `self.write_state`,
    /// so dropping the future between polls loses nothing: the next call simply
    /// re-gathers. Take care to preserve this property when modifying it.
    async fn wait_for_quiche(
        &mut self, qconn: &mut QuicheConnection,
    ) -> QuicResult<TransientSendBuf> {
        let send_buf = std::future::poll_fn(|_| {
            // Allocate inside this closure so a pending poll immediately
            // returns its buffer to the pool instead of retaining it across
            // the select! wait.
            let mut send_buf =
                TransientSendBuf::acquire(self.cfg.pool_send_buffer);

            match self.gather_data_from_quiche_conn(
                qconn,
                send_buf.as_mut(),
                true,
            ) {
                Ok(bytes_written) => {
                    // Do not call `gather()` twice without an intervening
                    // `flush()`. Consecutive calls may overwrite data or delay
                    // handshake completion.
                    if bytes_written == 0 && self.write_state.bytes_written == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(send_buf))
                    }
                },
                _ => Poll::Ready(Err(quiche::Error::TlsFail)),
            }
        })
        .await?;
        Ok(send_buf)
    }
}

/// Whether caller of [`wait_for_data_or_handshake`] is required to
/// call [`flush_buffer_to_socket`].
///
/// `Flush` carries the on-demand buffer the handshake data was gathered into so
/// the caller can flush it and then return it to the pool or drop it.
#[must_use]
enum WaitForDataOrHandshakeDirective {
    Noop,
    Flush(TransientSendBuf),
}

pub struct Running<Tx, M, A> {
    pub(crate) params: IoWorkerParams<Tx, M>,
    pub(crate) context: ConnectionStageContext<A>,
    /// See [`QuicConnectionParams::quiche_conn`].
    pub(crate) qconn: Box<QuicheConnection>,
}

impl<Tx, M, A> Running<Tx, M, A> {
    pub fn ssl(&mut self) -> &mut SslRef {
        // Deref to pick `Connection::as_mut` over `Box::as_mut`.
        (*self.qconn).as_mut()
    }
}

pub(crate) struct Closing<Tx, M, A> {
    pub(crate) params: IoWorkerParams<Tx, M>,
    pub(crate) context: ConnectionStageContext<A>,
    pub(crate) work_loop_result: QuicResult<()>,
    /// See [`QuicConnectionParams::quiche_conn`].
    pub(crate) qconn: Box<QuicheConnection>,
}

pub enum RunningOrClosing<Tx, M, A> {
    Running(Running<Tx, M, A>),
    Closing(Closing<Tx, M, A>),
}

impl<Tx, M> IoWorker<Tx, M, Handshake>
where
    Tx: DatagramSocketSend + Send,
    M: Metrics,
{
    pub(crate) async fn run<A>(
        mut self, mut qconn: Box<QuicheConnection>,
        mut ctx: ConnectionStageContext<A>,
    ) -> RunningOrClosing<Tx, M, A>
    where
        A: ApplicationOverQuic,
    {
        // The `ex_data` waker must remain stable for this task. Moving a future
        // with an async callback to another task leaves a stale waker that
        // wakes the wrong task.
        std::future::poll_fn(|cx| {
            // Deref to pick `Connection::as_mut` over `Box::as_mut`.
            let ssl = (*qconn).as_mut();
            ssl.set_task_waker(Some(cx.waker().clone()));

            Poll::Ready(())
        })
        .await;

        #[cfg(target_os = "linux")]
        if let Some(incoming) = ctx.in_pkt.as_mut() {
            self.audit_log_stats
                .set_initial_so_mark_data(incoming.so_mark_data.take());
        }

        let mut work_loop_result = self.work_loop(&mut qconn, &mut ctx).await;
        notify_path_events(ctx.connection_hook.as_deref(), &mut qconn);
        if work_loop_result.is_ok() && qconn.is_closed() {
            work_loop_result = Err(HandshakeError::ConnectionClosed.into());
        }

        if let Err(err) = &work_loop_result {
            self.metrics.failed_handshakes(err.into()).inc();

            return RunningOrClosing::Closing(Closing {
                params: self.into(),
                context: ctx,
                work_loop_result,
                qconn,
            });
        };

        let on_conn_established_result =
            self.on_conn_established(&mut qconn, &mut ctx.application);
        notify_path_events(ctx.connection_hook.as_deref(), &mut qconn);

        match on_conn_established_result {
            Ok(()) => RunningOrClosing::Running(Running {
                params: self.into(),
                context: ctx,
                qconn,
            }),
            Err(e) => {
                foundations::telemetry::log::warn!(
                    "Handshake stage on_connection_established failed"; "error"=>%e
                );

                RunningOrClosing::Closing(Closing {
                    params: self.into(),
                    context: ctx,
                    work_loop_result,
                    qconn,
                })
            },
        }
    }

    fn on_conn_established<App: ApplicationOverQuic>(
        &mut self, qconn: &mut QuicheConnection, driver: &mut App,
    ) -> QuicResult<()> {
        // Notify the driver once when the application can start, including
        // when early data is available before handshake completion.
        if self.audit_log_stats.transport_handshake_duration_us() == -1 {
            self.handshake_info.set_elapsed();
            let handshake_info = &self.handshake_info;

            self.audit_log_stats
                .set_transport_handshake_duration(handshake_info.elapsed());

            driver.on_conn_established(qconn, handshake_info)?;
        }

        Ok(())
    }
}

impl<Tx, M, S> From<IoWorker<Tx, M, S>> for IoWorkerParams<Tx, M> {
    fn from(value: IoWorker<Tx, M, S>) -> Self {
        Self {
            socket: value.socket,
            shutdown_tx: value.shutdown_tx,
            cfg: value.cfg,
            audit_log_stats: value.audit_log_stats,
            write_state: value.write_state,
            dscp_handle: value.dscp_handle,
            conn_map_cmd_tx: value.conn_map_cmd_tx,
            route_cleanup: value.route_cleanup,
            cid_generator: value.cid_generator,
            client_migration_rx: value.client_migration_rx,
            client_migration_socket: value.client_migration_socket,
            endpoint_state: value.endpoint_state,
            #[cfg(feature = "perf-quic-listener-metrics")]
            init_rx_time: value.init_rx_time,
            metrics: value.metrics,
            handshake_info: value.handshake_info,
            active_conn_guard: value.active_conn_guard,
        }
    }
}

impl<Tx, M> IoWorker<Tx, M, RunningApplication>
where
    Tx: DatagramSocketSend + Send,
    M: Metrics,
{
    pub(crate) async fn run<A: ApplicationOverQuic>(
        mut self, mut qconn: Box<QuicheConnection>,
        mut ctx: ConnectionStageContext<A>,
    ) -> Closing<Tx, M, A> {
        // With 0-RTT early data, the application may be resumed after the
        // handshake deadline, in which case no data must be passed to it.
        let mut work_loop_result = self.enforce_handshake_deadline(&mut qconn);

        if work_loop_result.is_ok() {
            // Perform a single call to process_reads()/process_writes(),
            // unconditionally, to ensure that any application data (e.g.
            // STREAM frames or datagrams) processed by the Handshake
            // stage are properly passed to the application.
            work_loop_result =
                self.conn_stage.on_read(true, &mut qconn, &mut ctx);
            notify_path_events(ctx.connection_hook.as_deref(), &mut qconn);
        }

        if work_loop_result.is_ok() {
            work_loop_result = self.work_loop(&mut qconn, &mut ctx).await;
            notify_path_events(ctx.connection_hook.as_deref(), &mut qconn);
        }

        // Only connections started with 0-RTT early data can get here before
        // the handshake completes, in which case this is a failed handshake,
        // as in the Handshake stage.
        if !qconn.is_established() {
            let reason = match &work_loop_result {
                Err(err) => err.into(),
                Ok(()) => labels::HandshakeError::Disconnect,
            };

            self.metrics.failed_handshakes(reason).inc();
        }

        Closing {
            params: self.into(),
            context: ctx,
            work_loop_result,
            qconn,
        }
    }
}

impl<Tx, M> IoWorker<Tx, M, Close>
where
    Tx: DatagramSocketSend + Send,
    M: Metrics,
{
    pub(crate) async fn close<A: ApplicationOverQuic>(
        mut self, qconn: &mut QuicheConnection,
        ctx: &mut ConnectionStageContext<A>,
    ) {
        if self.conn_stage.work_loop_result.is_ok() &&
            self.bw_estimator.max_bandwidth > 0
        {
            let metrics = &self.metrics;

            metrics
                .max_bandwidth_mbps()
                .observe(self.bw_estimator.max_bandwidth as f64 * 1e-6);

            metrics
                .max_loss_pct()
                .observe(self.bw_estimator.max_loss_pct as f64 * 100.);
        }

        if ctx.application.should_act() {
            ctx.application.on_conn_close(
                qconn,
                &self.metrics,
                &self.conn_stage.work_loop_result,
            );
            notify_path_events(ctx.connection_hook.as_deref(), qconn);
        }

        // TODO: this assumes that the tidy_up operation can be completed in one
        // send (ignoring flow/congestion control constraints). We should
        // guarantee that it gets sent by doublechecking the
        // gathered/flushed byte totals and retry if they don't match.
        //
        // This runs once per connection at close and sends a single
        // CONNECTION_CLOSE datagram, so acquire a buffer only for this send.
        let mut send_buf = TransientSendBuf::acquire(self.cfg.pool_send_buffer);
        let _ =
            self.gather_data_from_quiche_conn(qconn, send_buf.as_mut(), false);
        self.flush_buffer_to_socket(send_buf.as_ref()).await;

        *ctx.stats.lock().unwrap() = QuicConnectionStats::from_conn(qconn);

        if let Some(err) = qconn.peer_error() {
            if err.is_app {
                self.audit_log_stats
                    .set_recvd_conn_close_application_error_code(
                        err.error_code as _,
                    );
            } else {
                self.audit_log_stats
                    .set_recvd_conn_close_transport_error_code(
                        err.error_code as _,
                    );
            }
        }

        if let Some(err) = qconn.local_error() {
            if err.is_app {
                self.audit_log_stats
                    .set_sent_conn_close_application_error_code(
                        err.error_code as _,
                    );
            } else {
                self.audit_log_stats
                    .set_sent_conn_close_transport_error_code(
                        err.error_code as _,
                    );
            }
        }

        self.close_connection(qconn);

        if let Err(work_loop_error) = self.conn_stage.work_loop_result {
            self.audit_log_stats
                .set_connection_close_reason(work_loop_error);
        }
    }

    fn close_connection(&mut self, qconn: &mut QuicheConnection) {
        self.retire_pending_cid();
        while let Some(retired_cid) = qconn.retired_scid_next() {
            self.unmap_cid(retired_cid);
        }
        for cid in qconn.source_ids().cloned() {
            self.unmap_cid(cid.into_owned());
        }
    }
}

/// Returns the minimum of `v1` and `v2`, ignoring `None`s.
fn min_of_some<T: Ord>(v1: Option<T>, v2: Option<T>) -> Option<T> {
    match (v1, v2) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(v), _) | (_, Some(v)) => Some(v),
        (None, None) => None,
    }
}

/// A Token which increment the skipped_mid_handshake_flush_count metric on
/// `Drop` unless it is marked complete.
struct TrackMidHandshakeFlush<M: Metrics> {
    complete: bool,
    metrics: M,
}

impl<M: Metrics> TrackMidHandshakeFlush<M> {
    fn new(metrics: M) -> Self {
        Self {
            complete: false,
            metrics,
        }
    }

    fn mark_complete(&mut self) {
        self.complete = true;
    }
}

impl<M: Metrics> Drop for TrackMidHandshakeFlush<M> {
    fn drop(&mut self) {
        if !self.complete {
            self.metrics.skipped_mid_handshake_flush_count().inc();
        }
    }
}

fn random_u128() -> u128 {
    let mut buf = [0; 16];
    boring::rand::rand_bytes(&mut buf).expect("boring's RAND_bytes never fails");
    u128::from_ne_bytes(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::DefaultMetrics;
    use crate::ConnectionIdGenerator;
    use quiche::test_utils::emit_flight;
    use quiche::test_utils::process_flight;
    use quiche::test_utils::Pipe;
    use std::collections::VecDeque;
    use std::future::Future as _;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    struct NoopDatagramSender;

    impl DatagramSocketSend for NoopDatagramSender {
        fn poll_send(
            &self, _cx: &mut std::task::Context, buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_send_to(
            &self, _cx: &mut std::task::Context, buf: &[u8], _addr: SocketAddr,
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
    }

    #[derive(Debug)]
    struct TestStage;

    impl ConnectionStage for TestStage {}

    struct SequenceCidGenerator {
        ids: Mutex<VecDeque<ConnectionId<'static>>>,
        fallback: ConnectionId<'static>,
    }

    impl ConnectionIdGenerator<'static> for SequenceCidGenerator {
        fn new_connection_id(&self) -> ConnectionId<'static> {
            self.ids
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| self.fallback.clone())
        }

        fn verify_connection_id(
            &self, _cid: &ConnectionId<'_>,
        ) -> QuicResult<()> {
            Ok(())
        }
    }

    fn cid_test_worker(
        current_cid: ConnectionId<'static>, generated: ConnectionId<'static>,
    ) -> (
        IoWorker<NoopDatagramSender, DefaultMetrics, TestStage>,
        mpsc::UnboundedReceiver<ConnectionMapCommand>,
    ) {
        let (conn_map_cmd_tx, conn_map_cmd_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let owner = crate::quic::connection::RouteOwner::new();
        let route_cleanup = RouteCleanupGuard::new(
            conn_map_cmd_tx.clone(),
            owner,
            current_cid.clone(),
            None,
        );
        let local_addr = "127.0.0.1:443".parse().unwrap();
        let peer_addr = "127.0.0.1:1234".parse().unwrap();
        let params = IoWorkerParams {
            socket: MaybeConnectedSocket::new(NoopDatagramSender),
            shutdown_tx,
            handshake_info: HandshakeInfo::new(Instant::now(), None),
            active_conn_guard: GaugeGuard::new(
                DefaultMetrics.connections_in_memory(),
            ),
            cfg: WriterConfig {
                pending_cid: None,
                peer_addr,
                local_addr,
                with_gso: false,
                pacing_offload: false,
                with_pktinfo: false,
                #[cfg(target_os = "linux")]
                ingress: None,
                fixed_peer_ip: None,
                pool_send_buffer: true,
            },
            audit_log_stats: Arc::new(QuicAuditStats::new(current_cid.to_vec())),
            write_state: WriteState::default(),
            dscp_handle: None,
            conn_map_cmd_tx,
            route_cleanup: Some(route_cleanup),
            cid_generator: Some(Arc::new(SequenceCidGenerator {
                ids: Mutex::new(VecDeque::from([generated])),
                fallback: current_cid,
            })),
            client_migration_rx: None,
            client_migration_socket: None,
            endpoint_state: ConnectionEndpointState::new(local_addr, peer_addr),
            #[cfg(feature = "perf-quic-listener-metrics")]
            init_rx_time: None,
            metrics: DefaultMetrics,
        };
        (IoWorker::new(params, TestStage), conn_map_cmd_rx)
    }

    fn take_map_result(
        commands: &mut mpsc::UnboundedReceiver<ConnectionMapCommand>,
        expected_cid: &ConnectionId<'_>,
    ) -> oneshot::Sender<bool> {
        match commands.try_recv().unwrap() {
            ConnectionMapCommand::MapCid {
                new_cid, result, ..
            } => {
                assert_eq!(new_cid, *expected_cid);
                result
            },
            ConnectionMapCommand::UnmapCid { .. } => {
                panic!("expected a route-map confirmation request")
            },
        }
    }

    fn test_config(server: bool) -> quiche::Config {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        if server {
            config
                .load_cert_chain_from_pem_file(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../quiche/examples/cert.crt"
                ))
                .unwrap();
            config
                .load_priv_key_from_pem_file(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../quiche/examples/cert.key"
                ))
                .unwrap();
        }
        config.set_application_protos(&[b"source-gate"]).unwrap();
        config.set_initial_max_data(64);
        config.set_initial_max_stream_data_bidi_local(64);
        config.set_initial_max_stream_data_bidi_remote(64);
        config.set_initial_max_streams_bidi(1);
        config.set_active_connection_id_limit(4);
        config.verify_peer(false);
        config
    }

    fn incoming(
        peer_addr: SocketAddr, local_addr: SocketAddr, buf: Vec<u8>,
        gro: Option<i32>,
    ) -> Incoming {
        Incoming {
            peer_addr,
            local_addr,
            rx_time: None,
            buf,
            gro,
            #[cfg(target_os = "linux")]
            so_mark_data: None,
            #[cfg(target_os = "linux")]
            ingress_ifindex: None,
        }
    }

    fn test_pipe() -> Pipe<crate::buf_factory::BufFactory> {
        let mut client_config = test_config(false);
        let mut server_config = test_config(true);
        Pipe::with_client_and_server_config_and_buf(
            &mut client_config,
            &mut server_config,
        )
        .unwrap()
    }

    fn source_ids(connection: &QuicheConnection) -> Vec<Vec<u8>> {
        connection.source_ids().map(|cid| cid.to_vec()).collect()
    }

    fn pacing_test_pipe(
        enable_pacing: bool,
    ) -> Pipe<crate::buf_factory::BufFactory> {
        let mut client_config = test_config(false);
        let mut server_config = test_config(true);
        for config in [&mut client_config, &mut server_config] {
            config.set_cc_algorithm_name("bbr2_gcongestion").unwrap();
            config.set_initial_congestion_window_packets(128);
            config.set_initial_rtt(Duration::from_micros(200));
            config.set_max_send_udp_payload_size(1350);
            config.set_max_recv_udp_payload_size(1350);
            config.enable_pacing(enable_pacing);
            config.enable_dgram(true, 64, 64);
        }
        let mut pipe =
            Pipe::<crate::buf_factory::BufFactory>::with_client_and_server_config_and_buf(
                &mut client_config,
                &mut server_config,
            )
            .unwrap();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        pipe
    }

    fn prime_future_release(
        pipe: &mut Pipe<crate::buf_factory::BufFactory>,
    ) -> Instant {
        pipe.server.set_max_pacing_rate(1);
        for _ in 0..64 {
            pipe.server.dgram_send(&[0x67; 1206]).unwrap();
        }

        // Deliberately generate ahead of release times without transmitting or
        // ACKing. This only prepares a real future pacer decision for gather;
        // it is not a test of achievable throughput or pacing enforcement.
        let mut packet = [0; 1350];
        (0..48)
            .find_map(|_| {
                pipe.server.send(&mut packet).unwrap();
                let now = Instant::now();
                pipe.server
                    .get_next_release_time()
                    .unwrap()
                    .time(now)
                    .filter(|release| {
                        release.duration_since(now) >= Duration::from_millis(100)
                    })
            })
            .expect("prepare a future release while retaining queued data")
    }

    #[test]
    fn gather_retries_at_fixed_release_horizon() {
        for pacing_offload in [false, true] {
            let mut pipe = pacing_test_pipe(true);
            let release = prime_future_release(&mut pipe);
            let mut packet = [0; 1350];
            let horizon = pipe.server.max_release_into_future();
            let deadline = release - horizon;
            let queued = pipe.server.dgram_send_queue_len();
            let sent = pipe.server.stats().sent;
            let dgram_sent = pipe.server.stats().dgram_sent;
            assert!(queued > 0);

            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6a; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;
            for _ in 0..3 {
                assert!(
                    Instant::now() < deadline,
                    "future-release setup expired"
                );
                worker.write_state.has_pending_data = true;
                assert_eq!(
                    worker
                        .gather_data_from_quiche_conn(
                            &mut pipe.server,
                            &mut packet,
                            true,
                        )
                        .unwrap(),
                    0
                );
                assert_eq!(worker.write_state.next_release_time, Some(deadline));
                assert!(!worker.write_state.has_pending_data);
                assert_eq!(worker.write_state.bytes_written, 0);
                assert_eq!(worker.write_state.num_pkts, 0);
                assert_eq!(pipe.server.stats().sent, sent);
                assert_eq!(pipe.server.stats().dgram_sent, dgram_sent);
                assert_eq!(pipe.server.dgram_send_queue_len(), queued);
                worker.refresh_gcongestion_release_time(
                    &pipe.server,
                    Instant::now(),
                );
                assert_eq!(worker.write_state.next_release_time, Some(deadline));
            }
        }
    }

    #[test]
    fn connection_close_bypasses_future_release() {
        for pacing_offload in [false, true] {
            let mut pipe = pacing_test_pipe(true);
            let release = prime_future_release(&mut pipe);
            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6d; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;
            let before = pipe.server.stats().dgram_sent;
            pipe.server.close(true, 42, b"").unwrap();
            assert!(
                Instant::now() + pipe.server.max_release_into_future() < release
            );
            let mut packet = [0; 1350];
            let written = worker
                .gather_data_from_quiche_conn(
                    &mut pipe.server,
                    &mut packet,
                    false,
                )
                .unwrap();
            assert!(written > 0);
            assert_eq!(worker.write_state.tx_time, None);
            assert_eq!(pipe.server.stats().dgram_sent, before);
            pipe.client
                .recv(&mut packet[..written], quiche::RecvInfo {
                    from: Pipe::server_addr(),
                    to: Pipe::client_addr(),
                })
                .unwrap();
            assert_eq!(pipe.client.peer_error().unwrap().error_code, 42);
        }
    }

    #[test]
    fn peer_migration_refreshes_cached_release_horizon() {
        for pacing_offload in [false, true] {
            let mut pipe = pacing_test_pipe(true);
            let release = prime_future_release(&mut pipe);
            let old_deadline = release - pipe.server.max_release_into_future();
            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6b; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;
            let mut packet = [0; 1350];
            assert_eq!(
                worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet,
                        true
                    )
                    .unwrap(),
                0
            );
            assert_eq!(worker.write_state.next_release_time, Some(old_deadline));

            // A genuine encrypted application packet from a new peer switches
            // the active path. Its fresh pacer must not inherit the
            // old path's wait.
            pipe.client.dgram_send(&[0x42; 1206]).unwrap();
            let flight = emit_flight(&mut pipe.client).unwrap();
            let new_peer = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                Pipe::client_addr().port(),
            );
            for (packet, send_info) in flight {
                assert!(worker
                    .process_incoming(
                        &mut pipe.server,
                        incoming(new_peer, send_info.to, packet, None),
                    )
                    .unwrap());
            }
            let active =
                pipe.server.path_stats().find(|path| path.active).unwrap();
            assert_eq!(active.peer_addr, new_peer);
            assert_eq!(pipe.server.dgram_recv(&mut packet), Ok(1206));
            assert_eq!(&packet[..1206], &[0x42; 1206]);
            let now = Instant::now();
            assert!(old_deadline.duration_since(now) > RELEASE_TIMER_THRESHOLD);
            assert_eq!(
                pipe.server.get_next_release_time().unwrap().time(now),
                None
            );

            // Match the work loop's post-read refresh before testing its cached
            // deadline. The active path is ready even while the old timer is
            // not.
            worker.refresh_gcongestion_release_time(&pipe.server, now);
            assert_eq!(worker.write_state.next_release_time, None);
            let mut replied_on_new_path = false;
            for _ in 0..=pipe.server.stats().paths_count {
                let written = worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet,
                        true,
                    )
                    .unwrap();
                if written > 0 &&
                    worker.write_state.selected_path ==
                        Some((Pipe::server_addr(), new_peer))
                {
                    replied_on_new_path = true;
                    break;
                }
            }
            assert!(replied_on_new_path, "new path must produce a response");
            if !pacing_offload {
                assert_eq!(worker.write_state.tx_time, None);
            }
        }
    }

    #[test]
    fn disabled_pacer_sends_without_release_wait() {
        for pacing_offload in [false, true] {
            let mut pipe = pacing_test_pipe(false);
            pipe.server.set_max_pacing_rate(1);
            pipe.server.dgram_send(&[0x67; 1206]).unwrap();
            let sent = pipe.server.stats().sent;
            let dgram_sent = pipe.server.stats().dgram_sent;
            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6d; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;

            let now = Instant::now();
            assert_eq!(
                pipe.server.get_next_release_time().unwrap().time(now),
                None
            );
            worker.write_state.next_release_time =
                Some(now + Duration::from_secs(1));
            worker.refresh_gcongestion_release_time(&pipe.server, now);
            assert_eq!(worker.write_state.next_release_time, None);
            let mut packet = [0; 1350];
            assert!(
                worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet,
                        true
                    )
                    .unwrap() >
                    0
            );
            assert_eq!(worker.write_state.num_pkts, 1);
            assert_eq!(worker.write_state.tx_time, None);
            assert_eq!(pipe.server.stats().sent, sent + 1);
            assert_eq!(pipe.server.stats().dgram_sent, dgram_sent + 1);
            assert_eq!(pipe.server.dgram_send_queue_len(), 0);
        }
    }

    #[test]
    fn gso_short_segment_or_buffer_does_not_strand_a_datagram() {
        let full = UDP_MAX_GSO_PACKET_SIZE;
        let mut packet = vec![0; full];
        for (first, tail) in [
            (8, None),
            (GSO_THRESHOLD, None),
            (GSO_THRESHOLD, Some(0)),
            (GSO_THRESHOLD, Some(1)),
        ] {
            let mut pipe = pacing_test_pipe(false);
            let current = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6e; 20]);
            let (mut worker, _commands) = cid_test_worker(current, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.with_gso = true;

            let lead = vec![1; first];
            let room = if let Some(tail) = tail {
                // Measure a real encrypted packet, including its QUIC header.
                pipe.server.dgram_send(&lead).unwrap();
                pipe.server.send(&mut packet).unwrap().0 + tail
            } else {
                full
            };
            let capacity = pipe.server.dgram_max_writable_len().unwrap();
            pipe.server.dgram_send(&lead).unwrap();
            pipe.server.dgram_send(&vec![2; capacity]).unwrap();

            // The second DATAGRAM cannot fit in this batch. Drain it
            // without another read, timeout or application wakeup.
            for (space, packets, pending) in
                [(room, 1, 1), (full, 1, 0), (full, 0, 0)]
            {
                worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet[..space],
                        false,
                    )
                    .unwrap();
                assert_eq!(worker.write_state.num_pkts, packets);
                assert_eq!(pipe.server.dgram_send_queue_len(), pending);
                if pending != 0 {
                    assert!(worker.write_state.has_pending_data);
                    if let Some(tail) = tail {
                        assert_eq!(
                            space - worker.write_state.bytes_written,
                            tail
                        );
                    }
                }
            }
            // No progress with a full buffer must allow the worker to sleep.
            assert!(!worker.write_state.has_pending_data);
        }
    }

    #[test]
    fn gso_gather_respects_release_boundaries() {
        for pacing_offload in [false, true] {
            let mut pipe = pacing_test_pipe(true);
            let release = prime_future_release(&mut pipe);
            let deadline = release - pipe.server.max_release_into_future();
            let queued = pipe.server.dgram_send_queue_len();
            let sent = pipe.server.stats().sent;
            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6e; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;
            worker.cfg.with_gso = true;
            let mut packet = vec![0; UDP_MAX_GSO_PACKET_SIZE];
            assert_eq!(
                worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet,
                        false
                    )
                    .unwrap(),
                0
            );
            assert_eq!(worker.write_state.next_release_time, Some(deadline));
            assert_eq!(worker.write_state.num_pkts, 0);
            assert_eq!(pipe.server.stats().sent, sent);
            assert_eq!(pipe.server.dgram_send_queue_len(), queued);

            let mut pipe = pacing_test_pipe(true);
            pipe.server.set_max_pacing_rate(16);
            for _ in 0..64 {
                pipe.server.dgram_send(&[0x67; 1206]).unwrap();
            }
            // Generate past the initial burst to obtain a real release
            // boundary, not to measure throughput. Keep a fixed
            // observation instant so a scheduler delay cannot turn
            // later comparisons into two past times.
            let anchor = Instant::now();
            let initial_release = (0..48)
                .find_map(|_| {
                    pipe.server.send(&mut packet[..1350]).unwrap();
                    let release = pipe.server.get_next_release_time().unwrap();
                    (release.time(anchor).is_some() && !release.can_burst())
                        .then_some(release)
                })
                .expect("prepare a paced batch boundary");
            // A late scheduler remains valid: an already-due release may
            // gather.
            let now = Instant::now();
            assert!(initial_release.time(now).is_none_or(|release| {
                release.duration_since(now) <
                    pipe.server.max_release_into_future()
            }));
            let queued = pipe.server.dgram_send_queue_len();
            let sent = pipe.server.stats().sent;
            let dgram_sent = pipe.server.stats().dgram_sent;
            let current_cid = pipe.server.source_id().into_owned();
            let generated = ConnectionId::from_vec(vec![0x6f; 20]);
            let (mut worker, _commands) = cid_test_worker(current_cid, generated);
            worker.cfg.local_addr = Pipe::server_addr();
            worker.cfg.peer_addr = Pipe::client_addr();
            worker.cfg.pacing_offload = pacing_offload;
            worker.cfg.with_gso = true;
            assert!(
                worker
                    .gather_data_from_quiche_conn(
                        &mut pipe.server,
                        &mut packet,
                        false
                    )
                    .unwrap() >
                    0
            );
            assert_eq!(worker.write_state.num_pkts, 2);
            assert!(worker.write_state.segment_size >= GSO_THRESHOLD);
            assert_eq!(
                worker.write_state.bytes_written,
                2 * worker.write_state.segment_size
            );
            assert!(worker.write_state.bytes_written < packet.len());
            assert_eq!(pipe.server.stats().sent, sent + 2);
            assert_eq!(pipe.server.stats().dgram_sent, dgram_sent + 2);
            assert_eq!(pipe.server.dgram_send_queue_len(), queued - 2);
            assert!(pipe.server.dgram_send_queue_len() > 0);
            let next_release = pipe.server.get_next_release_time().unwrap();
            assert!(!next_release.can_burst());
            assert!(!next_release.time_eq(&initial_release, anchor));
            if !pacing_offload {
                assert_eq!(worker.write_state.tx_time, None);
            }
        }
    }

    #[cfg(not(feature = "gcongestion"))]
    #[test]
    fn legacy_pacer_keeps_cached_release_horizon() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert_eq!(pipe.server.gcongestion_enabled(), Some(false));
        let current_cid = pipe.server.source_id().into_owned();
        let generated = ConnectionId::from_vec(vec![0x6c; 20]);
        let (mut worker, _commands) = cid_test_worker(current_cid, generated);
        let now = Instant::now();
        let deadline = now + Duration::from_millis(5);
        worker.write_state.next_release_time = Some(deadline);
        worker.refresh_gcongestion_release_time(&pipe.server, now);
        assert_eq!(worker.write_state.next_release_time, Some(deadline));
    }

    #[tokio::test]
    async fn pending_cid_is_retired_once_at_handshake_completion() {
        let mut pipe = test_pipe();
        let current_cid = pipe.server.source_id().into_owned();
        let pending = pipe.client.destination_id().into_owned();
        let (mut worker, mut commands) =
            cid_test_worker(current_cid.clone(), current_cid.clone());
        worker.cid_generator = None;
        worker.cfg.pending_cid = Some(pending.clone());
        assert!(worker
            .route_cleanup
            .as_mut()
            .unwrap()
            .track(pending.clone()));

        worker.refresh_connection_ids(&mut pipe.server).await;
        assert!(commands.try_recv().is_err());

        pipe.handshake().unwrap();
        worker.refresh_connection_ids(&mut pipe.server).await;
        assert!(matches!(
            commands.try_recv(),
            Ok(ConnectionMapCommand::UnmapCid { cid, owner: Some(_) })
                if cid == pending
        ));
        let cleanup = worker.route_cleanup.as_ref().unwrap();
        assert!(!cleanup.tracks(&pending));
        assert!(cleanup.tracks(&current_cid));

        worker.refresh_connection_ids(&mut pipe.server).await;
        assert!(commands.try_recv().is_err());
    }

    #[tokio::test]
    async fn dynamic_scid_is_not_added_before_route_confirmation() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let generated = ConnectionId::from_vec(vec![0xa5; 20]);
        let before = source_ids(&pipe.server);
        let (mut worker, mut commands) =
            cid_test_worker(current_cid, generated.clone());
        let mut fill = Box::pin(worker.fill_available_scids(&mut pipe.server));
        let mut context =
            std::task::Context::from_waker(std::task::Waker::noop());

        assert!(fill.as_mut().poll(&mut context).is_pending());
        let result = take_map_result(&mut commands, &generated);
        drop(fill);
        drop(result);

        assert_eq!(source_ids(&pipe.server), before);
        assert!(worker.route_cleanup.as_ref().unwrap().tracks(&generated));
        drop(worker);
        assert!(
            std::iter::from_fn(|| commands.try_recv().ok()).any(|command| {
                matches!(
                    command,
                    ConnectionMapCommand::UnmapCid { cid, .. } if cid == generated
                )
            })
        );
    }

    #[tokio::test]
    async fn dynamic_scid_collision_leaves_quiche_and_cleanup_unchanged() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let generated = ConnectionId::from_vec(vec![0x5a; 20]);
        let before = source_ids(&pipe.server);
        let (mut worker, mut commands) =
            cid_test_worker(current_cid.clone(), generated.clone());
        let mut fill = Box::pin(worker.fill_available_scids(&mut pipe.server));
        let mut context =
            std::task::Context::from_waker(std::task::Waker::noop());

        assert!(fill.as_mut().poll(&mut context).is_pending());
        take_map_result(&mut commands, &generated)
            .send(false)
            .unwrap();
        assert!(fill.as_mut().poll(&mut context).is_ready());
        drop(fill);

        assert_eq!(source_ids(&pipe.server), before);
        let cleanup = worker.route_cleanup.as_ref().unwrap();
        assert!(cleanup.tracks(&current_cid));
        assert!(!cleanup.tracks(&generated));
    }

    #[tokio::test]
    async fn dynamic_scid_is_added_only_after_route_confirmation() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let generated = ConnectionId::from_vec(vec![0x3c; 20]);
        let before = source_ids(&pipe.server);
        let (mut worker, mut commands) =
            cid_test_worker(current_cid, generated.clone());
        let mut fill = Box::pin(worker.fill_available_scids(&mut pipe.server));
        let mut context =
            std::task::Context::from_waker(std::task::Waker::noop());

        assert!(fill.as_mut().poll(&mut context).is_pending());
        take_map_result(&mut commands, &generated)
            .send(true)
            .unwrap();
        assert!(fill.as_mut().poll(&mut context).is_ready());
        drop(fill);

        let after = source_ids(&pipe.server);
        assert_eq!(after.len(), before.len() + 1);
        assert!(after.contains(&generated.to_vec()));
        assert!(worker.route_cleanup.as_ref().unwrap().tracks(&generated));
    }

    #[tokio::test]
    async fn repeated_live_scid_is_skipped_without_forgetting_cleanup() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let before = source_ids(&pipe.server);
        let (mut worker, mut commands) =
            cid_test_worker(current_cid.clone(), current_cid.clone());
        worker.fill_available_scids(&mut pipe.server).await;

        assert_eq!(source_ids(&pipe.server), before);
        assert!(commands.try_recv().is_err());
        assert!(worker.route_cleanup.as_ref().unwrap().tracks(&current_cid));
    }

    #[tokio::test]
    async fn quiche_scid_rejection_rolls_back_confirmed_route() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let invalid = ConnectionId::from_vec(vec![0x7e; 20]);
        pipe.server.new_scid(&invalid, 7, false).unwrap();
        assert!(pipe.server.scids_left() > 0);
        let before = source_ids(&pipe.server);
        let (mut worker, mut commands) =
            cid_test_worker(current_cid.clone(), invalid.clone());
        let mut fill =
            Box::pin(worker.fill_available_scids_with(&mut pipe.server, || 8));
        let mut context =
            std::task::Context::from_waker(std::task::Waker::noop());

        assert!(fill.as_mut().poll(&mut context).is_pending());
        take_map_result(&mut commands, &invalid).send(true).unwrap();
        assert!(fill.as_mut().poll(&mut context).is_ready());
        drop(fill);

        assert_eq!(source_ids(&pipe.server), before);
        assert!(matches!(
            commands.try_recv(),
            Ok(ConnectionMapCommand::UnmapCid { cid, .. }) if cid == invalid
        ));
        let cleanup = worker.route_cleanup.as_ref().unwrap();
        assert!(cleanup.tracks(&current_cid));
        assert!(!cleanup.tracks(&invalid));
    }

    #[tokio::test]
    async fn closed_router_never_adds_or_tracks_dynamic_scid() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();
        assert!(pipe.server.scids_left() > 0);

        let current_cid = pipe.server.source_id().into_owned();
        let generated = ConnectionId::from_vec(vec![0x66; 20]);
        let before = source_ids(&pipe.server);
        let (mut worker, commands) =
            cid_test_worker(current_cid.clone(), generated.clone());
        drop(commands);
        worker.fill_available_scids(&mut pipe.server).await;

        assert_eq!(source_ids(&pipe.server), before);
        let cleanup = worker.route_cleanup.as_ref().unwrap();
        assert!(cleanup.tracks(&current_cid));
        assert!(!cleanup.tracks(&generated));
    }

    #[derive(Debug, Eq, PartialEq)]
    struct ConnectionState {
        recv: usize,
        recv_bytes: u64,
        paths_count: usize,
        paths: Vec<(SocketAddr, SocketAddr, bool, usize)>,
        stream_readable: bool,
        local_error: bool,
        peer_error: bool,
    }

    fn state(conn: &QuicheConnection) -> ConnectionState {
        let stats = conn.stats();
        let paths = conn
            .path_stats()
            .map(|path| (path.local_addr, path.peer_addr, path.active, path.recv))
            .collect();
        ConnectionState {
            recv: stats.recv,
            recv_bytes: stats.recv_bytes,
            paths_count: stats.paths_count,
            paths,
            stream_readable: conn.stream_readable(0),
            local_error: conn.local_error().is_some(),
            peer_error: conn.peer_error().is_some(),
        }
    }

    #[test]
    fn fixed_peer_ip_drops_before_quiche_and_allows_original_source() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();

        let initial_peer = Pipe::client_addr();
        pipe.client.stream_send(0, b"hello", false).unwrap();
        let mut flight = emit_flight(&mut pipe.client).unwrap();
        assert_eq!(flight.len(), 1);
        let (packet, send_info) = flight.pop().unwrap();
        let before = state(&pipe.server);

        let wrong_peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            initial_peer.port(),
        );
        assert!(!recv_incoming(
            Some(initial_peer.ip()),
            &mut pipe.server,
            incoming(wrong_peer, send_info.to, packet.clone(), None),
        )
        .unwrap());
        assert_eq!(state(&pipe.server), before);

        assert!(recv_incoming(
            Some(initial_peer.ip()),
            &mut pipe.server,
            incoming(send_info.from, send_info.to, packet, None),
        )
        .unwrap());
        let mut received = [0; 5];
        assert_eq!(pipe.server.stream_recv(0, &mut received), Ok((5, false)));
        assert_eq!(&received, b"hello");

        pipe.client.stream_send(0, b"!", false).unwrap();
        let flight = emit_flight(&mut pipe.client).unwrap();
        for (packet, send_info) in flight {
            let same_ip_new_port =
                SocketAddr::new(send_info.from.ip(), send_info.from.port() + 1);
            assert!(recv_incoming(
                Some(initial_peer.ip()),
                &mut pipe.server,
                incoming(same_ip_new_port, send_info.to, packet, None),
            )
            .unwrap());
        }
        let mut received = [0; 1];
        assert_eq!(pipe.server.stream_recv(0, &mut received), Ok((1, false)));
        assert_eq!(&received, b"!");

        let before_gro = state(&pipe.server);
        assert!(!recv_incoming(
            Some(initial_peer.ip()),
            &mut pipe.server,
            incoming(wrong_peer, Pipe::server_addr(), vec![0], Some(1)),
        )
        .unwrap());
        assert_eq!(state(&pipe.server), before_gro);
    }

    #[test]
    fn fixed_peer_ip_drops_initial_flight_without_changing_connection() {
        let mut pipe = test_pipe();

        let initial_peer = Pipe::client_addr();
        let wrong_peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            initial_peer.port(),
        );
        let flight = emit_flight(&mut pipe.client).unwrap();
        let before = state(&pipe.server);

        for (packet, send_info) in &flight {
            assert!(!recv_incoming(
                Some(initial_peer.ip()),
                &mut pipe.server,
                incoming(wrong_peer, send_info.to, packet.clone(), None),
            )
            .unwrap());
        }
        assert_eq!(state(&pipe.server), before);

        for (packet, send_info) in flight {
            assert!(recv_incoming(
                Some(initial_peer.ip()),
                &mut pipe.server,
                incoming(send_info.from, send_info.to, packet, None),
            )
            .unwrap());
        }

        for _ in 0..8 {
            if pipe.client.is_established() && pipe.server.is_established() {
                break;
            }
            let flight = emit_flight(&mut pipe.server).unwrap();
            process_flight(&mut pipe.client, flight).unwrap();
            let flight = emit_flight(&mut pipe.client).unwrap();
            process_flight(&mut pipe.server, flight).unwrap();
        }
        assert!(pipe.client.is_established());
        assert!(pipe.server.is_established());
    }

    #[test]
    fn unfixed_peer_accepts_stream_packet_from_new_ip() {
        let mut pipe = test_pipe();
        pipe.handshake().unwrap();
        pipe.advance().unwrap();

        pipe.client.stream_send(0, b"tunnel", false).unwrap();
        let mut flight = emit_flight(&mut pipe.client).unwrap();
        assert_eq!(flight.len(), 1);
        let (packet, send_info) = flight.pop().unwrap();
        let new_peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            send_info.from.port(),
        );

        assert!(recv_incoming(
            None,
            &mut pipe.server,
            incoming(new_peer, send_info.to, packet, None),
        )
        .unwrap());
        let mut received = [0; 6];
        assert_eq!(pipe.server.stream_recv(0, &mut received), Ok((6, false)));
        assert_eq!(&received, b"tunnel");
    }
}

#[cfg(test)]
mod pooled_send_buf_tests {
    use super::*;

    // Each pool test runs on a freshly spawned thread so the thread-local
    // `SEND_BUF_POOL` starts empty (const-initialized) and cannot interfere
    // with other tests sharing the harness's worker threads.

    #[test]
    fn caps_retained_buffers() {
        std::thread::spawn(|| {
            // Acquire more than the cap at once (all misses, so all fresh
            // allocations), then drop them. Only `SEND_BUF_POOL_CAP` may be
            // parked; the remainder are freed.
            let bufs: Vec<PooledSendBuf> = (0..SEND_BUF_POOL_CAP + 4)
                .map(|_| PooledSendBuf::acquire())
                .collect();
            drop(bufs);

            let retained = SEND_BUF_POOL.with(|pool| pool.borrow().len());
            assert_eq!(retained, SEND_BUF_POOL_CAP);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn reuses_a_returned_buffer() {
        std::thread::spawn(|| {
            let first_ptr = {
                let buf = PooledSendBuf::acquire();
                assert_eq!(buf.len(), SEND_BUFFER_SIZE);
                buf.as_ptr()
            }; // returned to the pool here

            let reused = PooledSendBuf::acquire();
            assert_eq!(
                reused.as_ptr(),
                first_ptr,
                "acquire should hand back the pooled allocation"
            );
        })
        .join()
        .unwrap();
    }

    #[test]
    fn returns_to_the_dropping_thread() {
        // Acquire on one thread, drop on another: the buffer lands in the
        // dropping thread's pool (work-stealing migration across `.await` is
        // benign).
        let buf = std::thread::spawn(PooledSendBuf::acquire).join().unwrap();

        std::thread::spawn(move || {
            assert_eq!(SEND_BUF_POOL.with(|pool| pool.borrow().len()), 0);
            drop(buf);
            assert_eq!(SEND_BUF_POOL.with(|pool| pool.borrow().len()), 1);
        })
        .join()
        .unwrap();
    }
}
