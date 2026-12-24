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

pub(crate) mod acceptor;
pub(crate) mod connector;
#[cfg(apple_fast)]
mod macos;
#[cfg(windows)]
mod windows;

use super::connection::ClientMigrationRequest;
use super::connection::ConnectionEndpointState;
use super::connection::ConnectionMap;
use super::connection::HandshakeInfo;
use super::connection::Incoming;
use super::connection::InitialQuicConnection;
use super::connection::QuicConnectionParams;
use super::connection::RouteCleanupGuard;
use super::connection::RouteOwner;
use super::connection::ServerInitialMetadata;
use super::connection::SimpleConnectionIdGenerator;
use super::io::worker::WriterConfig;
use super::QuicheConnection;
use crate::metrics::labels;
use crate::metrics::quic_expensive_metrics_ip_reduce;
use crate::metrics::Metrics;
use crate::quic::connection::SharedConnectionIdGenerator;
use crate::quic::DscpHandle;
use crate::settings::Config;
use crate::settings::ServerConnectionConfig;
use crate::socket::MigratableUdpSocket;
use datagram_socket::DatagramSocketRecv;
use datagram_socket::DatagramSocketSend;
use foundations::telemetry::log;
use futures::future::BoxFuture;
use quiche::ConnectionId;
use quiche::Header;
use quiche::MAX_CONN_ID_LEN;
use std::default::Default;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::ready;
use std::task::Context;
use std::task::Poll;
use std::time::Instant;
use std::time::SystemTime;
use task_killswitch::spawn_with_killswitch;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

#[cfg(target_os = "linux")]
use foundations::telemetry::metrics::Counter;
#[cfg(target_os = "linux")]
use foundations::telemetry::metrics::TimeHistogram;
#[cfg(target_os = "linux")]
use libc::sockaddr_in;
#[cfg(target_os = "linux")]
use libc::sockaddr_in6;

type ConnStream<Tx, M> = mpsc::Receiver<io::Result<InitialQuicConnection<Tx, M>>>;

/// How many incoming packets (GRO batches) to process before checking the
/// `ConnectionMapCommand` queue again. 30 means "check the command queue once
/// every 30 packets".
const PACKET_RX_YIELD_AFTER: usize = 30;
/// `ConnectionMapCommand` processing batch size to amortize receive operations.
const CONN_MAP_CMD_BATCH_SIZE: usize = 128;

#[cfg(feature = "perf-quic-listener-metrics")]
mod listener_stage_timer {
    use foundations::telemetry::metrics::TimeHistogram;
    use std::time::Instant;

    pub(super) struct ListenerStageTimer {
        start: Instant,
        time_hist: TimeHistogram,
    }

    impl ListenerStageTimer {
        pub(super) fn new(
            start: Instant, time_hist: TimeHistogram,
        ) -> ListenerStageTimer {
            ListenerStageTimer { start, time_hist }
        }
    }

    impl Drop for ListenerStageTimer {
        fn drop(&mut self) {
            self.time_hist
                .observe((Instant::now() - self.start).as_nanos() as u64);
        }
    }
}

#[derive(Debug)]
struct PollRecvData {
    buf: Vec<u8>,
    // The packet's source, e.g., the peer's address
    src_addr: SocketAddr,
    #[cfg(target_os = "linux")]
    ingress_ifindex: Option<std::num::NonZeroU32>,
    // The packet's original destination. If the original destination is
    // different from the local listening address, this will be `None`.
    dst_addr_override: Option<SocketAddr>,
    rx_time: Option<SystemTime>,
    gro: Option<i32>,
    #[cfg(target_os = "linux")]
    so_mark_data: Option<[u8; 4]>,
}

/// A message to the listener notifiying a mapping for a connection should be
/// removed.
pub(crate) enum ConnectionMapCommand {
    MapCid {
        owner: RouteOwner,
        existing_cid: ConnectionId<'static>,
        new_cid: ConnectionId<'static>,
        result: oneshot::Sender<bool>,
    },
    UnmapCid {
        cid: ConnectionId<'static>,
        owner: Option<RouteOwner>,
    },
}

/// An `InboundPacketRouter` maintains a map of quic connections and routes
/// [`Incoming`] packets from the [recv half][rh] of a datagram socket to those
/// connections or some quic initials handler. There is only 1
/// `InboundPacketRouter` per socket.
///
/// [rh]: datagram_socket::DatagramSocketRecv
///
/// When a packet (or batch of packets) is received, the router will either
/// route those packets to an established
/// [`QuicConnection`](super::QuicConnection) or have a them handled by a
/// `InitialPacketHandler` which either acts as a quic listener or
/// quic connector, a server or client respectively.
///
/// If you only have a single connection, or if you need more control over the
/// socket, use `QuicConnection` directly instead.
pub struct InboundPacketRouter<Tx, Rx, M, I>
where
    Tx: DatagramSocketSend + Send + 'static,
    M: Metrics,
{
    socket_tx: Arc<Tx>,
    socket_rx: Rx,
    local_addr: SocketAddr,
    endpoint_state: Option<ConnectionEndpointState>,
    client_migration_tx: Option<mpsc::UnboundedSender<ClientMigrationRequest>>,
    client_migration_rx: Option<mpsc::UnboundedReceiver<ClientMigrationRequest>>,
    client_migration_socket: Option<MigratableUdpSocket>,
    client_cid_generator: Option<SharedConnectionIdGenerator>,
    config: Config,
    conns: ConnectionMap,
    incoming_packet_handler: I,
    shutdown_tx: Option<mpsc::Sender<()>>,
    shutdown_rx: mpsc::Receiver<()>,
    conn_map_cmd_tx: mpsc::UnboundedSender<ConnectionMapCommand>,
    conn_map_cmd_rx: mpsc::UnboundedReceiver<ConnectionMapCommand>,
    /// Reusable buffer to receive a batch of `ConnectionMapCommand`s in
    /// `poll_conn_map_commands`. Always fully drained after use, so its length
    /// should be 0 outside of `poll_conn_map_commands`.
    conn_map_cmd_buf: Vec<ConnectionMapCommand>,
    accept_sink: mpsc::Sender<io::Result<InitialQuicConnection<Tx, M>>>,
    /// Resolves once the app drops the accepting end of `accept_sink`.
    accept_closed: BoxFuture<'static, ()>,
    metrics: M,
    #[cfg(target_os = "linux")]
    udp_drop_count: u32,

    #[cfg(target_os = "linux")]
    reusable_cmsg_space: Vec<u8>,

    #[cfg(any(target_os = "linux", windows))]
    buf: Vec<u8>,

    #[cfg(apple_fast)]
    batch_receiver: Option<macos::BatchReceiver>,

    #[cfg(windows)]
    uro_receiver: Option<windows::Receiver>,

    // We keep the metrics in here, to avoid cloning them each packet
    #[cfg(target_os = "linux")]
    metrics_handshake_time_seconds: TimeHistogram,
    #[cfg(target_os = "linux")]
    metrics_udp_drop_count: Counter,
}

impl<Tx, Rx, M, I> InboundPacketRouter<Tx, Rx, M, I>
where
    Tx: DatagramSocketSend + Send + 'static,
    Rx: DatagramSocketRecv,
    M: Metrics,
    I: InitialPacketHandler,
{
    pub(crate) fn new(
        config: Config, socket_tx: Arc<Tx>, socket_rx: Rx,
        local_addr: SocketAddr, incoming_packet_handler: I, metrics: M,
    ) -> (Self, ConnStream<Tx, M>) {
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        let (accept_sink, accept_stream) = mpsc::channel(config.listen_backlog);
        let accept_closed = {
            let accept_sink = accept_sink.clone();
            Box::pin(async move { accept_sink.closed().await })
        };
        let (conn_map_cmd_tx, conn_map_cmd_rx) = mpsc::unbounded_channel();
        #[cfg(apple_fast)]
        let batch_receiver = socket_rx
            .as_udp_socket()
            .filter(|_| config.has_gro)
            .and_then(macos::BatchReceiver::new);

        #[cfg(windows)]
        let uro_receiver =
            socket_rx.as_udp_socket().and_then(windows::Receiver::new);

        (
            InboundPacketRouter {
                local_addr,
                endpoint_state: None,
                client_migration_tx: None,
                client_migration_rx: None,
                client_migration_socket: None,
                client_cid_generator: None,
                socket_tx,
                socket_rx,
                conns: ConnectionMap::default(),
                incoming_packet_handler,
                shutdown_tx: Some(shutdown_tx),
                shutdown_rx,
                conn_map_cmd_tx,
                conn_map_cmd_rx,
                conn_map_cmd_buf: Vec::with_capacity(4),
                accept_sink,
                accept_closed,
                #[cfg(target_os = "linux")]
                udp_drop_count: 0,
                #[cfg(target_os = "linux")]
                // Specify CMSG space. Even if they're not all currently used, the cmsg buffer may
                // have been configured by a previous version of Tokio-Quiche with the socket
                // re-used on graceful restart. As such, this vector should _only grow_, and care
                // should be taken when adding new cmsgs.
                reusable_cmsg_space: nix::cmsg_space!(
                    u32, // GRO
                    nix::sys::time::TimeSpec, // timestamp
                    u32, // SO_RXQ_OVFL
                    sockaddr_in, // IP_RECVORIGDSTADDR
                    sockaddr_in6, // IPV6_RECVORIGDSTADDR
                    libc::in_pktinfo, // IP_PKTINFO
                    libc::in6_pktinfo, // IPV6_PKTINFO
                    u32 // SO_MARK
                ),

                config,

                #[cfg(any(target_os = "linux", windows))]
                buf: Vec::new(),
                #[cfg(apple_fast)]
                batch_receiver,
                #[cfg(windows)]
                uro_receiver,
                #[cfg(target_os = "linux")]
                metrics_handshake_time_seconds: metrics.handshake_time_seconds(labels::QuicHandshakeStage::QueueWaiting),
                #[cfg(target_os = "linux")]
                metrics_udp_drop_count: metrics.udp_drop_count(),

                metrics,

            },
            accept_stream,
        )
    }

    pub(crate) fn new_with_endpoint_state(
        config: Config, socket_tx: Arc<Tx>, socket_rx: Rx,
        local_addr: SocketAddr, endpoint_state: ConnectionEndpointState,
        incoming_packet_handler: I, metrics: M,
    ) -> (Self, ConnStream<Tx, M>) {
        let (mut router, stream) = Self::new(
            config,
            socket_tx,
            socket_rx,
            local_addr,
            incoming_packet_handler,
            metrics,
        );
        router.endpoint_state = Some(endpoint_state);
        (router, stream)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "migration wiring is kept explicit at this internal constructor"
    )]
    pub(crate) fn new_with_client_migration(
        config: Config, socket_tx: Arc<Tx>, socket_rx: Rx,
        local_addr: SocketAddr, endpoint_state: ConnectionEndpointState,
        client_migration_tx: mpsc::UnboundedSender<ClientMigrationRequest>,
        client_migration_rx: mpsc::UnboundedReceiver<ClientMigrationRequest>,
        client_migration_socket: MigratableUdpSocket, incoming_packet_handler: I,
        metrics: M,
    ) -> (Self, ConnStream<Tx, M>) {
        let (mut router, stream) = Self::new_with_endpoint_state(
            config,
            socket_tx,
            socket_rx,
            local_addr,
            endpoint_state,
            incoming_packet_handler,
            metrics,
        );
        router.client_migration_tx = Some(client_migration_tx);
        router.client_migration_rx = Some(client_migration_rx);
        router.client_migration_socket = Some(client_migration_socket);
        router.client_cid_generator = Some(Arc::new(SimpleConnectionIdGenerator));
        (router, stream)
    }

    fn on_incoming(&mut self, mut incoming: Incoming) -> io::Result<()> {
        #[cfg(feature = "perf-quic-listener-metrics")]
        let start = std::time::Instant::now();

        if let Some(dcid) = short_dcid(&incoming.buf) {
            if let Some(connection) = self.conns.get(&dcid) {
                connection.enqueue(incoming);
                return Ok(());
            }
        }

        let hdr = Header::from_slice(&mut incoming.buf, MAX_CONN_ID_LEN)
            .map_err(|e| match e {
                quiche::Error::BufferTooShort | quiche::Error::InvalidPacket =>
                    labels::QuicInvalidInitialPacketError::FailedToParse.into(),
                e => io::Error::other(e),
            })?;

        if let Some(connection) = self.conns.get(&hdr.dcid) {
            connection.enqueue(incoming);
            return Ok(());
        }

        #[cfg(feature = "perf-quic-listener-metrics")]
        let _timer = listener_stage_timer::ListenerStageTimer::new(
            start,
            self.metrics.handshake_time_seconds(
                labels::QuicHandshakeStage::HandshakeProtocol,
            ),
        );

        if self.shutdown_tx.is_none() {
            return Ok(());
        }

        let local_addr = incoming.local_addr;
        let peer_addr = incoming.peer_addr;

        #[cfg(feature = "perf-quic-listener-metrics")]
        let init_rx_time = incoming.rx_time;

        let new_connection = self.incoming_packet_handler.handle_initials(
            incoming,
            hdr,
            &mut self.config,
        )?;

        match new_connection {
            Some(new_connection) => self.spawn_new_connection(
                new_connection,
                local_addr,
                peer_addr,
                #[cfg(feature = "perf-quic-listener-metrics")]
                init_rx_time,
            ),
            None => Ok(()),
        }
    }

    /// Creates a new [`QuicConnection`](super::QuicConnection) and spawns an
    /// associated io worker.
    fn spawn_new_connection(
        &mut self, new_connection: NewConnection, local_addr: SocketAddr,
        peer_addr: SocketAddr,
        #[cfg(feature = "perf-quic-listener-metrics")] init_rx_time: Option<
            SystemTime,
        >,
    ) -> io::Result<()> {
        let NewConnection {
            conn,
            server_config,
            pending_cid,
            original_dcid,
            mut cid_generator,
            handshake_start_time,
            initial_pkt,
            fixed_peer_ip,
            server_initial_metadata,
            enable_per_connection_dscp,
        } = new_connection;

        let Some(ref shutdown_tx) = self.shutdown_tx else {
            // Do not create new connections while shutting down.
            return Ok(());
        };
        let Ok(send_permit) = self.accept_sink.try_reserve() else {
            // Drop the connection when the backlog is full. The client retries.
            return Err(
                labels::QuicInvalidInitialPacketError::AcceptQueueOverflow.into(),
            );
        };

        let scid = conn.source_id().into_owned();
        // A server CID can equal the client's pending CID when a custom CID
        // generator deliberately reuses the Initial DCID. Own that route once:
        // otherwise the worker would later retire the live server CID as the
        // temporary pending route when the handshake becomes established.
        let pending_cid = pending_cid.filter(|pending| pending != &scid);
        let route_owner = RouteOwner::new();
        let route_cleanup = Some(RouteCleanupGuard::new(
            self.conn_map_cmd_tx.clone(),
            route_owner.clone(),
            scid.clone(),
            pending_cid.clone(),
        ));
        let writer_cfg = WriterConfig {
            peer_addr,
            local_addr,
            pending_cid: pending_cid.clone(),
            with_gso: self.config.has_gso,
            pacing_offload: server_config
                .as_ref()
                .map_or(self.config.pacing_offload, |config| {
                    config.pacing_offload
                }),
            #[cfg(target_os = "linux")]
            ingress: self.config.ingress.clone(),
            with_pktinfo: if self.local_addr.is_ipv4() {
                self.config.has_ippktinfo
            } else {
                self.config.has_ipv6pktinfo
            },
            fixed_peer_ip,
            pool_send_buffer: self.config.pool_send_buffer,
        };

        let handshake_info = HandshakeInfo::new(
            handshake_start_time,
            server_config
                .as_ref()
                .map_or(self.config.handshake_timeout, |config| {
                    config.handshake_timeout
                }),
        );
        if cid_generator.is_none() {
            cid_generator = self.client_cid_generator.clone();
        }
        let endpoint_state = self.endpoint_state.clone().unwrap_or_else(|| {
            ConnectionEndpointState::new(local_addr, peer_addr)
        });

        let conn = InitialQuicConnection::new(QuicConnectionParams {
            writer_cfg,
            original_dcid,
            initial_pkt,
            dscp_handle: enable_per_connection_dscp.then(DscpHandle::new),
            shutdown_tx: shutdown_tx.clone(),
            conn_map_cmd_tx: self.conn_map_cmd_tx.clone(),
            scid: scid.clone(),
            cid_generator,
            metrics: self.metrics.clone(),
            connection_hook: self.config.connection_hook.clone(),
            #[cfg(feature = "perf-quic-listener-metrics")]
            init_rx_time,
            handshake_info,
            server_initial_metadata,
            route_cleanup,
            quiche_conn: conn,
            socket: Arc::clone(&self.socket_tx),
            endpoint_state,
            client_migration_tx: self.client_migration_tx.clone(),
            client_migration_rx: self.client_migration_rx.take(),
            client_migration_socket: self.client_migration_socket.clone(),
        });

        conn.audit_log_stats
            .set_transport_handshake_start(instant_to_system(
                handshake_start_time,
            ));

        if !self.conns.insert(&route_owner, &scid, &conn) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "server connection ID is already routed",
            ));
        }

        // Add the client-generated "pending" connection ID to the map as well.
        // This is only required for QUIC servers, because clients can send
        // Initial packets with arbitrary DCIDs to servers.
        if let Some(pending_cid) = pending_cid {
            if !self.conns.map_cid(&route_owner, &scid, &pending_cid) {
                self.conns.unmap_cid(&route_owner, &scid);
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "pending connection ID is already routed",
                ));
            }
        }

        self.metrics.accepted_initial_packet_count().inc();
        if self.config.enable_expensive_packet_count_metrics {
            if let Some(peer_ip) =
                quic_expensive_metrics_ip_reduce(conn.peer_addr().ip())
            {
                self.metrics
                    .expensive_accepted_initial_packet_count(peer_ip)
                    .inc();
            }
        }

        send_permit.send(Ok(conn));
        Ok(())
    }
}

impl<Tx, Rx, M, I> InboundPacketRouter<Tx, Rx, M, I>
where
    Tx: DatagramSocketSend + Send + Sync + 'static,
    Rx: DatagramSocketRecv,
    M: Metrics,
    I: InitialPacketHandler,
{
    /// [`InboundPacketRouter::poll_recv_from`] should be used if the underlying
    /// system or socket does not support rx_time nor GRO.
    fn poll_recv_from(
        &mut self, cx: &mut Context<'_>,
    ) -> Poll<io::Result<PollRecvData>> {
        let mut buf = Vec::with_capacity(datagram_socket::MAX_DATAGRAM_SIZE);
        // We use ReadBuf's ability to write to uninitialized memory to avoid
        // the cost of having to initialize the Vec.
        let mut read_buf = tokio::io::ReadBuf::uninit(buf.spare_capacity_mut());
        let addr = ready!(self.socket_rx.poll_recv_from(cx, &mut read_buf))?;
        let n = read_buf.filled().len();
        unsafe {
            // Safety: ReadBuf has guaranteed that `n` initialized bytes have
            // been written to the buffer, so we can set the vec's length
            // accordingly
            buf.set_len(n);
        }
        Poll::Ready(Ok(PollRecvData {
            buf,
            src_addr: addr,
            rx_time: None,
            gro: None,
            dst_addr_override: None,
            #[cfg(target_os = "linux")]
            so_mark_data: None,
            #[cfg(target_os = "linux")]
            ingress_ifindex: None,
        }))
    }

    fn poll_recv_and_rx_time(
        &mut self, cx: &mut Context<'_>,
    ) -> Poll<io::Result<PollRecvData>> {
        #[cfg(not(any(target_os = "linux", apple_fast, windows)))]
        {
            self.poll_recv_from(cx)
        }

        #[cfg(windows)]
        {
            use tokio::io::Interest;

            use crate::buf_factory::BufFactory;

            let (Some(udp_socket), Some(receiver)) =
                (self.socket_rx.as_udp_socket(), self.uro_receiver.as_mut())
            else {
                return self.poll_recv_from(cx);
            };

            self.buf.resize(BufFactory::MAX_BUF_SIZE, 0u8);
            loop {
                match udp_socket.try_io(Interest::READABLE, || {
                    receiver.recv(udp_socket, &mut self.buf)
                }) {
                    Ok(received) =>
                        return Poll::Ready(Ok(PollRecvData {
                            buf: self.buf[..received.len].to_vec(),
                            src_addr: received.peer,
                            dst_addr_override: None,
                            rx_time: None,
                            gro: received.segment_size.map(|size| size as i32),
                        })),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock =>
                        ready!(udp_socket.poll_recv_ready(cx))?,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }

        #[cfg(apple_fast)]
        {
            if let (Some(udp_socket), Some(receiver)) =
                (self.socket_rx.as_udp_socket(), self.batch_receiver.as_mut())
            {
                return receiver.poll_next(udp_socket, cx);
            }

            self.poll_recv_from(cx)
        }

        #[cfg(target_os = "linux")]
        {
            use libc::SOL_SOCKET;
            use libc::SO_MARK;
            use nix::errno::Errno;
            use nix::sys::socket::*;
            use std::net::SocketAddrV4;
            use std::net::SocketAddrV6;
            use std::os::fd::AsRawFd;
            use tokio::io::Interest;

            use crate::buf_factory::BufFactory;

            let Some(udp_socket) = self.socket_rx.as_udp_socket() else {
                // the given socket is not a UDP socket, fall back to the
                // simple poll_recv_from.
                return self.poll_recv_from(cx);
            };

            // Note, the resize will be a no-op after the first call since
            // we never truncate the `self.buf`
            self.buf.resize(BufFactory::MAX_BUF_SIZE, 0u8);
            loop {
                let iov_s = &mut [io::IoSliceMut::new(&mut self.buf)];
                match udp_socket.try_io(Interest::READABLE, || {
                    recvmsg::<SockaddrStorage>(
                        udp_socket.as_raw_fd(),
                        iov_s,
                        Some(&mut self.reusable_cmsg_space),
                        MsgFlags::empty(),
                    )
                    .map_err(|x| x.into())
                }) {
                    Ok(r) => {
                        let filled_buf =
                            r.iovs().next().map(Vec::from).unwrap_or_default();
                        // Verify that the `recvmsg` slices total `r.bytes`.
                        debug_assert_eq!(r.bytes, filled_buf.len());

                        let address = match r.address {
                            Some(inner) => inner,
                            _ => return Poll::Ready(Err(Errno::EINVAL.into())),
                        };

                        let peer_addr = match address.family() {
                            Some(AddressFamily::Inet) => SocketAddrV4::from(
                                *address.as_sockaddr_in().unwrap(),
                            )
                            .into(),
                            Some(AddressFamily::Inet6) => SocketAddrV6::from(
                                *address.as_sockaddr_in6().unwrap(),
                            )
                            .into(),
                            _ => {
                                return Poll::Ready(Err(Errno::EINVAL.into()));
                            },
                        };

                        let mut rx_time = None;
                        let mut gro = None;
                        let mut ingress = None;
                        let mut dst_addr_override = None;
                        let mut mark_bytes: Option<[u8; 4]> = None;

                        let Ok(cmsgs) = r.cmsgs() else {
                            // Best-effort if we can't read cmsgs.
                            return Poll::Ready(Ok(PollRecvData {
                                buf: filled_buf,
                                src_addr: peer_addr,
                                dst_addr_override,
                                rx_time,
                                gro,
                                so_mark_data: mark_bytes,
                                ingress_ifindex: None,
                            }));
                        };

                        for cmsg in cmsgs {
                            match cmsg {
                                ControlMessageOwned::RxqOvfl(c) => {
                                    if c != self.udp_drop_count {
                                        self.metrics_udp_drop_count.inc_by(
                                            (c - self.udp_drop_count) as u64,
                                        );
                                        self.udp_drop_count = c;
                                    }
                                },
                                ControlMessageOwned::ScmTimestampns(val) => {
                                    rx_time = SystemTime::UNIX_EPOCH
                                        .checked_add(val.into());
                                    if let Some(delta) =
                                        rx_time.and_then(|rx_time| {
                                            rx_time.elapsed().ok()
                                        })
                                    {
                                        self.metrics_handshake_time_seconds
                                            .observe(delta.as_nanos() as u64);
                                    }
                                },
                                ControlMessageOwned::UdpGroSegments(val) =>
                                    gro = Some(val),
                                ControlMessageOwned::Ipv4OrigDstAddr(val) => {
                                    let source_addr = std::net::Ipv4Addr::from(
                                        u32::to_be(val.sin_addr.s_addr),
                                    );
                                    let source_port = u16::to_be(val.sin_port);

                                    let parsed_addr =
                                        SocketAddr::V4(SocketAddrV4::new(
                                            source_addr,
                                            source_port,
                                        ));

                                    dst_addr_override = resolve_dst_addr(
                                        &self.local_addr,
                                        &parsed_addr,
                                    );
                                },
                                ControlMessageOwned::Ipv6OrigDstAddr(val) => {
                                    // IPv6 is a byte array and needs no swap.
                                    // IPv4 is parsed as a `u32` and does.
                                    let source_addr = std::net::Ipv6Addr::from(
                                        val.sin6_addr.s6_addr,
                                    );
                                    let source_port = u16::to_be(val.sin6_port);
                                    let source_flowinfo =
                                        u32::to_be(val.sin6_flowinfo);
                                    let source_scope =
                                        u32::to_be(val.sin6_scope_id);

                                    let parsed_addr =
                                        SocketAddr::V6(SocketAddrV6::new(
                                            source_addr,
                                            source_port,
                                            source_flowinfo,
                                            source_scope,
                                        ));

                                    dst_addr_override = resolve_dst_addr(
                                        &self.local_addr,
                                        &parsed_addr,
                                    );
                                },
                                ControlMessageOwned::Ipv4PacketInfo(v) =>
                                    if let Ok(index) =
                                        u32::try_from(v.ipi_ifindex)
                                    {
                                        if index != 0 {
                                            ingress = Some((
                                                index,
                                                std::net::IpAddr::V4(
                                                    std::net::Ipv4Addr::from(
                                                        v.ipi_addr
                                                            .s_addr
                                                            .to_ne_bytes(),
                                                    ),
                                                ),
                                            ));
                                        }
                                    },
                                ControlMessageOwned::Ipv6PacketInfo(v) => {
                                    if v.ipi6_ifindex != 0 {
                                        ingress = Some((
                                            v.ipi6_ifindex,
                                            std::net::IpAddr::V6(
                                                std::net::Ipv6Addr::from(
                                                    v.ipi6_addr.s6_addr,
                                                ),
                                            ),
                                        ));
                                    }
                                },
                                ControlMessageOwned::Unknown(raw_cmsg) => {
                                    let UnknownCmsg {
                                        cmsg_header,
                                        data_bytes,
                                    } = raw_cmsg;

                                    if cmsg_header.cmsg_level == SOL_SOCKET &&
                                        cmsg_header.cmsg_type == SO_MARK
                                    {
                                        let Ok(arr) =
                                            <[u8; 4]>::try_from(data_bytes)
                                        else {
                                            // SO_MARK is a `u32`. This should
                                            // always succeed.
                                            // https://elixir.bootlin.com/linux/v6.17/source/include/net/sock.h#L487
                                            continue;
                                        };

                                        let _ = mark_bytes.insert(arr);
                                    }
                                },
                                _ => {
                                    // Unrecognized cmsg received, just ignore
                                    // it.
                                },
                            };
                        }

                        let ingress_ifindex = if self.config.ingress.is_some() {
                            ingress.and_then(|(index, ip)| {
                                // Normalize mapped peers to IPv4 so path keys
                                // and actual send socket address families
                                // agree.
                                let ip = ip.to_canonical();
                                if ip.is_unspecified() || ip.is_multicast() {
                                    return None;
                                }
                                let mut dst =
                                    SocketAddr::new(ip, self.local_addr.port());
                                if let SocketAddr::V6(v6) = &mut dst {
                                    if v6.ip().is_unicast_link_local() {
                                        v6.set_scope_id(index);
                                    }
                                }
                                dst_addr_override = Some(dst);
                                std::num::NonZeroU32::new(index)
                            })
                        } else {
                            None
                        };
                        return Poll::Ready(Ok(PollRecvData {
                            ingress_ifindex,
                            buf: filled_buf,
                            src_addr: peer_addr,
                            dst_addr_override,
                            rx_time,
                            gro,
                            so_mark_data: mark_bytes,
                        }));
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // NOTE: we manually poll the socket here to register
                        // interest in the socket to become
                        // writable for the given `cx`. Under the hood, tokio's
                        // implementation just checks for
                        // EWOULDBLOCK and if socket is busy registers provided
                        // waker to be invoked when the
                        // socket is free and consequently drive the event loop.
                        ready!(udp_socket.poll_recv_ready(cx))?
                    },
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    fn poll_process_packet(&mut self, cx: &mut Context) -> Poll<()> {
        let pkt_data = match ready!(self.poll_recv_and_rx_time(cx)) {
            Ok(v) => v,
            Err(e) => {
                log::error!("Incoming packet router encountered recvmsg error"; "error" => e);
                return Poll::Ready(());
            },
        };

        let PollRecvData {
            buf,
            src_addr: peer_addr,
            dst_addr_override,
            rx_time,
            gro,
            #[cfg(target_os = "linux")]
            so_mark_data,
            #[cfg(target_os = "linux")]
            ingress_ifindex,
        } = pkt_data;
        #[cfg(target_os = "linux")]
        let peer_addr = if self.config.ingress.is_some() {
            if ingress_ifindex.is_none() {
                log::debug!("Discarding QUIC datagram without a unicast ingress path";
                    "local" => self.local_addr);
                return Poll::Ready(());
            }
            match peer_addr {
                SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() =>
                    SocketAddr::new(peer_addr.ip().to_canonical(), v6.port()),
                _ => peer_addr,
            }
        } else {
            peer_addr
        };

        let local_addr = self
            .endpoint_state
            .as_ref()
            .map_or(self.local_addr, |state| state.local_addr());

        let send_from = if let Some(dst_addr) = dst_addr_override {
            log::trace!("overriding local address"; "actual_local" => dst_addr, "configured_local" => local_addr);
            dst_addr
        } else {
            local_addr
        };

        let res = self.on_incoming(Incoming {
            peer_addr,
            local_addr: send_from,
            buf,
            rx_time,
            gro,
            #[cfg(target_os = "linux")]
            so_mark_data,
            #[cfg(target_os = "linux")]
            ingress_ifindex,
        });

        // Only error handling below - if `on_incoming` was successful,
        // we return here
        let Err(e) = res else {
            return Poll::Ready(());
        };

        let err_type = initial_packet_error_type(&e);
        self.metrics
            .rejected_initial_packet_count(err_type.clone())
            .inc();

        if self.config.enable_expensive_packet_count_metrics {
            if let Some(peer_ip) =
                quic_expensive_metrics_ip_reduce(peer_addr.ip())
            {
                self.metrics
                    .expensive_rejected_initial_packet_count(
                        err_type.clone(),
                        peer_ip,
                    )
                    .inc();
            }
        }

        if matches!(err_type, labels::QuicInvalidInitialPacketError::Unexpected) {
            // don't block packet routing on errors
            let _ = self.accept_sink.try_send(Err(e));
        }

        Poll::Ready(())
    }

    fn poll_conn_map_commands(&mut self, cx: &mut Context) -> Poll<()> {
        let cmd_rx = &mut self.conn_map_cmd_rx;
        let buf = &mut self.conn_map_cmd_buf;
        debug_assert!(buf.is_empty());

        while ready!(cmd_rx.poll_recv_many(cx, buf, CONN_MAP_CMD_BATCH_SIZE)) > 0
        {
            for cmd in buf.drain(..) {
                match cmd {
                    ConnectionMapCommand::MapCid {
                        owner,
                        existing_cid,
                        new_cid,
                        result,
                    } => {
                        let mapped =
                            self.conns.map_cid(&owner, &existing_cid, &new_cid);
                        let _ = result.send(mapped);
                    },
                    ConnectionMapCommand::UnmapCid { cid, owner } => {
                        if let Some(owner) = owner {
                            self.conns.unmap_cid(&owner, &cid);
                        }
                    },
                }
            }
        }

        Poll::Ready(())
    }
}

// Quickly extract the connection id of a short quic packet without allocating
fn short_dcid(buf: &[u8]) -> Option<ConnectionId<'_>> {
    let is_short_dcid = buf.first()? >> 7 == 0;

    if is_short_dcid {
        buf.get(1..1 + MAX_CONN_ID_LEN).map(ConnectionId::from_ref)
    } else {
        None
    }
}

/// Converts an [`Instant`] to a [`SystemTime`], based on the current delta
/// between both clocks.
fn instant_to_system(ts: Instant) -> SystemTime {
    let now = Instant::now();
    let system_now = SystemTime::now();
    if let Some(delta) = now.checked_duration_since(ts) {
        return system_now - delta;
    }

    let delta = ts.checked_duration_since(now).expect("now < ts");
    system_now + delta
}

/// Determine if we should store the destination address for a packet, based on
/// an address parsed from a
/// [`ControlMessageOwned`](nix::sys::socket::ControlMessageOwned).
///
/// This is to prevent overriding the destination address if the packet was
/// originally addressed to `local`, as that would cause us to incorrectly
/// address packets when sending.
///
/// Returns the parsed address if it should be stored.
#[cfg(target_os = "linux")]
fn resolve_dst_addr(
    local: &SocketAddr, parsed: &SocketAddr,
) -> Option<SocketAddr> {
    if local != parsed {
        return Some(*parsed);
    }

    None
}

impl<Tx, Rx, M, I> Future for InboundPacketRouter<Tx, Rx, M, I>
where
    Tx: DatagramSocketSend + Send + Sync + 'static,
    Rx: DatagramSocketRecv + Unpin,
    M: Metrics,
    I: InitialPacketHandler + Unpin,
{
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        loop {
            // First, check whether the app stopped accepting connections.
            if self.shutdown_tx.is_some() &&
                self.accept_closed.as_mut().poll(cx).is_ready()
            {
                self.shutdown_tx = None;
            }

            // Second, check if all connections have shut down and we can exit.
            if self.shutdown_tx.is_none() &&
                self.shutdown_rx.poll_recv(cx).is_ready()
            {
                return Poll::Ready(Ok(()));
            }

            // Third, run the generic `InitialPacketHandler` update.
            if let Err(error) = self.incoming_packet_handler.update(cx) {
                // An error here is so rare that it's easier to spawn a separate
                // task
                let sender = self.accept_sink.clone();
                spawn_with_killswitch(async move {
                    let _ = sender.send(Err(error)).await;
                });
            }

            // Fourth, update ConnectionMap before receiving packets so SCID
            // destinations are current. A pending result means all available
            // commands were processed and the next command will wake us.
            let _ = self.poll_conn_map_commands(cx);

            // Finally, process up to `PACKET_RX_YIELD_AFTER` packet batches. If
            // no more packets are available, wait to be woken again.
            for _ in 0..PACKET_RX_YIELD_AFTER {
                ready!(self.poll_process_packet(cx));
            }
        }
    }
}

/// Categorizes errors that are returned when handling packets which are not
/// associated with an established connection. The purpose is to suppress
/// logging of 'expected' errors (e.g. junk data sent to the UDP socket) to
/// prevent DoS.
fn initial_packet_error_type(
    e: &io::Error,
) -> labels::QuicInvalidInitialPacketError {
    Some(e)
        .filter(|e| e.kind() == io::ErrorKind::Other)
        .and_then(io::Error::get_ref)
        .and_then(|e| e.downcast_ref())
        .map_or(
            labels::QuicInvalidInitialPacketError::Unexpected,
            Clone::clone,
        )
}

/// An [`InitialPacketHandler`] handles unknown quic initials and processes
/// them; generally accepting new connections (acting as a server), or
/// establishing a connection to a server (acting as a client). An
/// [`InboundPacketRouter`] holds an instance of this trait and routes
/// [`Incoming`] packets to it when it receives initials.
///
/// The handler produces [`quiche::Connection`]s which are then turned into
/// [`QuicConnection`](super::QuicConnection), IoWorker pair.
pub trait InitialPacketHandler {
    fn update(&mut self, _ctx: &mut Context<'_>) -> io::Result<()> {
        Ok(())
    }

    fn handle_initials(
        &mut self, incoming: Incoming, hdr: Header<'static>, config: &mut Config,
    ) -> io::Result<Option<NewConnection>>;
}

/// A [`NewConnection`] describes a new [`quiche::Connection`] that can be
/// driven by an io worker.
pub struct NewConnection {
    /// See [`QuicConnectionParams::quiche_conn`].
    conn: Box<QuicheConnection>,
    server_config: Option<ServerConnectionConfig>,
    pending_cid: Option<ConnectionId<'static>>,
    /// See [`InitialQuicConnection::original_dcid`].
    original_dcid: Option<ConnectionId<'static>>,
    initial_pkt: Option<Incoming>,
    enable_per_connection_dscp: bool,
    cid_generator: Option<SharedConnectionIdGenerator>,
    /// When the handshake started. Should be called before [`quiche::accept`]
    /// or [`quiche::connect`].
    handshake_start_time: Instant,
    fixed_peer_ip: Option<std::net::IpAddr>,
    server_initial_metadata: Option<ServerInitialMetadata>,
}

#[cfg(test)]
struct NoopInitialHandler;

#[cfg(test)]
impl InitialPacketHandler for NoopInitialHandler {
    fn handle_initials(
        &mut self, _incoming: Incoming, _hdr: Header<'static>,
        _quiche_config: &mut Config,
    ) -> io::Result<Option<NewConnection>> {
        Ok(None)
    }
}

// TODO: the router module is private so we can't move these to /tests
// TODO: Rewrite tests to be Windows compatible
#[cfg(all(test, unix))]
mod tests {
    use super::acceptor::ConnectionAcceptor;
    use super::acceptor::ConnectionAcceptorConfig;
    use super::*;

    use crate::http3::settings::Http3Settings;
    use crate::metrics::DefaultMetrics;
    use crate::quic::connection::ApplicationOverQuic;
    use crate::quic::connection::SimpleConnectionIdGenerator;
    use crate::quic::Dscp;
    use crate::quic::QuicheConnection;
    use crate::settings::Config;
    use crate::settings::Hooks;
    use crate::settings::QuicSettings;
    use crate::settings::TlsCertificatePaths;
    use crate::settings::ZeroRttStream;
    use crate::socket::Socket;
    use crate::socket::SocketCapabilities;
    use crate::ConnectionIdGenerator as _;
    use crate::ConnectionParams;
    use crate::QuicResult;
    use crate::ServerH3Driver;

    use datagram_socket::MAX_DATAGRAM_SIZE;
    use futures::FutureExt as _;
    use h3i::actions::h3::Action;
    use h3i::actions::h3::WaitType;
    use std::future;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;
    use tokio::time;
    use tokio_stream::StreamExt;

    const TEST_CERT_FILE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/",
        "../quiche/examples/cert.crt"
    );
    const TEST_KEY_FILE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/",
        "../quiche/examples/cert.key"
    );

    type StreamEvent = (bool, u64, Vec<u8>, bool);
    type CloseEvent = (bool, Option<quiche::Type>, Option<u64>, bool);

    struct TestApp {
        session_tx: Option<oneshot::Sender<Option<Vec<u8>>>>,
        dgram_tx: Option<oneshot::Sender<(bool, Vec<u8>)>>,
        stream_tx: Option<oneshot::Sender<StreamEvent>>,
        stream_response: Option<Vec<u8>>,
        close_on_stream: bool,
        close_tx: Option<oneshot::Sender<CloseEvent>>,
        buf: Vec<u8>,
    }

    impl TestApp {
        fn new(
            session_tx: Option<oneshot::Sender<Option<Vec<u8>>>>,
            dgram_tx: Option<oneshot::Sender<(bool, Vec<u8>)>>,
        ) -> Self {
            Self {
                session_tx,
                dgram_tx,
                stream_tx: None,
                stream_response: None,
                close_on_stream: false,
                close_tx: None,
                buf: vec![0; MAX_DATAGRAM_SIZE],
            }
        }

        fn new_stream(
            stream_tx: oneshot::Sender<StreamEvent>,
            stream_response: Option<Vec<u8>>, close_on_stream: bool,
        ) -> Self {
            Self {
                session_tx: None,
                dgram_tx: None,
                stream_tx: Some(stream_tx),
                stream_response,
                close_on_stream,
                close_tx: None,
                buf: vec![0; MAX_DATAGRAM_SIZE],
            }
        }

        fn maybe_send_session(&mut self, qconn: &mut QuicheConnection) {
            let Some(session_tx) = self.session_tx.take() else {
                return;
            };

            let Some(session) = qconn.session().map(<[u8]>::to_vec) else {
                self.session_tx = Some(session_tx);
                return;
            };

            let _ = session_tx.send(Some(session));
        }

        fn process_streams(
            &mut self, qconn: &mut QuicheConnection,
        ) -> QuicResult<()> {
            let mut stream_tx = self.stream_tx.take();

            for stream_id in qconn.readable() {
                let mut data = Vec::new();
                let mut fin = false;

                loop {
                    match qconn.stream_recv(stream_id, &mut self.buf) {
                        Ok((len, stream_fin)) => {
                            data.extend_from_slice(&self.buf[..len]);
                            fin |= stream_fin;

                            if stream_fin {
                                break;
                            }
                        },

                        Err(quiche::Error::Done) => break,

                        Err(e) => return Err(e.into()),
                    }
                }

                if data.is_empty() && !fin {
                    continue;
                }

                if let Some(response) = self.stream_response.take() {
                    qconn.stream_send(stream_id, &response, true)?;
                }

                if let Some(tx) = stream_tx.take() {
                    let _ =
                        tx.send((qconn.is_in_early_data(), stream_id, data, fin));
                }

                if self.close_on_stream {
                    let _ = qconn.close(
                        false,
                        quiche::WireErrorCode::NoError as u64,
                        &[],
                    );
                }
            }

            self.stream_tx = stream_tx;

            Ok(())
        }
    }

    impl ApplicationOverQuic for TestApp {
        fn on_conn_established(
            &mut self, qconn: &mut QuicheConnection,
            _handshake_info: &HandshakeInfo,
        ) -> QuicResult<()> {
            self.maybe_send_session(qconn);
            Ok(())
        }

        fn should_act(&self) -> bool {
            true
        }

        fn wait_for_data(
            &mut self, _qconn: &mut QuicheConnection,
        ) -> impl Future<Output = QuicResult<()>> + Send {
            future::pending()
        }

        fn process_reads(
            &mut self, qconn: &mut QuicheConnection,
        ) -> QuicResult<()> {
            self.maybe_send_session(qconn);

            loop {
                match qconn.dgram_recv(&mut self.buf) {
                    Ok(len) =>
                        if let Some(dgram_tx) = self.dgram_tx.take() {
                            let dgram = self.buf[..len].to_vec();
                            let _ =
                                dgram_tx.send((qconn.is_in_early_data(), dgram));
                            // Let the client finish its handshake after the
                            // server has observed the early datagram.
                        },

                    Err(quiche::Error::Done) => break,

                    Err(e) => return Err(e.into()),
                }
            }

            self.process_streams(qconn)
        }

        fn process_writes(
            &mut self, qconn: &mut QuicheConnection,
        ) -> QuicResult<()> {
            self.maybe_send_session(qconn);
            Ok(())
        }

        fn on_conn_close<M: Metrics>(
            &mut self, qconn: &mut QuicheConnection, _metrics: &M,
            connection_result: &QuicResult<()>,
        ) {
            if let Some(tx) = self.close_tx.take() {
                let _ = tx.send((
                    qconn.is_established(),
                    qconn.peer_error_packet_type(),
                    qconn.peer_error().map(|error| error.error_code),
                    connection_result.is_err(),
                ));
            }
        }
    }

    fn test_quic_settings() -> QuicSettings {
        QuicSettings {
            enable_early_data: true,
            disable_client_ip_validation: true,
            max_idle_timeout: Some(Duration::from_secs(5)),
            max_recv_udp_payload_size: MAX_DATAGRAM_SIZE,
            max_send_udp_payload_size: MAX_DATAGRAM_SIZE,
            verify_peer: false,
            ..Default::default()
        }
    }

    async fn connect_test_client(
        server_addr: std::net::SocketAddr, params: &ConnectionParams<'_>,
        app: TestApp,
    ) -> QuicResult<crate::QuicConnection> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(server_addr).await?;

        crate::quic::connect_with_config(
            Socket::try_from(socket)?,
            Some("test.com"),
            params,
            app,
        )
        .await
    }

    fn test_connect(host_port: String, wait_before_close: Option<Duration>) {
        let h3i_config = h3i::config::Config::new()
            .with_host_port("test.com".to_string())
            .with_idle_timeout(2000)
            .with_connect_to(host_port)
            .verify_peer(false)
            .build()
            .unwrap();

        let conn_close = h3i::quiche::ConnectionError {
            is_app: true,
            error_code: h3i::quiche::WireErrorCode::NoError as _,
            reason: Vec::new(),
        };
        let mut actions = Vec::new();
        if let Some(duration) = wait_before_close {
            actions.push(Action::Wait {
                wait_type: WaitType::WaitDuration(duration),
            });
        }
        actions.push(Action::ConnectionClose { error: conn_close });

        let _ = h3i::client::sync_client::connect(h3i_config, actions, None);
    }

    fn client_initial_packet(
        local_addr: SocketAddr, peer_addr: SocketAddr,
    ) -> Vec<u8> {
        let scid = ConnectionId::from_ref(&[0x42; MAX_CONN_ID_LEN]);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config.verify_peer(false);
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        let mut connection =
            quiche::connect(None, &scid, local_addr, peer_addr, &mut config)
                .unwrap();
        let mut packet = vec![0; MAX_DATAGRAM_SIZE];
        let (written, _) = connection.send(&mut packet).unwrap();
        packet.truncate(written);
        packet
    }

    struct FixedConnectionIdGenerator(ConnectionId<'static>);

    impl crate::ConnectionIdGenerator<'static> for FixedConnectionIdGenerator {
        fn new_connection_id(&self) -> ConnectionId<'static> {
            self.0.clone()
        }

        fn verify_connection_id(
            &self, _cid: &ConnectionId<'_>,
        ) -> QuicResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn identical_pending_and_server_cid_is_owned_once() {
        let server_addr = "127.0.0.1:443".parse().unwrap();
        let client_addr = "127.0.0.1:1234".parse().unwrap();
        let packet = client_initial_packet(client_addr, server_addr);
        let mut parsed_packet = packet.clone();
        let pending_cid = Header::from_slice(&mut parsed_packet, MAX_CONN_ID_LEN)
            .unwrap()
            .dcid
            .into_owned();

        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let config = Config::new(&params, SocketCapabilities::default()).unwrap();
        let socket = Arc::new(NoopDatagramSender);
        let acceptor = ConnectionAcceptor::new(
            ConnectionAcceptorConfig {
                enable_per_connection_dscp: false,
                connection_hook: None,
                #[cfg(target_os = "linux")]
                with_pktinfo: false,
                #[cfg(target_os = "linux")]
                ingress: None,
            },
            Arc::clone(&socket),
            Default::default(),
            Arc::new(FixedConnectionIdGenerator(pending_cid.clone())),
            DefaultMetrics,
        );
        let (mut router, mut accepted) = InboundPacketRouter::new(
            config,
            socket,
            AlwaysReadyReceiver,
            server_addr,
            acceptor,
            DefaultMetrics,
        );

        router
            .on_incoming(Incoming {
                peer_addr: client_addr,
                local_addr: server_addr,
                rx_time: None,
                buf: packet,
                gro: None,
                #[cfg(target_os = "linux")]
                so_mark_data: None,
                #[cfg(target_os = "linux")]
                ingress_ifindex: None,
            })
            .unwrap();
        let initial = accepted.try_recv().unwrap().unwrap();

        assert!(initial.pending_cid().is_none());
        assert_eq!(router.conns.len(), 1);
        assert!(router.conns.get(&pending_cid).is_some());
    }

    #[tokio::test]
    async fn rejected_initial_preserves_config_identity_and_reaccepts() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let identity_a = params.server_config_identity();
        let identity_b = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        )
        .server_config_identity();
        let sibling_config =
            Config::new(&params, SocketCapabilities::default()).unwrap();
        assert!(sibling_config
            .server_config_identity
            .same_config(&identity_a));
        assert!(!sibling_config
            .server_config_identity
            .same_config(&identity_b));
        let config = Config::new(&params, SocketCapabilities::default()).unwrap();
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let socket_tx = Arc::new(server_socket);
        let acceptor = ConnectionAcceptor::new(
            ConnectionAcceptorConfig {
                enable_per_connection_dscp: false,
                connection_hook: None,
                #[cfg(target_os = "linux")]
                with_pktinfo: false,
                #[cfg(target_os = "linux")]
                ingress: None,
            },
            Arc::clone(&socket_tx),
            Default::default(),
            Arc::new(SimpleConnectionIdGenerator),
            DefaultMetrics,
        );
        let (socket_driver, mut incoming) = InboundPacketRouter::new(
            config,
            Arc::clone(&socket_tx),
            socket_tx,
            server_addr,
            acceptor,
            DefaultMetrics,
        );
        tokio::spawn(socket_driver);

        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = client_initial_packet(
            client_socket.local_addr().unwrap(),
            server_addr,
        );
        client_socket.send_to(&packet, server_addr).await.unwrap();
        let mut first = time::timeout(Duration::from_secs(1), incoming.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let metadata = first.take_server_initial_metadata().unwrap();
        assert!(metadata.belongs_to(&identity_a));
        assert!(!metadata.belongs_to(&identity_b));
        first.reject();

        let mut second = time::timeout(Duration::from_secs(1), async {
            loop {
                client_socket.send_to(&packet, server_addr).await.unwrap();
                if let Ok(Some(accepted)) =
                    time::timeout(Duration::from_millis(20), incoming.recv())
                        .await
                {
                    break accepted.unwrap();
                }
            }
        })
        .await
        .unwrap();
        let metadata = second.take_server_initial_metadata().unwrap();
        assert!(metadata.belongs_to(&identity_a));
        assert!(!metadata.belongs_to(&identity_b));
        second.reject();
    }

    #[tokio::test]
    async fn cancelled_handshake_cleans_initial_and_dynamic_routes() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let config = Config::new(&params, SocketCapabilities::default()).unwrap();
        let server_addr = "127.0.0.1:443".parse().unwrap();
        let client_addr = "127.0.0.1:1234".parse().unwrap();
        let socket = Arc::new(NoopDatagramSender);
        let acceptor = ConnectionAcceptor::new(
            ConnectionAcceptorConfig {
                enable_per_connection_dscp: false,
                connection_hook: None,
                #[cfg(target_os = "linux")]
                with_pktinfo: false,
                #[cfg(target_os = "linux")]
                ingress: None,
            },
            Arc::clone(&socket),
            Default::default(),
            Arc::new(SimpleConnectionIdGenerator),
            DefaultMetrics,
        );
        let (mut router, mut accepted) = InboundPacketRouter::new(
            config,
            socket,
            AlwaysReadyReceiver,
            server_addr,
            acceptor,
            DefaultMetrics,
        );
        router
            .on_incoming(Incoming {
                peer_addr: client_addr,
                local_addr: server_addr,
                rx_time: None,
                buf: client_initial_packet(client_addr, server_addr),
                gro: None,
                #[cfg(target_os = "linux")]
                so_mark_data: None,
                #[cfg(target_os = "linux")]
                ingress_ifindex: None,
            })
            .unwrap();
        let initial = accepted.try_recv().unwrap().unwrap();
        assert_eq!(router.conns.len(), 2);

        let (_connection, handshake) =
            initial.handshake_fut(TestApp::new(None, None));
        let mut handshake = Box::pin(handshake);
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(handshake.as_mut().poll(&mut context).is_pending());
        let _ = router.poll_conn_map_commands(&mut context);
        assert!(router.conns.len() > 2);

        drop(handshake);
        let _ = router.poll_conn_map_commands(&mut context);
        assert_eq!(router.conns.len(), 0);
    }

    #[tokio::test]
    async fn test_timeout() {
        // Configure a short idle timeout to speed up connection reclamation as
        // quiche doesn't support time mocking
        let quic_settings = QuicSettings {
            max_idle_timeout: Some(Duration::from_millis(1)),
            max_recv_udp_payload_size: MAX_DATAGRAM_SIZE,
            max_send_udp_payload_size: MAX_DATAGRAM_SIZE,
            ..Default::default()
        };

        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };

        let mut params = ConnectionParams::new_server(
            quic_settings,
            tls_cert_settings,
            Hooks::default(),
        );
        params.enable_per_connection_dscp = true;
        let config = Config::new(&params, SocketCapabilities::default()).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = socket.local_addr().unwrap();
        let host_port = local_addr.to_string();
        let socket_tx = Arc::new(socket);
        let socket_rx = Arc::clone(&socket_tx);

        let acceptor = ConnectionAcceptor::new(
            ConnectionAcceptorConfig {
                connection_hook: params.hooks.connection_hook.clone(),
                enable_per_connection_dscp: params.enable_per_connection_dscp,
                #[cfg(target_os = "linux")]
                with_pktinfo: false,
                #[cfg(target_os = "linux")]
                ingress: None,
            },
            Arc::clone(&socket_tx),
            Default::default(),
            Arc::new(SimpleConnectionIdGenerator),
            DefaultMetrics,
        );

        let (socket_driver, mut incoming) = InboundPacketRouter::new(
            config,
            socket_tx,
            socket_rx,
            local_addr,
            acceptor,
            DefaultMetrics,
        );
        tokio::spawn(socket_driver);

        // Start a request and drop it after connection establishment
        std::thread::spawn(move || test_connect(host_port, None));

        // Wait for a new connection
        time::pause();

        let (h3_driver, _) = ServerH3Driver::new(Http3Settings::default());
        let mut conn = incoming.recv().await.unwrap().unwrap();
        let metadata = conn.take_server_initial_metadata().unwrap();
        assert_eq!(metadata.profile_index(), None);
        assert_eq!(
            metadata.canonical_source(),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(metadata.handshake_start() <= Instant::now());
        assert!(conn.take_server_initial_metadata().is_none());
        let dscp_handle = conn.dscp_handle().unwrap().clone();
        assert_eq!(dscp_handle.get(), None);
        dscp_handle.set(Dscp::new(0));
        assert_eq!(conn.dscp_handle().unwrap().get(), Dscp::new(0));
        let drop_check = conn.incoming_ev_sender.clone();
        let _conn = conn.start(h3_driver);

        // Poll incoming events until the connection is dropped.
        time::advance(Duration::new(30, 0)).await;
        time::resume();

        // This is a smoke test. A failure leaves `notified()` unresolved and
        // hangs the test.
        drop_check.closed().await;
    }

    #[cfg(all(target_os = "linux", not(feature = "fuzzing")))]
    #[tokio::test]
    async fn test_worker_dscp_across_handshake_ipv4() {
        check_worker_dscp_across_handshake("127.0.0.1:0").await;
    }

    #[cfg(all(target_os = "linux", not(feature = "fuzzing")))]
    #[tokio::test]
    async fn test_worker_dscp_across_handshake_ipv6() {
        check_worker_dscp_across_handshake("[::1]:0").await;
    }

    #[cfg(all(target_os = "linux", not(feature = "fuzzing")))]
    async fn check_worker_dscp_across_handshake(bind_addr: &str) {
        use crate::quic::io::gso::test::enable_tos;
        use crate::quic::io::gso::test::recv_tos;
        use nix::sys::socket::setsockopt;
        use nix::sys::socket::sockopt;

        let socket = std::net::UdpSocket::bind(bind_addr).unwrap();
        let server_addr = socket.local_addr().unwrap();
        if server_addr.is_ipv4() {
            setsockopt(&socket, sockopt::Ipv4Tos, &0).unwrap();
        } else {
            setsockopt(&socket, sockopt::Ipv6TClass, &0).unwrap();
        }

        let mut settings = QuicSettings::default();
        settings.disable_client_ip_validation = true;
        let tls_cert = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let mut params =
            ConnectionParams::new_server(settings, tls_cert, Hooks::default());
        params.enable_per_connection_dscp = true;
        let mut incoming = crate::listen(vec![socket], params, DefaultMetrics)
            .unwrap()
            .remove(0);

        let frontend = UdpSocket::bind(bind_addr).await.unwrap();
        let backend = UdpSocket::bind(bind_addr).await.unwrap();
        enable_tos(&backend);
        let host_port = frontend.local_addr().unwrap().to_string();
        let (marks_tx, mut marks_rx) = tokio::sync::mpsc::unbounded_channel();
        let relay = tokio::spawn(async move {
            let mut client_addr = None;
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    received = frontend.recv_from(&mut buf) => {
                        let (len, addr) = received.unwrap();
                        client_addr = Some(addr);
                        backend.send_to(&buf[..len], server_addr).await.unwrap();
                    }
                    (packet, tos) = recv_tos(&backend) => {
                        marks_tx.send(tos >> 2).unwrap();
                        frontend.send_to(&packet, client_addr.unwrap()).await.unwrap();
                    }
                }
            }
        });
        let client = tokio::task::spawn_blocking(move || {
            test_connect(host_port, Some(Duration::from_secs(1)))
        });

        let conn = time::timeout(Duration::from_secs(5), incoming.next())
            .await
            .expect("no initial packet")
            .expect("listener closed")
            .expect("initial packet rejected");
        let dscp = conn.dscp_handle().unwrap().clone();
        dscp.set(Dscp::new(34));
        let (driver, controller) = ServerH3Driver::new(Http3Settings::default());
        let (_, mut worker) =
            time::timeout(Duration::from_secs(5), conn.handshake(driver))
                .await
                .expect("handshake timed out")
                .expect("handshake failed");

        // No stateless packets are sent when client IP validation is disabled.
        assert_eq!(
            time::timeout(Duration::from_secs(5), marks_rx.recv())
                .await
                .expect("no handshake packet"),
            Some(34)
        );

        // Force a packet in the running worker to verify the handle survives
        // handshake() and resume(), not just the initial atomic clone.
        dscp.set(Dscp::new(28));
        worker.qconn.send_ack_eliciting().unwrap();
        InitialQuicConnection::resume(worker);
        time::timeout(Duration::from_secs(5), async {
            loop {
                match marks_rx.recv().await.expect("UDP relay closed") {
                    34 => (), // Handshake packets already in flight.
                    28 => break,
                    mark => panic!("unexpected post-handshake DSCP {mark}"),
                }
            }
        })
        .await
        .expect("no post-handshake packet with DSCP 28");

        client.await.unwrap();
        drop(controller);
        relay.abort();
    }

    struct NoopDatagramSender;
    impl DatagramSocketSend for NoopDatagramSender {
        fn poll_send(
            &self, _cx: &mut Context, buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_send_to(
            &self, _cx: &mut Context, buf: &[u8], _addr: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
    }

    struct AlwaysReadyReceiver;
    impl DatagramSocketRecv for AlwaysReadyReceiver {
        fn poll_recv(
            &mut self, _cx: &mut Context, buf: &mut tokio::io::ReadBuf,
        ) -> Poll<io::Result<()>> {
            // Short header packet:
            // 1 byte descriptor + 20 byte DCID + 1 byte packet number + payload
            const DUMMY_QUIC_PACKET: &[u8] =
                b"\x40THIS_20_BYTE_CONN_ID\x06payload_payload_payload";
            buf.put_slice(DUMMY_QUIC_PACKET);
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn test_poll_packet_always_ready() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };

        let params = ConnectionParams::new_server(
            QuicSettings::default(),
            tls_cert_settings,
            Hooks::default(),
        );

        let config = Config::new(&params, SocketCapabilities::default()).unwrap();
        let local_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);

        let (mut ipr, accept_stream) = InboundPacketRouter::new(
            config,
            Arc::new(NoopDatagramSender),
            AlwaysReadyReceiver,
            local_addr,
            NoopInitialHandler,
            DefaultMetrics,
        );
        let conn_map_cmd_tx = ipr.conn_map_cmd_tx.clone();

        // Keep polling the IPR in a busy loop until it resolves
        let (ipr_notifier, ipr_done) = std::sync::mpsc::sync_channel::<()>(0);
        let ipr = std::thread::spawn(move || {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            while ipr.poll_unpin(&mut cx).is_pending() {
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(ipr_notifier);
            ipr
        });

        // Fill the `conn_map_cmd` channel with some messages to process
        for _ in 0..20 {
            let random_cid = SimpleConnectionIdGenerator.new_connection_id();
            conn_map_cmd_tx
                .send(ConnectionMapCommand::UnmapCid {
                    cid: random_cid,
                    owner: None,
                })
                .unwrap();
        }
        // Give the IPR some time to process the ConnectionMapCommands
        std::thread::sleep(Duration::from_secs(1));

        // Shut the IPR down by dropping the accept_stream receiver. We wait for
        // up to 10 seconds for IPR::poll to resolve. If it doesn't, it's not
        // checking the shutdown condition regularly.
        drop(accept_stream);
        let ipr_done_res = ipr_done.recv_timeout(Duration::from_secs(10));
        assert_eq!(
            ipr_done_res,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );

        // Check that the ConnectionMapCommands we added above were actually
        // processed
        let ipr = ipr.join().unwrap();
        assert!(ipr.conn_map_cmd_rx.is_empty());
    }

    #[tokio::test]
    async fn zero_rtt_dgram_reaches_server() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };

        let server_params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let mut streams =
            crate::listen([server_socket], server_params, DefaultMetrics)
                .unwrap();
        let mut incoming = streams.pop().unwrap();
        let (dgram_tx, dgram_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut dgram_tx = Some(dgram_tx);

            for i in 0..2 {
                let conn = incoming.next().await.unwrap().unwrap();
                let dgram_tx = if i == 1 { dgram_tx.take() } else { None };
                conn.start(TestApp::new(None, dgram_tx));
            }
        });

        let (session_tx, session_rx) = oneshot::channel();
        let first_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        let _first_conn = connect_test_client(
            server_addr,
            &first_client_params,
            TestApp::new(Some(session_tx), None),
        )
        .await
        .unwrap();

        let session = time::timeout(Duration::from_secs(5), session_rx)
            .await
            .unwrap()
            .unwrap()
            .expect("client session should be available after handshake");

        let payload = b"zero-rtt-auth".to_vec();
        let mut second_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        second_client_params.session = Some(session);
        second_client_params.zero_rtt_dgrams = vec![payload.clone()];

        let _second_conn = connect_test_client(
            server_addr,
            &second_client_params,
            TestApp::new(None, None),
        )
        .await
        .unwrap();

        let (is_early_data, received) =
            time::timeout(Duration::from_secs(5), dgram_rx)
                .await
                .unwrap()
                .unwrap();

        assert!(is_early_data);
        assert_eq!(received, payload);

        server_task.abort();
    }

    #[tokio::test]
    async fn zero_rtt_stream_reaches_server_and_client_receives_response() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let server_params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let mut streams =
            crate::listen([server_socket], server_params, DefaultMetrics)
                .unwrap();
        let mut incoming = streams.pop().unwrap();
        let (server_stream_tx, server_stream_rx) = oneshot::channel();
        let server_response = b"auth-ok".to_vec();
        let server_task = tokio::spawn(async move {
            let mut server_stream_tx = Some(server_stream_tx);

            for i in 0..2 {
                let conn = incoming.next().await.unwrap().unwrap();
                let app = if i == 1 {
                    TestApp::new_stream(
                        server_stream_tx.take().unwrap(),
                        Some(server_response.clone()),
                        false,
                    )
                } else {
                    TestApp::new(None, None)
                };
                conn.start(app);
            }
        });

        let (session_tx, session_rx) = oneshot::channel();
        let first_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        let _first_conn = connect_test_client(
            server_addr,
            &first_client_params,
            TestApp::new(Some(session_tx), None),
        )
        .await
        .unwrap();

        let session = time::timeout(Duration::from_secs(5), session_rx)
            .await
            .unwrap()
            .unwrap()
            .expect("client session should be available after handshake");

        let stream_id = ConnectionParams::zero_rtt_stream_id(0).unwrap();
        let payload = b"zero-rtt-stream-auth".to_vec();
        let mut second_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        second_client_params.session = Some(session);
        second_client_params.zero_rtt_streams = vec![ZeroRttStream {
            data: payload.clone(),
            fin: true,
        }];

        let (client_stream_tx, client_stream_rx) = oneshot::channel();
        let _second_conn = connect_test_client(
            server_addr,
            &second_client_params,
            TestApp::new_stream(client_stream_tx, None, true),
        )
        .await
        .unwrap();

        let (server_early_data, server_stream_id, server_received, server_fin) =
            time::timeout(Duration::from_secs(5), server_stream_rx)
                .await
                .unwrap()
                .unwrap();

        assert!(server_early_data);
        assert_eq!(server_stream_id, stream_id);
        assert_eq!(server_received, payload);
        assert!(server_fin);

        let (_, client_stream_id, client_received, client_fin) =
            time::timeout(Duration::from_secs(5), client_stream_rx)
                .await
                .unwrap()
                .unwrap();

        assert_eq!(client_stream_id, stream_id);
        assert_eq!(client_received, b"auth-ok");
        assert!(client_fin);

        server_task.abort();
    }

    #[tokio::test]
    async fn unavailable_zero_rtt_stream_fallback_is_opt_in() {
        let mut server_params = ConnectionParams::new_server(
            test_quic_settings(),
            TlsCertificatePaths {
                cert: TEST_CERT_FILE,
                private_key: TEST_KEY_FILE,
                kind: crate::settings::CertificateKind::X509,
            },
            Hooks::default(),
        );
        server_params.settings.enable_early_data = false;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap();
        let mut incoming = crate::listen([socket], server_params, DefaultMetrics)
            .unwrap()
            .pop()
            .unwrap();
        let server = tokio::spawn(async move {
            while let Some(Ok(conn)) = incoming.next().await {
                conn.start(TestApp::new(None, None));
            }
        });
        let mut params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        let (session_tx, session_rx) = oneshot::channel();
        let _donor = connect_test_client(
            endpoint,
            &params,
            TestApp::new(Some(session_tx), None),
        )
        .await
        .unwrap();
        params.session = time::timeout(Duration::from_secs(5), session_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(params.session.is_some());
        params.zero_rtt_streams = vec![ZeroRttStream {
            data: b"retained by the application".to_vec(),
            fin: false,
        }];
        assert!(!params.allow_early_data_fallback);
        assert!(
            connect_test_client(endpoint, &params, TestApp::new(None, None))
                .await
                .is_err()
        );
        params.allow_early_data_fallback = true;
        let (tx, rx) = oneshot::channel();
        let _connection =
            connect_test_client(endpoint, &params, TestApp::new(Some(tx), None))
                .await
                .unwrap();
        assert!(time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .is_some());
        server.abort();
    }

    #[tokio::test]
    async fn early_peer_close_is_published_before_connect_returns_error() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let server_params = ConnectionParams::new_server(
            test_quic_settings(),
            tls_cert_settings,
            Hooks::default(),
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let mut streams =
            crate::listen([server_socket], server_params, DefaultMetrics)
                .unwrap();
        let mut incoming = streams.pop().unwrap();
        let (stream_tx, stream_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            incoming
                .next()
                .await
                .unwrap()
                .unwrap()
                .start(TestApp::new(None, None));
            let mut connection = incoming.next().await.unwrap().unwrap();
            connection.defer_early_data_handshake().unwrap();
            let pending = connection.pending_cid().unwrap().clone();
            let (_, worker) = connection
                .handshake(TestApp::new_stream(stream_tx, None, true))
                .await
                .unwrap();
            // A 0-RTT stream can arrive in a separate datagram after
            // the application has started, still using the Initial DCID.
            assert!(worker.qconn.is_in_early_data());
            assert_eq!(worker.params.cfg.pending_cid.as_ref(), Some(&pending));
            InitialQuicConnection::resume(worker);
        });

        let (session_tx, session_rx) = oneshot::channel();
        let mut client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        let _first = connect_test_client(
            server_addr,
            &client_params,
            TestApp::new(Some(session_tx), None),
        )
        .await
        .unwrap();
        client_params.session = Some(
            time::timeout(Duration::from_secs(5), session_rx)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
        );
        client_params.zero_rtt_streams = vec![ZeroRttStream {
            data: b"rejected early auth".to_vec(),
            fin: true,
        }];
        let (close_tx, mut close_rx) = oneshot::channel();
        let mut client_app = TestApp::new(None, None);
        client_app.close_tx = Some(close_tx);
        let result = time::timeout(
            Duration::from_secs(5),
            connect_test_client(server_addr, &client_params, client_app),
        )
        .await
        .unwrap();
        assert!(result.is_err());

        // No await: the callback must already have completed when connect
        // returns its error, even though no client I/O worker was started.
        let (established, packet_type, error_code, failed) =
            close_rx.try_recv().unwrap();
        assert!(!established);
        assert!(matches!(
            packet_type,
            Some(quiche::Type::Initial | quiche::Type::Handshake)
        ));
        assert_eq!(error_code, Some(quiche::WireErrorCode::NoError as u64));
        assert!(failed);
        let (early, _, payload, _) = stream_rx.await.unwrap();
        assert!(early);
        assert_eq!(payload, b"rejected early auth");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn zero_rtt_stream_count_is_validated_before_sending() {
        let tls_cert_settings = TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: crate::settings::CertificateKind::X509,
        };
        let mut server_settings = test_quic_settings();
        server_settings.initial_max_streams_bidi = 1;
        let server_params = ConnectionParams::new_server(
            server_settings,
            tls_cert_settings,
            Hooks::default(),
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let mut streams =
            crate::listen([server_socket], server_params, DefaultMetrics)
                .unwrap();
        let mut incoming = streams.pop().unwrap();
        let (second_accept_tx, second_accept_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut second_accept_tx = Some(second_accept_tx);

            for i in 0..2 {
                let conn = incoming.next().await.unwrap().unwrap();
                if i == 1 {
                    let _ = second_accept_tx.take().unwrap().send(());
                }
                conn.start(TestApp::new(None, None));
            }
        });

        let (session_tx, session_rx) = oneshot::channel();
        let first_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        let _first_conn = connect_test_client(
            server_addr,
            &first_client_params,
            TestApp::new(Some(session_tx), None),
        )
        .await
        .unwrap();

        let session = time::timeout(Duration::from_secs(5), session_rx)
            .await
            .unwrap()
            .unwrap()
            .expect("client session should be available after handshake");

        let mut second_client_params = ConnectionParams::new_client(
            test_quic_settings(),
            None,
            Hooks::default(),
        );
        second_client_params.session = Some(session);
        second_client_params.zero_rtt_streams = vec![
            ZeroRttStream {
                data: b"first".to_vec(),
                fin: true,
            },
            ZeroRttStream {
                data: b"second".to_vec(),
                fin: true,
            },
        ];

        let error = match connect_test_client(
            server_addr,
            &second_client_params,
            TestApp::new(None, None),
        )
        .await
        {
            Ok(_) => panic!("0-RTT stream count validation should fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("0-RTT STREAM count 2"));
        assert!(time::timeout(Duration::from_millis(200), second_accept_rx)
            .await
            .is_err());

        server_task.abort();
    }

    #[cfg(all(target_os = "linux", not(feature = "fuzzing")))]
    #[rstest::rstest]
    #[case::ipv4("0.0.0.0:0", "127.0.0.1:0")]
    #[case::ipv6("[::]:0", "[::1]:0")]
    #[case::ipv4_mapped("[::]:0", "127.0.0.1:0")]
    #[tokio::test]
    async fn test_gro_survives_full_cmsg_set_after_drops(
        #[case] bind_addr: &str, #[case] sender_addr: &str,
    ) {
        use crate::socket::SocketCapabilitiesBuilder;
        use nix::sys::socket::bind;
        use nix::sys::socket::setsockopt;
        use nix::sys::socket::socket;
        use nix::sys::socket::sockopt;
        use nix::sys::socket::AddressFamily;
        use nix::sys::socket::SockFlag;
        use nix::sys::socket::SockType;
        use nix::sys::socket::SockaddrStorage;
        use std::os::fd::AsRawFd;

        const SEGMENT_SIZE: u16 = 1200;

        let bind_addr: SocketAddr = bind_addr.parse().unwrap();
        let family = if bind_addr.is_ipv6() {
            AddressFamily::Inet6
        } else {
            AddressFamily::Inet
        };
        let receiver = socket(
            family,
            SockType::Datagram,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )
        .unwrap();
        if bind_addr.is_ipv6() {
            setsockopt(&receiver, sockopt::Ipv6V6Only, &false).unwrap();
        }
        bind(receiver.as_raw_fd(), &SockaddrStorage::from(bind_addr)).unwrap();
        let receiver =
            UdpSocket::from_std(std::net::UdpSocket::from(receiver)).unwrap();
        setsockopt(&receiver, sockopt::RcvBuf, &8192).unwrap();
        setsockopt(&receiver, sockopt::ReceiveTimestampns, &true).unwrap();
        let mut capabilities = SocketCapabilitiesBuilder::new(&receiver);
        match capabilities.gro().and_then(|_| capabilities.rcvmark()) {
            Ok(()) => (),
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!(
                    "skipping GRO test: UDP_GRO or SO_RCVMARK unsupported: {error}"
                );
                return;
            },
            Err(error) => panic!("failed to configure GRO test: {error}"),
        }
        capabilities.check_udp_drop().unwrap();
        capabilities.ipv4_pktinfo().unwrap();
        capabilities.ipv4_recvorigdstaddr().unwrap();
        if bind_addr.is_ipv6() {
            capabilities.ipv6_pktinfo().unwrap();
            capabilities.ipv6_recvorigdstaddr().unwrap();
        }
        let local_addr = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind(sender_addr).await.unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let destination = SocketAddr::new(sender_addr.ip(), local_addr.port());

        // Overflow and drain the queue so the GRO datagram has SO_RXQ_OVFL.
        let mut scratch = [0x41; SEGMENT_SIZE as usize];
        for _ in 0..128 {
            sender.send_to(&scratch, destination).await.unwrap();
        }
        receiver.readable().await.unwrap();
        loop {
            match receiver.try_recv_from(&mut scratch) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("failed to drain receive queue: {error}"),
            }
        }

        let config = Config::new(
            &ConnectionParams::default(),
            SocketCapabilities::default(),
        )
        .unwrap();
        let (mut router, _accept_stream) = InboundPacketRouter::new(
            config,
            Arc::new(NoopDatagramSender),
            receiver,
            local_addr,
            NoopInitialHandler,
            DefaultMetrics,
        );

        setsockopt(&sender, sockopt::UdpGsoSegment, &i32::from(SEGMENT_SIZE))
            .unwrap();
        let payload = [0x42; 3 * SEGMENT_SIZE as usize];
        sender.send_to(&payload, destination).await.unwrap();

        let packet = time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| router.poll_recv_and_rx_time(cx)),
        )
        .await
        .expect("timed out receiving the GRO datagram")
        .unwrap();

        assert_eq!(packet.buf, payload);
        assert_eq!(packet.gro, Some(i32::from(SEGMENT_SIZE)));
        assert!(router.udp_drop_count > 0, "receive queue did not overflow");
        assert!(packet.rx_time.is_some());
        assert_eq!(packet.so_mark_data, Some(0u32.to_ne_bytes()));
        let dst_addr = packet.dst_addr_override.unwrap();
        assert_eq!(dst_addr.ip().to_canonical(), destination.ip());
        assert_eq!(dst_addr.port(), destination.port());
    }

    /// A connected router receives a batch with `recvmsg_x` and hands out
    /// each datagram on its own, and an unconnected one doesn't batch.
    #[cfg(apple_fast)]
    #[tokio::test]
    async fn router_receives_datagrams_with_recvmsg_x() {
        use std::os::fd::AsRawFd;

        /// `SO_NUMRCVPKT` from the SDK's `sys/socket.h`, missing from `libc`.
        const SO_NUMRCVPKT: libc::c_int = 0x1112;

        fn router(
            socket: UdpSocket,
        ) -> InboundPacketRouter<
            UdpSocket,
            Arc<UdpSocket>,
            DefaultMetrics,
            NoopInitialHandler,
        > {
            let capabilities =
                SocketCapabilities::apply_all_and_get_compatibility(&socket);
            let socket = Arc::new(socket);
            let local_addr = socket.local_addr().expect("local addr");
            let config = Config::new(&ConnectionParams::default(), capabilities)
                .expect("config");

            InboundPacketRouter::new(
                config,
                Arc::clone(&socket),
                socket,
                local_addr,
                NoopInitialHandler,
                DefaultMetrics,
            )
            .0
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let peer_addr = peer.local_addr().expect("local addr");
        let connected = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        connected.connect(peer_addr).await.expect("connect");
        let fd = connected.as_raw_fd();
        let mut connected = router(connected);
        let unconnected = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        assert!(connected.batch_receiver.is_some());
        assert!(router(unconnected).batch_receiver.is_none());

        let dgrams: Vec<Vec<u8>> = [1200, 1200, 1200, 800, 1200, 1200, 1300]
            .iter()
            .enumerate()
            .map(|(i, &len)| vec![i as u8; len])
            .collect();
        for dgram in &dgrams {
            peer.send_to(dgram, connected.local_addr)
                .await
                .expect("send");
        }

        // Queue every datagram so one `recvmsg_x` call receives them all.
        let queued = || {
            let mut count: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&count) as libc::socklen_t;
            // SAFETY: `count` and `len` describe a live `c_int`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    SO_NUMRCVPKT,
                    std::ptr::from_mut(&mut count).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "SO_NUMRCVPKT: {}", io::Error::last_os_error());
            count as usize
        };
        time::timeout(Duration::from_secs(5), async {
            while queued() < dgrams.len() {
                time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("timed out waiting for datagrams to queue");

        for expected in &dgrams {
            let packet = time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| connected.poll_recv_and_rx_time(cx)),
            )
            .await
            .expect("timed out receiving")
            .expect("recv");
            assert_eq!(&packet.buf, expected);
            assert_eq!(packet.src_addr, peer_addr);
            assert_eq!(packet.gro, None);
        }
    }
}
