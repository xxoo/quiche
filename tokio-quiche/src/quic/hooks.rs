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

use crate::quic::QuicheConnection;
use crate::settings::TlsCertificatePaths;
use boring::ssl::SslContextBuilder;
use quiche::ConnectionId;
use std::net::IpAddr;
use std::net::SocketAddr;

/// Whether an empty-token server Initial may produce a stateless Retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatelessRetryDecision {
    /// Continue constructing and sending the Retry packet.
    Allow,
    /// Silently drop the Initial before allocating Retry state.
    Drop,
}

/// Client information available while handling an Initial packet.
///
/// This information is intentionally limited to data that is available before
/// creating the server-side [`quiche::Connection`]. TLS and HTTP/3 information
/// such as SNI, ALPN, peer certificates, and request headers are not available
/// at this point.
pub struct ClientInitialInfo<'a> {
    /// The address that sent the Initial packet.
    pub peer_addr: SocketAddr,

    /// The local address that received the Initial packet.
    pub local_addr: SocketAddr,

    /// The QUIC version from the packet header.
    pub version: u32,

    /// The source connection ID from the packet header.
    pub scid: &'a ConnectionId<'a>,

    /// The destination connection ID from the packet header.
    pub dcid: &'a ConnectionId<'a>,

    /// Whether the Initial packet carried a non-empty token.
    pub token_present: bool,
}

/// A set of hooks executed at the level of a [quiche::Connection].
pub trait ConnectionHook {
    /// Called once on a freshly created client or server connection, before
    /// it processes the first flight or sends early data. The profile is
    /// None on clients and on servers using the default configuration.
    fn on_connection_created(
        &self, _conn: &mut QuicheConnection, _profile_index: Option<usize>,
    ) -> std::io::Result<()> {
        Ok(())
    }

    /// Constructs an optional [`SslContextBuilder`].
    ///
    /// This method allows full customization of quiche's SSL context, for
    /// example to specify async callbacks during the QUIC handshake. It is
    /// called once for the default profile during initial setup, with
    /// `profile_index` set to `None`, and once for each additional server
    /// config profile, with its zero-based index.
    ///
    /// Called whenever the hook is set in
    /// [`ConnectionParams`](crate::ConnectionParams). The certificate paths are
    /// `None` when the connection has no local certificate. Returning an error
    /// aborts configuration instead of falling back to the default TLS builder.
    fn create_custom_ssl_context_builder(
        &self, settings: Option<TlsCertificatePaths<'_>>,
        profile_index: Option<usize>,
    ) -> crate::QuicResult<Option<SslContextBuilder>>;

    /// Selects a server config profile for an Initial packet.
    ///
    /// Returning `None` selects the default server config profile.
    fn select_server_config_profile(
        &self, _info: &ClientInitialInfo<'_>,
    ) -> Option<usize> {
        None
    }

    /// Decides whether an empty-token Initial may produce a stateless Retry.
    ///
    /// This is called exactly once after version and server profile validation,
    /// and immediately before Retry connection ID and token construction. The
    /// source is canonicalized and the selected profile is frozen for this
    /// decision. Initials carrying a token never call this hook.
    fn stateless_retry_decision(
        &self, _profile_index: Option<usize>, _canonical_source: IpAddr,
    ) -> StatelessRetryDecision {
        StatelessRetryDecision::Allow
    }

    /// Current Retry identity for the selected profile. None uses standard
    /// opaque tokens. Called once per Initial; keep publication atomic and
    /// reject business admission until authoritative key state is available.
    fn retry_signing_identity(
        &self, _profile_index: Option<usize>,
    ) -> Option<std::sync::Arc<quiche::retry_protection::SigningIdentity>> {
        None
    }

    /// Whether a connection using this server config profile must keep the
    /// source IP from its accepted Initial packet.
    ///
    /// This is called once after profile selection and before the server-side
    /// connection is created. When enabled, later packets from another
    /// canonical IP are silently discarded before entering quiche; source
    /// port changes remain allowed.
    fn server_config_profile_requires_fixed_peer_ip(
        &self, _profile_index: Option<usize>,
    ) -> bool {
        false
    }

    /// Called when the QUIC connection reports a path-specific event.
    ///
    /// This runs synchronously on the connection's I/O worker and must not
    /// block. Applications that need asynchronous processing should copy the
    /// event into a non-blocking channel.
    fn on_path_event(
        &self, _qconn: &mut QuicheConnection, _event: &quiche::PathEvent,
    ) {
    }
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub(crate) fn peer_ip_matches(expected: Option<IpAddr>, actual: IpAddr) -> bool {
    expected.is_none_or(|expected| expected == canonical_ip(actual))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;

    #[test]
    fn fixed_peer_ip_matches_exact_and_ipv4_mapped_only() {
        let expected_v4 = Ipv4Addr::new(192, 0, 2, 1);
        let expected = IpAddr::V4(expected_v4);
        let mapped = IpAddr::V6(expected_v4.to_ipv6_mapped());

        assert!(peer_ip_matches(Some(expected), expected));
        assert!(peer_ip_matches(Some(expected), mapped));
        assert!(!peer_ip_matches(
            Some(expected),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
        ));
        assert!(peer_ip_matches(None, Ipv6Addr::LOCALHOST.into()));
    }
}
