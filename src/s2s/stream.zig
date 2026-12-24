//! # S2S Stream FSM — jabber:server stream state machine
//!
//! Models server-to-server XMPP stream negotiation per RFC 6120 Section 5+8.
//! S2S streams differ from C2S:
//!
//! - Namespace: `jabber:server` (not `jabber:client`)
//! - No resource binding — auth is per-domain
//! - Two roles: **initiating** (outbound) and **receiving** (inbound)
//! - Auth methods: SASL EXTERNAL (with DANE) or XEP-0220 Dialback
//!
//! ## Initiating (outbound) lifecycle
//!
//! ```
//! connect → stream_open → tls_negotiation → stream_reset →
//! features_auth → (EXTERNAL or dialback) → established
//! ```
//!
//! ## Receiving (inbound) lifecycle
//!
//! ```
//! accept → stream_open → tls_negotiation → stream_reset →
//! await_auth → (verify EXTERNAL/DANE or dialback) → established
//! ```

const std = @import("std");
const xml = @import("xml");

/// S2S stream role — determines which side we're on.
pub const Role = enum {
    /// We initiated the connection (outbound).
    initiating,
    /// We received the connection (inbound listener).
    receiving,
};

/// S2S stream state.
pub const S2sStreamState = enum {
    /// Waiting for initial <stream:stream>.
    awaiting_stream_open,
    /// Stream opened, advertising features (TLS required).
    features_tls,
    /// STARTTLS negotiated, TLS handshake in progress.
    starttls_pending,
    /// TLS established, expecting stream restart.
    awaiting_stream_open_tls,
    /// Post-TLS stream opened, advertising auth features.
    features_auth,
    /// SASL EXTERNAL or dialback negotiation in progress.
    authenticating,
    /// Authenticated, stream is established — stanzas can flow.
    established,
    /// Stream is closing.
    closing,
    /// Closed or errored.
    closed,
};

/// Actions the S2S stream FSM tells the daemon to perform.
pub const S2sStreamAction = union(enum) {
    /// Send our stream open response.
    send_stream_open: StreamOpenParams,
    /// Send stream features (TLS or auth).
    send_features: S2sFeatureSet,
    /// Send STARTTLS <proceed/>.
    send_tls_proceed,
    /// Start TLS handshake on the socket.
    start_tls,
    /// Request STARTTLS from remote (initiating role).
    send_starttls,
    /// Begin SASL EXTERNAL auth (initiating role after DANE verified).
    send_sasl_external,
    /// Send SASL success (receiving role, EXTERNAL verified).
    send_sasl_success,
    /// Send SASL failure.
    send_sasl_failure: []const u8,
    /// Begin dialback protocol.
    begin_dialback,
    /// Send a stream error and close.
    send_error: StreamError,
    /// S2S stream is ready for stanza delivery.
    stream_established,
    /// Close the stream.
    close,
    /// No action needed.
    none,
};

pub const StreamOpenParams = struct {
    from: []const u8,
    to: []const u8,
    id: []const u8,
};

pub const StreamError = enum {
    host_unknown,
    invalid_from,
    improper_addressing,
    not_authorized,
    invalid_namespace,
    not_well_formed,
    policy_violation,
    internal_server_error,
    unsupported_version,

    pub fn toString(self: StreamError) []const u8 {
        return switch (self) {
            .host_unknown => "host-unknown",
            .invalid_from => "invalid-from",
            .improper_addressing => "improper-addressing",
            .not_authorized => "not-authorized",
            .invalid_namespace => "invalid-namespace",
            .not_well_formed => "not-well-formed",
            .policy_violation => "policy-violation",
            .internal_server_error => "internal-server-error",
            .unsupported_version => "unsupported-version",
        };
    }
};

/// Resource limits are policy violations; malformed XML is not-well-formed.
pub fn streamErrorForXmlError(err: anyerror) StreamError {
    return if (xml.isResourceLimit(err)) .policy_violation else .not_well_formed;
}

test "S2S: an over-long token maps to policy-violation, not not-well-formed" {
    try std.testing.expectEqual(StreamError.policy_violation, streamErrorForXmlError(error.TokenTooLong));
    try std.testing.expectEqual(StreamError.not_well_formed, streamErrorForXmlError(error.MismatchedCloseTag));
    try std.testing.expectEqual(StreamError.not_well_formed, streamErrorForXmlError(error.InvalidName));
}

test "S2S: nesting and namespace ceilings map to policy-violation" {
    try std.testing.expectEqual(StreamError.policy_violation, streamErrorForXmlError(error.TooDeep));
    try std.testing.expectEqual(StreamError.policy_violation, streamErrorForXmlError(error.TooManyNsBindings));
}

pub const S2sFeatureSet = struct {
    starttls_required: bool = false,
    sasl_external: bool = false,
    dialback: bool = false,
};

/// S2S XMPP stream state machine.
pub const S2sStream = struct {
    role: Role,
    state: S2sStreamState = .awaiting_stream_open,
    local_domain: []const u8,
    /// Remote domain — COPIED on assignment: the incoming slice lives in the
    /// reader arena and dies at every reader.reset() (stream restart after
    /// TLS/SASL). The restart reply's to= reads this buffer (T221).
    remote_domain_buf: [256]u8 = undefined,
    remote_domain_len: u16 = 0,
    stream_id: []const u8 = "",

    /// Whether DANE verification succeeded on the TLS connection.
    /// Determines if SASL EXTERNAL is offered/used.
    dane_verified: bool = false,

    /// Whether the peer is authenticated (EXTERNAL or dialback).
    authenticated: bool = false,

    /// Whether this daemon can upgrade an inbound stream to TLS. A receiving
    /// stream without a TLS context does not advertise STARTTLS and refuses
    /// the request; an initiating stream always has a client context.
    tls_available: bool = true,

    pub fn init(role: Role, local_domain: []const u8) S2sStream {
        return .{
            .role = role,
            .local_domain = local_domain,
        };
    }

    /// Handle an incoming <stream:stream> open.
    ///
    /// For **receiving**: respond with our stream open + features.
    /// For **initiating**: process the remote server's stream open.
    pub fn handleStreamOpen(self: *S2sStream, from: []const u8, _: []const u8, _: []const u8) S2sStreamAction {
        switch (self.state) {
            .awaiting_stream_open => {
                if (self.role == .receiving) {
                    // Inbound connection — remote tells us who they are
                    self.setRemoteDomain(from);
                    self.state = .features_tls;
                    return .{ .send_stream_open = .{
                        .from = self.local_domain,
                        .to = self.remoteDomain(),
                        .id = "s2s-placeholder-id",
                    } };
                } else {
                    // Outbound — we receive the remote's stream open reply
                    self.setRemoteDomain(from);
                    // Wait for features
                    return .none;
                }
            },
            .awaiting_stream_open_tls => {
                // Post-TLS or post-SASL stream restart
                if (self.role == .receiving) {
                    if (self.authenticated) {
                        // Post-SASL restart — stream is now fully established
                        self.state = .established;
                    } else {
                        self.state = .features_auth;
                    }
                    return .{ .send_stream_open = .{
                        .from = self.local_domain,
                        .to = self.remoteDomain(),
                        .id = "s2s-placeholder-id",
                    } };
                } else {
                    // Outbound — wait for features
                    if (self.authenticated) {
                        self.state = .established;
                    } else {
                        self.state = .features_auth;
                    }
                    return .none;
                }
            },
            else => return .{ .send_error = .not_well_formed },
        }
    }

    /// Get the feature set for the current state.
    pub fn getFeatures(self: *const S2sStream) ?S2sFeatureSet {
        return switch (self.state) {
            // No TLS context: the stream cannot be upgraded, so STARTTLS is
            // not advertised at all (RFC 7590 3.1 makes TLS mandatory for
            // federation; a server that cannot offer it must not claim it).
            .features_tls => if (self.tls_available) .{ .starttls_required = true } else .{},
            .features_auth => .{
                .sasl_external = self.dane_verified,
                .dialback = !self.dane_verified,
            },
            else => null,
        };
    }

    /// Handle STARTTLS request from peer (receiving role).
    pub fn handleStarttls(self: *S2sStream) S2sStreamAction {
        if (self.state != .features_tls) return .{ .send_error = .not_well_formed };
        // A request for an upgrade this daemon cannot perform ends the
        // stream instead of a <proceed/> the peer would stall on.
        if (!self.tls_available) return .{ .send_error = .policy_violation };
        self.state = .starttls_pending;
        return .send_tls_proceed;
    }

    /// Called after TLS handshake completes.
    pub fn tlsEstablished(self: *S2sStream) void {
        self.state = .awaiting_stream_open_tls;
    }

    /// Mark DANE verification result (call after TLS handshake + TLSA check).
    pub fn setDaneVerified(self: *S2sStream, verified: bool) void {
        self.dane_verified = verified;
    }

    /// True while the stream has not crossed the TLS boundary: no stream
    /// open yet, features offered with STARTTLS required, or the upgrade
    /// handshake pending. STARTTLS is advertised as required, so in these
    /// states the only legitimate element is the STARTTLS request itself;
    /// authentication, dialback and stanzas may not arrive plaintext.
    /// Reaching any later state is impossible without the upgrade: the
    /// transitions live in tlsEstablished (handshake completion) and in
    /// the auth completions that themselves require a post-TLS state.
    pub fn isPreTls(self: *const S2sStream) bool {
        return switch (self.state) {
            .awaiting_stream_open, .features_tls, .starttls_pending => true,
            else => false,
        };
    }

    /// Handle SASL EXTERNAL auth from peer (receiving role). The stream
    /// state moves only in completeSaslExternal, after the caller records
    /// the verified domain: an exchange that cannot be recorded must not
    /// leave the stream authenticated (C6).
    pub fn handleSaslExternal(self: *S2sStream) S2sStreamAction {
        if (self.state != .features_auth) return .{ .send_error = .not_well_formed };

        if (self.dane_verified) {
            return .send_sasl_success;
        } else {
            return .{ .send_sasl_failure = "not-authorized" };
        }
    }

    /// Record a completed SASL EXTERNAL: the stream is authenticated and
    /// awaits the peer's stream restart.
    pub fn completeSaslExternal(self: *S2sStream) void {
        self.authenticated = true;
        // After SASL success, remote will restart the stream
        self.state = .awaiting_stream_open_tls; // Reuse: expects stream restart
    }

    /// For initiating role: after features received, decide auth method.
    pub fn chooseAuthMethod(self: *S2sStream) S2sStreamAction {
        if (self.state != .features_auth) return .none;

        self.state = .authenticating;
        if (self.dane_verified) {
            return .send_sasl_external;
        } else {
            return .begin_dialback;
        }
    }

    /// Mark stream as authenticated (after successful EXTERNAL or dialback).
    pub fn setAuthenticated(self: *S2sStream) void {
        self.authenticated = true;
        self.state = .established;
    }

    /// Whether the stream is in established state (ready for stanzas).
    /// Get the remote domain (copied on assignment from the stream-open
    /// `from`; safe across reader resets).
    pub fn remoteDomain(self: *const S2sStream) []const u8 {
        return self.remote_domain_buf[0..self.remote_domain_len];
    }

    fn setRemoteDomain(self: *S2sStream, domain: []const u8) void {
        const n = @min(domain.len, self.remote_domain_buf.len);
        @memcpy(self.remote_domain_buf[0..n], domain[0..n]);
        self.remote_domain_len = @intCast(n);
    }

    pub fn isEstablished(self: *const S2sStream) bool {
        return self.state == .established;
    }

    /// Handle stream close.
    pub fn handleClose(self: *S2sStream) S2sStreamAction {
        self.state = .closed;
        return .close;
    }
};

// ============================================================================
// Tests
// ============================================================================

test "S2sStream: receiving role — full lifecycle" {
    var s = S2sStream.init(.receiving, "a.example");

    // Inbound stream open from remote
    const open_action = s.handleStreamOpen("b.example", "a.example", "1.0");
    switch (open_action) {
        .send_stream_open => |p| {
            try std.testing.expectEqualStrings("a.example", p.from);
            try std.testing.expectEqualStrings("b.example", p.to);
        },
        else => return error.UnexpectedAction,
    }
    try std.testing.expectEqual(S2sStreamState.features_tls, s.state);
    try std.testing.expectEqualStrings("b.example", s.remoteDomain());

    // Features should require TLS
    const features = s.getFeatures() orelse return error.NoFeatures;
    try std.testing.expect(features.starttls_required);

    // STARTTLS request
    const tls_action = s.handleStarttls();
    try std.testing.expectEqual(S2sStreamAction.send_tls_proceed, tls_action);

    // TLS established
    s.tlsEstablished();
    try std.testing.expectEqual(S2sStreamState.awaiting_stream_open_tls, s.state);

    // Stream restart after TLS — DANE verified
    s.setDaneVerified(true);
    const open2_action = s.handleStreamOpen("b.example", "a.example", "1.0");
    switch (open2_action) {
        .send_stream_open => {},
        else => return error.UnexpectedAction,
    }
    try std.testing.expectEqual(S2sStreamState.features_auth, s.state);

    // Auth features should offer EXTERNAL
    const auth_features = s.getFeatures() orelse return error.NoFeatures;
    try std.testing.expect(auth_features.sasl_external);
    try std.testing.expect(!auth_features.dialback);

    // SASL EXTERNAL auth: the action is decided first, and the stream
    // turns authenticated only once the caller records the verified
    // domain (completeSaslExternal).
    const auth_action = s.handleSaslExternal();
    try std.testing.expectEqual(S2sStreamAction.send_sasl_success, auth_action);
    try std.testing.expect(!s.authenticated);
    s.completeSaslExternal();
    try std.testing.expect(s.authenticated);
    try std.testing.expectEqual(S2sStreamState.awaiting_stream_open_tls, s.state);

    // Post-auth stream restart
    const open3_action = s.handleStreamOpen("b.example", "a.example", "1.0");
    switch (open3_action) {
        .send_stream_open => {},
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(s.isEstablished());
}

test "S2sStream: initiating role — DANE auth flow" {
    var s = S2sStream.init(.initiating, "a.example");

    // We receive remote's stream open reply
    const action = s.handleStreamOpen("b.example", "a.example", "1.0");
    try std.testing.expectEqual(S2sStreamAction.none, action);

    // Simulate receiving TLS feature (not modeled here — we just advance state)
    // After TLS, stream restarts
    s.state = .starttls_pending;
    s.tlsEstablished();
    s.setDaneVerified(true);

    const open2_action = s.handleStreamOpen("b.example", "a.example", "1.0");
    try std.testing.expectEqual(S2sStreamAction.none, open2_action);
    try std.testing.expectEqual(S2sStreamState.features_auth, s.state);

    // Choose auth method — should be EXTERNAL since DANE verified
    const auth_action = s.chooseAuthMethod();
    try std.testing.expectEqual(S2sStreamAction.send_sasl_external, auth_action);

    // Auth succeeds (remote sends <success/>)
    s.setAuthenticated();
    try std.testing.expect(s.isEstablished());
}

test "S2sStream: receiving role — no DANE, dialback offered" {
    var s = S2sStream.init(.receiving, "a.example");

    _ = s.handleStreamOpen("b.example", "a.example", "1.0");
    _ = s.handleStarttls();
    s.tlsEstablished();
    s.setDaneVerified(false);
    _ = s.handleStreamOpen("b.example", "a.example", "1.0");

    const auth_features = s.getFeatures() orelse return error.NoFeatures;
    try std.testing.expect(!auth_features.sasl_external);
    try std.testing.expect(auth_features.dialback);
}

test "S2sStream: SASL EXTERNAL fails without DANE" {
    var s = S2sStream.init(.receiving, "a.example");

    _ = s.handleStreamOpen("b.example", "a.example", "1.0");
    _ = s.handleStarttls();
    s.tlsEstablished();
    s.setDaneVerified(false);
    _ = s.handleStreamOpen("b.example", "a.example", "1.0");

    const auth_action = s.handleSaslExternal();
    switch (auth_action) {
        .send_sasl_failure => |reason| {
            try std.testing.expectEqualStrings("not-authorized", reason);
        },
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(!s.isEstablished());
}

test "S2sStream: close" {
    var s = S2sStream.init(.receiving, "a.example");
    _ = s.handleStreamOpen("b.example", "a.example", "1.0");
    const action = s.handleClose();
    try std.testing.expectEqual(S2sStreamAction.close, action);
    try std.testing.expectEqual(S2sStreamState.closed, s.state);
}

test "S2sStream: without a TLS context STARTTLS is not advertised and the request is refused" {
    var stream = S2sStream.init(.receiving, "a.example");
    stream.tls_available = false;
    _ = stream.handleStreamOpen("b.example", "a.example", "1.0");

    const features = stream.getFeatures() orelse return error.NoFeatures;
    try std.testing.expect(!features.starttls_required);

    switch (stream.handleStarttls()) {
        .send_error => |err| try std.testing.expectEqual(StreamError.policy_violation, err),
        else => return error.ExpectedStreamError,
    }
}

test "S2sStream: with a TLS context STARTTLS is advertised and proceeds" {
    var stream = S2sStream.init(.receiving, "a.example");
    _ = stream.handleStreamOpen("b.example", "a.example", "1.0");

    const features = stream.getFeatures() orelse return error.NoFeatures;
    try std.testing.expect(features.starttls_required);
    try std.testing.expect(stream.handleStarttls() == .send_tls_proceed);
}
