//! Real-time compliance gate for VAR's `/compute` and `/exec` surfaces
//! (HTTP and vsock), backed by the Rust predicate-evaluation crate
//! (zk/lib, via the C ABI bridge in zk/ffi) so a live request is checked
//! with the exact same logic the SP1 circuit uses for the retrospective
//! proof. No predicate-evaluation logic is reimplemented here — this file
//! only marshals Zig values across the FFI boundary and manages handle
//! lifetimes.
const std = @import("std");

// Opaque handles owned by the Rust side (zk/ffi/src/lib.rs). Zig never
// dereferences their contents — only passes the pointers back.
const Policy = opaque {};
const Session = opaque {};

extern fn apex_policy_load(bytes: ?[*]const u8, len: usize) ?*Policy;
extern fn apex_policy_free(policy: ?*Policy) void;
extern fn apex_session_new(policy: ?*const Policy) ?*Session;
extern fn apex_session_free(session: ?*Session) void;
extern fn apex_last_error_message() ?[*:0]const u8;
extern fn apex_session_check(
    session: ?*Session,
    packet_type: u8,
    has_function_name: bool,
    function_name: ?[*]const u8,
    function_name_len: usize,
    has_amount: bool,
    amount: u64,
    has_endpoint: bool,
    endpoint: ?[*]const u8,
    endpoint_len: usize,
    has_status_code: bool,
    status_code: u16,
) i32;
extern fn apex_session_trace_len(session: ?*const Session) i64;
extern fn apex_session_export_trace(session: ?*const Session, buf: [*]u8, len: usize) i32;

/// Discriminates the surface an action came in on. Values are the
/// `packet_type` field a policy author matches on (see
/// zk/policy-cli's `field: "packet_type"` leaf) — deliberately small and
/// explicit rather than reusing an unrelated numbering.
pub const PacketType = enum(u8) {
    http_compute = 0x01,
    http_exec = 0x02,
    vsock_exec = 0x03,
};

pub const Packet = struct {
    packet_type: PacketType,
    function_name: ?[]const u8 = null,
    amount: ?u64 = null,
    endpoint: ?[]const u8 = null,
    status_code: ?u16 = null,
};

/// Real-time policy gate for one gateway session.
///
/// A `null` policy (no VAR_POLICY_PATH configured) means unconstrained:
/// `check()` always allows, so a gateway with no policy configured behaves
/// exactly as it did before this gate existed.
///
/// The gateway serves requests from a thread pool but the Rust `Session`
/// behind this handle is not internally synchronized, so every check for a
/// given session must be serialized — hence the mutex.
pub const PolicyGate = struct {
    policy: ?*Policy = null,
    session: ?*Session = null,
    mutex: std.Thread.Mutex = .{},

    pub const Error = error{ PolicyDecodeFailed, SessionCreateFailed };

    /// Loads and shape-validates `policy_bytes` (the output of
    /// `apex-policy compile`). Pass `null` to run unconstrained.
    pub fn load(policy_bytes: ?[]const u8) Error!PolicyGate {
        const bytes = policy_bytes orelse return .{};
        const policy = apex_policy_load(bytes.ptr, bytes.len) orelse {
            logFfiError("apex_policy_load");
            return Error.PolicyDecodeFailed;
        };
        const session = apex_session_new(policy) orelse {
            apex_policy_free(policy);
            logFfiError("apex_session_new");
            return Error.SessionCreateFailed;
        };
        return .{ .policy = policy, .session = session };
    }

    pub fn deinit(self: *PolicyGate) void {
        if (self.session) |s| apex_session_free(s);
        if (self.policy) |p| apex_policy_free(p);
        self.session = null;
        self.policy = null;
    }

    /// Returns a heap-allocated slice containing the bincode-serialized
    /// packet trace for this session (suitable for retrospective SP1 proving).
    /// The caller owns the returned slice and must free it.
    /// Returns an empty slice when no policy is loaded (unconstrained session).
    pub fn exportTrace(self: *PolicyGate, allocator: std.mem.Allocator) ![]u8 {
        const session = self.session orelse return allocator.dupe(u8, &[_]u8{});

        self.mutex.lock();
        defer self.mutex.unlock();

        const byte_len = apex_session_trace_len(session);
        if (byte_len < 0) {
            logFfiError("apex_session_trace_len");
            return error.TraceExportFailed;
        }
        const buf = try allocator.alloc(u8, @intCast(byte_len));
        errdefer allocator.free(buf);
        if (apex_session_export_trace(session, buf.ptr, buf.len) != 0) {
            logFfiError("apex_session_export_trace");
            return error.TraceExportFailed;
        }
        return buf;
    }

    /// Writes this session's compliance trace to `VAR_TRACE_DIR/<session_id>.bin`
    /// for the retrospective SP1 proof pipeline (zk/host/src/prove.rs expects
    /// exactly this bincode Vec<Packet> format as its --trace input). No-op if
    /// VAR_TRACE_DIR isn't set, or if no policy is loaded (nothing to prove).
    ///
    /// What "session" means here depends on the caller: for the vsock
    /// runtime (src/main.zig) one process accepts exactly one connection, so
    /// this is one agent's full task. For the HTTP gateway (src/http_main.zig)
    /// the gate is process-wide across every connection the gateway ever
    /// serves — by design, not oversight: HTTP has no per-caller identity
    /// (one shared VAR_API_TOKEN), so the aggregate this trace proves is
    /// "this gateway process, across its whole lifetime," not "this caller."
    pub fn exportTraceToDisk(self: *PolicyGate, allocator: std.mem.Allocator, session_id: [16]u8) !void {
        const dir = std.posix.getenv("VAR_TRACE_DIR") orelse return;
        if (self.session == null) return; // unconstrained — nothing to prove
        const trace = try self.exportTrace(allocator);
        defer allocator.free(trace);
        const hex = std.fmt.bytesToHex(session_id, .lower);
        const path = try std.fmt.allocPrint(allocator, "{s}/{s}.bin", .{ dir, &hex });
        defer allocator.free(path);
        const file = try std.fs.cwd().createFile(path, .{});
        defer file.close();
        try file.writeAll(trace);
        std.debug.print("[VAR] session trace written to {s} ({d} bytes)\n", .{ path, trace.len });
    }

    /// True if `packet` is allowed — both as a standalone action and
    /// against every session-level aggregate constraint accumulated so far.
    /// Always true when no policy is loaded.
    ///
    /// Fails closed: any FFI-reported internal error (an evaluator panic,
    /// an exhausted session packet cap) is treated as a denial, never as
    /// "allow" or "unknown".
    pub fn check(self: *PolicyGate, packet: Packet) bool {
        const session = self.session orelse return true;

        self.mutex.lock();
        defer self.mutex.unlock();

        const result = apex_session_check(
            session,
            @intFromEnum(packet.packet_type),
            packet.function_name != null,
            if (packet.function_name) |n| n.ptr else null,
            if (packet.function_name) |n| n.len else 0,
            packet.amount != null,
            packet.amount orelse 0,
            packet.endpoint != null,
            if (packet.endpoint) |e| e.ptr else null,
            if (packet.endpoint) |e| e.len else 0,
            packet.status_code != null,
            packet.status_code orelse 0,
        );
        if (result != 1) {
            if (result == -1) logFfiError("apex_session_check");
            return false;
        }
        return true;
    }
};

fn logFfiError(where: []const u8) void {
    const msg_ptr = apex_last_error_message() orelse {
        std.log.err("[policy] {s} failed (no error message available)", .{where});
        return;
    };
    std.log.err("[policy] {s} failed: {s}", .{ where, msg_ptr });
}

// Hand-encoded wire bytes for Leaf { field: Amount(0x03), op: Lte(0x04),
// value: Scalar(U64(1000)) } — tag=0x01, field=0x03, op=0x04, then an
// 8-byte big-endian u64. Mirrors apex-predicate-lib's types.rs encoding;
// cross-checked against zk/ffi's own Rust-side tests of the same shape.
const test_policy_amount_lte_1000 = [_]u8{
    0x01, 0x03, 0x04,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8,
};

test "PolicyGate: allows under threshold, denies over" {
    var gate = try PolicyGate.load(&test_policy_amount_lte_1000);
    defer gate.deinit();
    try std.testing.expect(gate.check(.{ .packet_type = .http_compute, .amount = 500 }));
    try std.testing.expect(!gate.check(.{ .packet_type = .http_compute, .amount = 5000 }));
}

test "PolicyGate: unconstrained (no policy loaded) always allows" {
    var gate = try PolicyGate.load(null);
    defer gate.deinit();
    try std.testing.expect(gate.check(.{ .packet_type = .http_exec, .amount = 999_999_999 }));
}

test "PolicyGate: garbage bytes fail to load" {
    const bad = [_]u8{ 0xFF, 0xFF };
    try std.testing.expectError(PolicyGate.Error.PolicyDecodeFailed, PolicyGate.load(&bad));
}

test "PolicyGate: function_name and endpoint marshal correctly" {
    var gate = try PolicyGate.load(&test_policy_amount_lte_1000);
    defer gate.deinit();
    try std.testing.expect(gate.check(.{
        .packet_type = .http_exec,
        .function_name = "rm -rf /tmp/x",
        .endpoint = "/exec",
        .amount = 1,
    }));
}
