const std = @import("std");
const SecureVault = @import("runtime/vault.zig").SecureVault;
const SecureLogger = @import("runtime/shell.zig").SecureLogger;
const ProtocolHandler = @import("runtime/protocol.zig").ProtocolHandler;
const VsockServer = @import("runtime/vsock.zig").VsockServer;
const sealed_state = @import("runtime/sealed_state.zig");
const PolicyGate = @import("runtime/policy.zig").PolicyGate;
const Sha256 = std.crypto.hash.sha2.Sha256;

fn fmtHex(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const result = try allocator.alloc(u8, bytes.len * 2);
    const chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        result[i * 2]     = chars[b >> 4];
        result[i * 2 + 1] = chars[b & 0x0f];
    }
    return result;
}

/// Writes this session's compliance trace to `VAR_TRACE_DIR/<session_id>.bin`
/// for the retrospective SP1 proof pipeline (zk/host/src/prove.rs expects
/// exactly this bincode Vec<Packet> format as its --trace input). No-op if
/// VAR_TRACE_DIR isn't set. One vsock connection is one process is one
/// session here (main() accepts exactly once), so there's exactly one trace
/// to write per process lifetime — no per-connection scoping needed.
fn exportTraceToDisk(allocator: std.mem.Allocator, policy_gate: *PolicyGate, session_id: [16]u8) !void {
    const dir = std.posix.getenv("VAR_TRACE_DIR") orelse return;
    if (policy_gate.session == null) return; // unconstrained — nothing to prove
    const trace = try policy_gate.exportTrace(allocator);
    defer allocator.free(trace);
    const sid_hex = try fmtHex(allocator, &session_id);
    defer allocator.free(sid_hex);
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}.bin", .{ dir, sid_hex });
    defer allocator.free(path);
    const file = try std.fs.cwd().createFile(path, .{});
    defer file.close();
    try file.writeAll(trace);
    std.debug.print("[VAR] session trace written to {s} ({d} bytes)\n", .{ path, trace.len });
}

/// Line-based agent protocol (all messages newline-terminated):
///
///   Enclave → Agent   BUNDLE_HEADER:magic=VARB:version=01:session=<hex>:nonce=<hex>:QUOTE:...
///   Enclave → Agent   READY
///   Agent   → Enclave SECRET:<key>:<value>
///   Agent   → Enclave LOG:<message>
///   Agent   → Enclave EXEC:<cmd> [arg1] [arg2]…
///   Enclave → Agent   EXEC_RESULT:exit=<N>:stdout_b64=<b64>:stderr_b64=<b64>:stdout_hash=<hex>:stderr_hash=<hex>
///   Agent   → Enclave GET_EVIDENCE
///   Enclave → Agent   EVIDENCE:stream=<hex>:state=<hex>:sig=<...>
///   Agent   → Enclave HIBERNATE
///   Enclave → Agent   SEALED_STATE:<hex_blob>     (then enclave exits cleanly)
///   Agent   → Enclave RESUME:<hex_blob>           (sent as the VERY FIRST message to restore state)
///   Enclave → Agent   RESUMED:session=<hex>:seq=<n>
///
/// No-op signal handler: converts SIGTERM/SIGINT into EINTR on blocked syscalls
/// so that the read loop's `catch` branch fires, breaks the loop, and the
/// `defer vault.deinit()` runs — wiping secrets before the process exits.
fn handleShutdown(sig: c_int) callconv(.c) void {
    _ = sig;
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Install signal handlers before touching any secrets.  A no-op handler
    // causes SIGTERM/SIGINT to interrupt blocked syscalls (returning EINTR)
    // rather than terminating the process immediately, so the defers below
    // — including vault.deinit() which wipes all secrets — always run.
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = handleShutdown },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &sa, null);
    std.posix.sigaction(std.posix.SIG.INT, &sa, null);

    std.debug.print("[VAR] Initializing Verifiable Agent Runtime...\n", .{});

    // 1. Vault + attestation setup.
    var vault = SecureVault.init(allocator);
    defer vault.deinit();

    var protocol = try ProtocolHandler.init(allocator, &vault);
    defer protocol.deinit();

    // 2. Anchor the L1 hash chain to this session.  bootstrap_nonce was computed
    //    once in ProtocolHandler.init() — pass it directly so the logger and the
    //    bundle header always use the identical value.
    var logger = try SecureLogger.init(allocator, protocol.bootstrap_nonce, protocol.session_id, protocol.keypair);
    defer logger.deinit();

    // 2b. Load the real-time compliance gate for EXEC: if VAR_POLICY_PATH is
    //     set. Unconstrained (always allow) otherwise — see policy.zig.
    //     A policy file that fails to load aborts startup (fail closed)
    //     rather than silently running unconstrained.
    var policy_gate: PolicyGate = .{};
    defer policy_gate.deinit();
    if (std.posix.getenv("VAR_POLICY_PATH")) |policy_path| {
        const policy_file = try std.fs.openFileAbsolute(policy_path, .{});
        defer policy_file.close();
        const policy_bytes = try policy_file.readToEndAlloc(allocator, 1 << 20);
        defer {
            std.crypto.secureZero(u8, policy_bytes);
            allocator.free(policy_bytes);
        }
        policy_gate = try PolicyGate.load(policy_bytes);
        std.debug.print("[VAR] Policy loaded from {s}.\n", .{policy_path});
    }
    // Registered after `defer policy_gate.deinit()` so it runs first (Zig
    // defers are LIFO) — the trace must be exported while the session
    // handle is still alive. protocol.session_id is read when this fires,
    // not now, so it reflects a RESUME patch (step 4 below) if one happens.
    defer exportTraceToDisk(allocator, &policy_gate, protocol.session_id) catch |err| {
        std.debug.print("[VAR] trace export failed: {any}\n", .{err});
    };

    // 3. Listen for one incoming agent connection (vsock on Nitro, TCP in simulation).
    var server = try VsockServer.listen(5005);
    defer server.close();

    std.debug.print("[VAR] Waiting for agent connection...\n", .{});
    var conn = try server.accept();
    defer conn.close();
    std.debug.print("[VAR] Agent connected.\n", .{});

    // 4. Read the first message from the agent before sending the Bundle Header.
    //    If the agent sends RESUME:<hex>, we must restore the sealed state first
    //    so that the Bundle Header advertises the original session_id and
    //    bootstrap_nonce — enabling auditors to verify chain continuity across
    //    the hibernate boundary.  For all other first messages (including fresh
    //    sessions), we send the header immediately and re-inject the first line
    //    into the dispatch loop below.
    // 64 KiB accommodates RESUME blobs carrying a full vault of secrets.
    var line_buf: [65536]u8 = undefined;

    const first_line = conn.readLine(&line_buf) catch |err| {
        std.debug.print("[VAR] Read error on first message: {any}\n", .{err});
        return;
    };

    var pending_resumed_msg: ?[]u8 = null;
    defer if (pending_resumed_msg) |m| allocator.free(m);

    if (std.mem.startsWith(u8, first_line, "RESUME:")) {
        // ── Resume path ──────────────────────────────────────────────────────
        // Unseal the state blob, restore vault + logger, then patch the
        // ProtocolHandler so prepareHandshake() emits the ORIGINAL session_id
        // and bootstrap_nonce (keeping the chain continuous for auditors).
        // The signing keypair is NOT restored — a fresh keypair was already
        // generated by ProtocolHandler.init() and is bound into the new
        // attestation quote.  See sealed_state.zig module doc comment.
        const hex_blob = first_line[7..];
        if (hex_blob.len == 0 or hex_blob.len % 2 != 0) {
            std.debug.print("[VAR] RESUME: invalid hex blob length — aborting.\n", .{});
            return;
        }

        const blob = try allocator.alloc(u8, hex_blob.len / 2);
        defer allocator.free(blob);
        _ = try std.fmt.hexToBytes(blob, hex_blob);

        var captured = sealed_state.unseal(allocator, blob) catch |err| {
            std.debug.print("[VAR] RESUME: unseal failed: {any}\n", .{err});
            _ = try conn.send("RESUME_ERROR:unseal_failed\n");
            return;
        };
        defer captured.deinit();

        try sealed_state.restoreVault(&captured, &vault);
        try sealed_state.restoreLogger(&captured, &logger);

        // Patch protocol so the upcoming BUNDLE_HEADER carries the original
        // session identity rather than the freshly generated one.
        protocol.session_id = captured.session_id;
        protocol.bootstrap_nonce = captured.bootstrap_nonce;

        // Build the RESUMED confirmation before sending the header (we commit
        // to the restored session_id now to keep the message consistent).
        const sid_hex = try fmtHex(allocator, &captured.session_id);
        defer allocator.free(sid_hex);
        pending_resumed_msg = try std.fmt.allocPrint(
            allocator, "RESUMED:session={s}:seq={d}\n", .{ sid_hex, captured.sequence },
        );

        std.debug.print("[VAR] State restored. Session {s} resumed at seq {d}.\n", .{
            sid_hex, captured.sequence,
        });
    }

    // 5. Send Bundle Header — now using either fresh or restored session identity.
    const header = try protocol.prepareHandshake();
    defer allocator.free(header);
    _ = try conn.send(header);
    _ = try conn.send("\n");

    // 6. Signal ready.
    _ = try conn.send("READY\n");

    // 7. Send RESUMED confirmation (resume path only).
    if (pending_resumed_msg) |m| {
        _ = try conn.send(m);
    }

    // 8. Protocol dispatch loop.
    // For a resumed session the first_line was already consumed above.
    // For a fresh session it still needs dispatching — inject it as the first
    // iteration by setting pending_first_line.
    var pending_first_line: ?[]const u8 = if (pending_resumed_msg == null) first_line else null;

    while (true) {
        const line: []const u8 = if (pending_first_line) |fl| blk: {
            pending_first_line = null;
            break :blk fl;
        } else conn.readLine(&line_buf) catch |err| {
            std.debug.print("[VAR] Read error: {any}\n", .{err});
            break;
        };
        if (line.len == 0) break;

        if (std.mem.startsWith(u8, line, "SECRET:")) {
            try protocol.handleSecrets(line);
            std.debug.print("[VAR] Secret stored.\n", .{});
        } else if (std.mem.startsWith(u8, line, "LOG:")) {
            const msg = line[4..];
            try logger.logOutput(msg);
            std.debug.print("[VAR] Logged ({d} bytes): {s}\n", .{ msg.len, msg });
        } else if (std.mem.startsWith(u8, line, "EXEC:")) {
            // Split "EXEC:cmd arg1 arg2" by whitespace into argv.
            const cmd_line = line[5..];
            var argv_list = std.ArrayListUnmanaged([]const u8){};
            defer argv_list.deinit(allocator);
            var it = std.mem.splitScalar(u8, cmd_line, ' ');
            while (it.next()) |arg| {
                if (arg.len > 0) try argv_list.append(allocator, arg);
            }
            if (argv_list.items.len == 0) {
                try logger.logRejection(.malformed_input, cmd_line, "empty command");
                _ = try conn.send("EXEC_ERROR:empty_command\n");
                continue;
            }

            if (!policy_gate.check(.{ .packet_type = .vsock_exec, .function_name = cmd_line })) {
                try logger.logRejection(.policy_denied, cmd_line, "denied by compliance policy");
                _ = try conn.send("EXEC_ERROR:policy_denied\n");
                continue;
            }

            const result = logger.runAndLog(argv_list.items) catch |err| {
                std.debug.print("[VAR] EXEC failed: {any}\n", .{err});
                const reason = try std.fmt.allocPrint(allocator, "spawn failed: {s}", .{@errorName(err)});
                defer allocator.free(reason);
                try logger.logRejection(.internal_error, cmd_line, reason);
                _ = try conn.send("EXEC_ERROR:spawn_failed\n");
                continue;
            };
            defer result.deinit(allocator);

            const Encoder = std.base64.standard.Encoder;
            const b64_out = try allocator.alloc(u8, Encoder.calcSize(result.stdout.len));
            defer allocator.free(b64_out);
            _ = Encoder.encode(b64_out, result.stdout);

            const b64_err = try allocator.alloc(u8, Encoder.calcSize(result.stderr.len));
            defer allocator.free(b64_err);
            _ = Encoder.encode(b64_err, result.stderr);

            var stdout_hash: [32]u8 = undefined;
            Sha256.hash(result.stdout, &stdout_hash, .{});
            var stderr_hash: [32]u8 = undefined;
            Sha256.hash(result.stderr, &stderr_hash, .{});

            const response = try std.fmt.allocPrint(
                allocator,
                "EXEC_RESULT:exit={d}:stdout_b64={s}:stderr_b64={s}:stdout_hash={x}:stderr_hash={x}\n",
                .{ result.exit_code, b64_out, b64_err, stdout_hash, stderr_hash },
            );
            defer allocator.free(response);
            _ = try conn.send(response);
            std.debug.print("[VAR] EXEC done (exit={d}): {s}\n", .{ result.exit_code, cmd_line });

        } else if (std.mem.eql(u8, line, "GET_EVIDENCE")) {
            const evidence = try logger.getEvidenceBundle();
            defer allocator.free(evidence);
            _ = try conn.send(evidence);
            _ = try conn.send("\n");
            std.debug.print("[VAR] Evidence bundle sent.\n", .{});
            break;
        } else if (std.mem.eql(u8, line, "HIBERNATE")) {
            // Capture and seal all runtime state, send the opaque blob to the
            // agent/host for external storage, then exit cleanly.
            var captured = try sealed_state.capture(allocator, &vault, &logger);
            defer captured.deinit();

            const blob = try sealed_state.seal(allocator, &captured);
            defer allocator.free(blob);

            const hex_blob = try fmtHex(allocator, blob);
            defer allocator.free(hex_blob);

            const response = try std.fmt.allocPrint(allocator, "SEALED_STATE:{s}\n", .{hex_blob});
            defer allocator.free(response);

            _ = try conn.send(response);
            std.debug.print("[VAR] State sealed and sent ({d} bytes). Hibernating.\n", .{blob.len});
            break;
        } else {
            try logger.logRejection(.malformed_input, line, "unrecognized message");
            std.debug.print("[VAR] Unknown message (ignored): {s}\n", .{line});
        }
    }

    std.debug.print("[VAR] Session complete.\n", .{});
}
