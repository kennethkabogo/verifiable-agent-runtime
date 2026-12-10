const std = @import("std");
const VerifiableTerminal = @import("vt.zig").VerifiableTerminal;
const exec = @import("exec.zig");
const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const argon2 = std.crypto.pwhash.argon2;

// ── TEMPORAL_PROOF constants (§5.7) ───────────────────────────────────────────
const TEMPORAL_PROOF_M: u32 = 131072; // 128 MiB — benchmarked on Nitro; floor is 65536
const TEMPORAL_PROOF_T: u32 = 3;     // iterations — RFC 9106 interactive floor
const TEMPORAL_PROOF_P: u32 = 1;     // parallelism fixed at 1 (sequential property)

// Fixed 16-byte protocol salt distinguishes TEMPORAL_PROOF Argon2id invocations
// from all other uses of Argon2id in the runtime.
const TEMPORAL_PROOF_SALT: [16]u8 = .{
    'A', 'P', 'E', 'X', '_', 'S', 'W', 'F', 'v', '1', 0, 0, 0, 0, 0, 0,
};

/// Returned by SecureLogger.emitTemporalProof. Caller must free `line`.
pub const TemporalProofResult = struct {
    /// Full wire-format packet line. Caller must free.
    line: []u8,
    /// SHA-256 of `line` — stored as TemporalProofHash in the sealed payload (§10.2).
    hash: [32]u8,
};

/// Compact record of one evidence emission, stored for range queries.
/// skill_ids is a comma-separated owned string ("foo,bar" or "" when empty).
pub const EvidenceRecord = struct {
    seq: u64,
    prev_stream: [32]u8,
    stream: [32]u8,
    state: [32]u8,
    sig: [64]u8,
    skill_ids: []u8,

    pub fn deinit(self: EvidenceRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.skill_ids);
    }
};

/// Structured record of the most recent subprocess execution.
/// Stored in SecureLogger and emitted in the evidence bundle so verifiers
/// can bind a specific command invocation to the L1 hash chain without
/// needing to replay the raw PTY stream.
pub const ExecRecord = struct {
    /// Human-readable joined command line (e.g. "ls -la /tmp").  Owned by
    /// the SecureLogger allocator; freed when replaced or on deinit.
    cmd: []u8,
    /// SHA-256 of the raw stdout bytes.  The same bytes were folded into the
    /// L1 chain via logOutput, so a verifier can confirm the chain commitment.
    stdout_hash: [32]u8,
    /// SHA-256 of the raw stderr bytes (not in the L1 chain — stderr is
    /// recorded for auditability but does not affect the stream hash).
    stderr_hash: [32]u8,
    exit_code: u8,
    /// Value of SecureLogger.sequence at the time runAndLog was called.
    seq: u64,

    pub fn deinit(self: ExecRecord, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.cmd);
        allocator.free(self.cmd);
    }
};

/// Reason category for a RejectionRecord.
pub const RejectionKind = enum(u8) {
    auth_failed = 0,
    malformed_input = 1,
    /// Action passed validation but failed before completing (spawn failure,
    /// compute.run error, a log append that itself failed) — distinct from
    /// malformed_input because the caller's request was well-formed.
    internal_error = 2,
    /// Well-formed, authenticated action that the real-time predicate gate
    /// (src/runtime/policy.zig, backed by zk/ffi) refused to execute.
    policy_denied = 3,
};

/// Structured record of an action that was attempted but never executed.
/// Exists because every current handler (compute/exec/log, HTTP and vsock)
/// returns an error to the caller on rejection without writing anything to
/// the evidence chain — a verifier replaying the bundle cannot distinguish
/// "nothing was attempted" from "something was attempted and blocked".
/// logRejection() closes that gap by folding a domain-separated commitment
/// into the L1 chain and keeping a full record, so the two can never drift
/// apart (same atomicity argument as runAndLog's exec-record append).
pub const RejectionRecord = struct {
    kind: RejectionKind,
    /// What was being attempted: fn_name, joined argv, or the raw /log body.
    /// Owned by the SecureLogger allocator; freed on deinit.
    target: []u8,
    /// Human-readable detail (e.g. "missing fn", "unauthorized").
    reason: []u8,
    /// Value of SecureLogger.sequence at the time logRejection was called.
    seq: u64,

    pub fn deinit(self: RejectionRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.target);
        allocator.free(self.reason);
    }
};

/// SecureLogger handles the PTY master logic and provides a verifiable hash chain
/// of both the terminal stream and the reconstructed terminal state.
pub const SecureLogger = struct {
    allocator: std.mem.Allocator,
    /// Current L1 stream hash — H_stream[n] (spec §2.1).
    stream_hash: [32]u8,
    /// L1 hash captured at the previous evidence emission — H_stream[n-1].
    /// Used as PrevL1Hash in each signed packet so auditors can detect gaps
    /// (spec §3, §4 continuity check).  Initialized to the bootstrap nonce
    /// so the very first packet has a well-defined predecessor.
    prev_stream_hash: [32]u8,
    vt: VerifiableTerminal,
    mutex: std.Thread.Mutex = .{},
    /// Monotonically increasing counter incremented on every evidence emission.
    /// Included in the signed message so each bundle is unique even when the
    /// stream state has not changed, and a verifier can detect skipped packets.
    sequence: u64,
    /// Ephemeral Ed25519 keypair used to sign each evidence bundle.
    /// The corresponding public key is bound in the session's attestation quote.
    keypair: Ed25519.KeyPair,
    /// Session identifier included in every signature so a verifier can bind the
    /// signature to a specific session without trusting the gateway.
    session_id: [16]u8,
    /// Bootstrap nonce that anchors the L1 chain to the session attestation.
    /// Stored here so that sealed_state.capture() can persist it alongside the
    /// rest of the logger state and restore it on resume.
    bootstrap_nonce: [32]u8,
    /// 0-based index of the current segment (original = 0, first resume = 1, …).
    /// Not a security verification input — ordering is established by seq and
    /// the L1 hash chain.  Persisted in the sealed payload so verifiers and
    /// audit tooling can label segments without counting resume boundaries.
    segment_index: u32 = 0,
    /// SHA-256(policy_bytes) when a compliance policy governed this session;
    /// 0x00×32 (zero-filled) when none.  Committed into BundleHash (v2.10+,
    /// §7.1) so the seal proves which specific policy passed, not just that
    /// some policy passed.  Set once via setPolicyHash() before sealBundle().
    policy_hash: [32]u8 = [_]u8{0} ** 32,
    /// Ordered log of every subprocess execution this session.
    /// Each runAndLog call appends one entry; nothing is ever removed.
    /// Verifiers iterate the full list to confirm that no command was hidden
    /// by a later benign one (the "cover-up" attack against last_exec-only designs).
    executions: std.ArrayListUnmanaged(ExecRecord) = .{},
    /// Raw Ed25519 signatures from every evidence packet, in emission order.
    /// Used to compute TerminalDigest = SHA-256(sig[0] ‖ sig[1] ‖ … ‖ sig[N-1])
    /// for the Bundle Seal and Settlement Block.
    sig_log: std.ArrayListUnmanaged([64]u8) = .{},
    /// Skill IDs observed via noteSkillId() between evidence emissions.
    /// Drained and cleared by getEvidenceBundle*/getEvidenceBundleJson.
    /// Each entry is a heap-allocated copy owned by this list.
    pending_skill_ids: std.ArrayListUnmanaged([]u8) = .{},
    /// One entry per evidence emission, in seq order.
    /// Used to serve GET /evidence?from=&to= range queries without
    /// replaying the full bundle.
    evidence_log: std.ArrayListUnmanaged(EvidenceRecord) = .{},
    /// Ordered log of every rejected action this session (auth failures,
    /// malformed input, and — once step 3 of the enforcement plan lands —
    /// policy denials). Same no-removal invariant as `executions`.
    rejections: std.ArrayListUnmanaged(RejectionRecord) = .{},
    /// Signaled (broadcast) after each successful evidence emission.
    /// GET /evidence/stream clients wait on this to receive live packets.
    stream_cond: std.Thread.Condition = .{},

    /// init anchors the hash chain to the session.  The caller passes the
    /// pre-computed bootstrap_nonce (SHA-256(attestation_doc || session_id))
    /// from ProtocolHandler so the value is never computed more than once.
    ///
    ///   H_stream[0] = bootstrap_nonce   (spec §1.2)
    pub fn init(
        allocator: std.mem.Allocator,
        bootstrap_nonce: [32]u8,
        session_id: [16]u8,
        keypair: Ed25519.KeyPair,
    ) !SecureLogger {
        return SecureLogger{
            .allocator = allocator,
            .stream_hash = bootstrap_nonce,
            .prev_stream_hash = bootstrap_nonce,
            .bootstrap_nonce = bootstrap_nonce,
            .vt = try VerifiableTerminal.init(allocator, 80, 24),
            .sequence = 0,
            .keypair = keypair,
            .session_id = session_id,
        };
    }

    pub fn deinit(self: *SecureLogger) void {
        self.vt.deinit();
        for (self.executions.items) |rec| rec.deinit(self.allocator);
        self.executions.deinit(self.allocator);
        self.sig_log.deinit(self.allocator);
        for (self.pending_skill_ids.items) |s| self.allocator.free(s);
        self.pending_skill_ids.deinit(self.allocator);
        for (self.evidence_log.items) |rec| rec.deinit(self.allocator);
        self.evidence_log.deinit(self.allocator);
        for (self.rejections.items) |rec| rec.deinit(self.allocator);
        self.rejections.deinit(self.allocator);
    }

    /// Records a skill ID for inclusion in the next evidence packet.
    /// Deduplicates: if the ID is already pending, this is a no-op.
    /// Safe to call from any thread — acquires the mutex internally.
    pub fn noteSkillId(self: *SecureLogger, skill_id: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.pending_skill_ids.items) |existing| {
            if (std.mem.eql(u8, existing, skill_id)) return;
        }
        const copy = try self.allocator.dupe(u8, skill_id);
        errdefer self.allocator.free(copy);
        try self.pending_skill_ids.append(self.allocator, copy);
    }

    fn hex(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
        var result = try allocator.alloc(u8, bytes.len * 2);
        const chars = "0123456789abcdef";
        for (bytes, 0..) |b, i| {
            result[i * 2] = chars[b >> 4];
            result[i * 2 + 1] = chars[b & 0x0f];
        }
        return result;
    }

    /// Appends a new output chunk and advances the hash chain (spec §2.1):
    ///   H_stream[n] = SHA-256(H_stream[n-1] || data_chunk[n])
    pub fn logOutput(self: *SecureLogger, data: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.logOutputLocked(data);
    }

    /// Same as logOutput but assumes the caller already holds self.mutex.
    /// Used by runAndLog to fold stdout into the chain and append the exec
    /// record in a single atomic critical section (see runAndLog comment).
    fn logOutputLocked(self: *SecureLogger, data: []const u8) void {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(&self.stream_hash);
        hasher.update(data);
        hasher.final(&self.stream_hash);
        self.vt.processInput(data);
    }

    /// Runs a subprocess, folds its stdout into the L1 chain and VT parser,
    /// and records structured execution metadata in the executions log for
    /// inclusion in the next evidence bundle.
    ///
    /// stdout bytes are committed to the L1 chain identically to logOutput,
    /// so a verifier can confirm that each exec record's stdout_hash is
    /// consistent with the delta between consecutive L1 hashes (spec §2.3.4).
    ///
    /// stderr is captured and hashed but NOT folded into the L1 chain — it is
    /// diagnostic output that does not affect the verifiable stream.
    ///
    /// The stdout fold and exec record append happen under a single mutex
    /// acquisition so no concurrent getEvidenceBundleJson call can observe a
    /// bundle where the L1 hash has advanced without a corresponding exec record.
    ///
    /// Returns the raw ExecResult; caller must call `deinit` on it.
    pub fn runAndLog(self: *SecureLogger, argv: []const []const u8) !exec.ExecResult {
        // Run the subprocess outside the mutex — it may take a while.
        const result = try exec.run(self.allocator, argv);

        // Compute content hashes and build the cmd string before taking the
        // lock — these are pure computation / allocation with no shared state.
        var stdout_hash: [32]u8 = undefined;
        Sha256.hash(result.stdout, &stdout_hash, .{});
        var stderr_hash: [32]u8 = undefined;
        Sha256.hash(result.stderr, &stderr_hash, .{});
        const cmd_str = try std.mem.join(self.allocator, " ", argv);
        errdefer self.allocator.free(cmd_str);

        // Single lock acquisition: fold stdout into the L1 chain AND append
        // the exec record atomically so the two are always visible together.
        self.mutex.lock();
        defer self.mutex.unlock();

        if (result.stdout.len > 0) {
            self.logOutputLocked(result.stdout);
        }

        try self.executions.append(self.allocator, ExecRecord{
            .cmd = cmd_str,
            .stdout_hash = stdout_hash,
            .stderr_hash = stderr_hash,
            .exit_code = result.exit_code,
            .seq = self.sequence,
        });

        return result;
    }

    /// Log an exec result produced externally (e.g. by the exec-worker process).
    /// Equivalent to the logging half of runAndLog; the caller already has the
    /// ExecResult and just needs it folded into the L1 chain + executions list.
    pub fn logExecResult(
        self:   *SecureLogger,
        argv:   []const []const u8,
        result: *const exec.ExecResult,
    ) !void {
        var stdout_hash: [32]u8 = undefined;
        Sha256.hash(result.stdout, &stdout_hash, .{});
        var stderr_hash: [32]u8 = undefined;
        Sha256.hash(result.stderr, &stderr_hash, .{});
        const cmd_str = try std.mem.join(self.allocator, " ", argv);
        errdefer self.allocator.free(cmd_str);

        self.mutex.lock();
        defer self.mutex.unlock();

        if (result.stdout.len > 0) self.logOutputLocked(result.stdout);

        try self.executions.append(self.allocator, ExecRecord{
            .cmd        = cmd_str,
            .stdout_hash = stdout_hash,
            .stderr_hash = stderr_hash,
            .exit_code  = result.exit_code,
            .seq        = self.sequence,
        });
    }

    /// Canonical, length-prefixed encoding of a rejection folded into the L1
    /// chain. Must be unambiguous regardless of target/reason content — a
    /// naive "kind:target:reason" join would let a colon inside target or
    /// reason change the parse (the same canonical-serialization hazard
    /// documented in docs/draft-swap-p-attack.md). Layout:
    ///   "RJCT" (4) ‖ kind (1) ‖ u32-LE target.len ‖ target
    ///   ‖ u32-LE reason.len ‖ reason ‖ u64-LE seq
    fn buildRejectionFold(
        allocator: std.mem.Allocator,
        kind: RejectionKind,
        target: []const u8,
        reason: []const u8,
        seq: u64,
    ) ![]u8 {
        const buf = try allocator.alloc(u8, 4 + 1 + 4 + target.len + 4 + reason.len + 8);
        errdefer allocator.free(buf);
        var pos: usize = 0;
        @memcpy(buf[pos..][0..4], "RJCT");
        pos += 4;
        buf[pos] = @intFromEnum(kind);
        pos += 1;
        std.mem.writeInt(u32, buf[pos..][0..4], @intCast(target.len), .little);
        pos += 4;
        @memcpy(buf[pos..][0..target.len], target);
        pos += target.len;
        std.mem.writeInt(u32, buf[pos..][0..4], @intCast(reason.len), .little);
        pos += 4;
        @memcpy(buf[pos..][0..reason.len], reason);
        pos += reason.len;
        std.mem.writeInt(u64, buf[pos..][0..8], seq, .little);
        pos += 8;
        std.debug.assert(pos == buf.len);
        return buf;
    }

    /// Folds a rejected action into the L1 chain and records it, so a
    /// blocked attempt is just as visible to a verifier as an executed one.
    /// Does NOT touch the VT parser (self.vt.processInput) — a rejection is
    /// not terminal output, it's a chain-level annotation, not a stream byte.
    ///
    /// Call this at the point a handler decides to reject, before the error
    /// response is sent to the caller — not instead of that response, in
    /// addition to it. The two are independent: the caller still gets its
    /// 400/401/500; the chain gets a durable, tamper-evident record of why.
    pub fn logRejection(
        self: *SecureLogger,
        kind: RejectionKind,
        target: []const u8,
        reason: []const u8,
    ) !void {
        const target_owned = try self.allocator.dupe(u8, target);
        errdefer self.allocator.free(target_owned);
        const reason_owned = try self.allocator.dupe(u8, reason);
        errdefer self.allocator.free(reason_owned);

        self.mutex.lock();
        defer self.mutex.unlock();

        // Single lock acquisition: fold the commitment into the L1 chain AND
        // append the rejection record atomically, so the two are always
        // visible together (same reasoning as runAndLog above).
        const folded = try buildRejectionFold(self.allocator, kind, target, reason, self.sequence);
        defer self.allocator.free(folded);

        var hasher = Sha256.init(.{});
        hasher.update(&self.stream_hash);
        hasher.update(folded);
        hasher.final(&self.stream_hash);

        try self.rejections.append(self.allocator, RejectionRecord{
            .kind = kind,
            .target = target_owned,
            .reason = reason_owned,
            .seq = self.sequence,
        });
    }

    /// Signs an evidence snapshot following spec §3.1.
    ///
    /// Message layout (161 bytes):
    ///   Magic        (4)   "APXE" = 0x41 0x50 0x58 0x45
    ///   FormatVer    (1)   0x01
    ///   Sequence     (8)   u64, little-endian
    ///   PrevL1Hash   (32)  H_stream at the previous evidence emission
    ///   L1Hash       (32)  H_stream at this emission
    ///   L2Hash       (32)  terminal state digest
    ///   PayloadLen   (4)   u32 LE; 0 in snapshot mode (no discrete payload bytes)
    ///   SHA-256(Pay) (32)  SHA-256("") in snapshot mode
    ///   SessionID    (16)  snapshot-mode extension — binds the sig to this session
    ///
    /// The HTTP gateway uses snapshot mode: there are no discrete payload bytes
    /// per evidence packet (the full PTY stream is captured in the L1 chain).
    /// PayloadLen is therefore 0 and SHA-256(Payload) is SHA-256("").
    fn signEvidence(
        self: *SecureLogger,
        prev_stream_hash: [32]u8,
        stream_hash: [32]u8,
        state_hash: [32]u8,
        sequence: u64,
    ) !Ed25519.Signature {
        // SHA-256("") — used as SHA-256(Payload) in snapshot mode.
        const empty_payload_hash = comptime blk: {
            @setEvalBranchQuota(10000);
            var h: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash("", &h, .{});
            break :blk h;
        };

        var msg: [161]u8 = undefined;
        var pos: usize = 0;

        // Magic "APXE"
        @memcpy(msg[pos..][0..4], &[_]u8{ 0x41, 0x50, 0x58, 0x45 });
        pos += 4;
        // FormatVer
        msg[pos] = 0x01;
        pos += 1;
        // Sequence (u64 LE)
        std.mem.writeInt(u64, msg[pos..][0..8], sequence, .little);
        pos += 8;
        // PrevL1Hash
        @memcpy(msg[pos..][0..32], &prev_stream_hash);
        pos += 32;
        // L1Hash
        @memcpy(msg[pos..][0..32], &stream_hash);
        pos += 32;
        // L2Hash
        @memcpy(msg[pos..][0..32], &state_hash);
        pos += 32;
        // PayloadLen = 0 (snapshot mode, u32 LE)
        std.mem.writeInt(u32, msg[pos..][0..4], 0, .little);
        pos += 4;
        // SHA-256(Payload) = SHA-256("") (snapshot mode)
        @memcpy(msg[pos..][0..32], &empty_payload_hash);
        pos += 32;
        // SessionID (snapshot-mode extension)
        @memcpy(msg[pos..][0..16], &self.session_id);
        pos += 16;

        std.debug.assert(pos == 161);
        return self.keypair.sign(&msg, null);
    }

    /// Generates a signed bundle of the stream hash and the current terminal state.
    /// Returns an allocated string in the vsock line-protocol format.
    pub fn getEvidenceBundle(self: *SecureLogger) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        // Use next_seq as a local so sequence is only committed after the full
        // bundle is successfully constructed.  If any allocation below fails,
        // self.sequence and self.prev_stream_hash remain unchanged and the
        // caller can retry without creating a gap in the continuity chain.
        const next_seq = try std.math.add(u64, self.sequence, 1);
        const prev_hash = self.prev_stream_hash;
        const state_digest = self.vt.digestState();
        const sig = try self.signEvidence(prev_hash, self.stream_hash, state_digest, next_seq);
        const sig_bytes = sig.toBytes();

        const prev_h = try hex(self.allocator, &prev_hash);
        defer self.allocator.free(prev_h);
        const stream_h = try hex(self.allocator, &self.stream_hash);
        defer self.allocator.free(stream_h);
        const state_h = try hex(self.allocator, &state_digest);
        defer self.allocator.free(state_h);
        const sig_h = try hex(self.allocator, &sig_bytes);
        defer self.allocator.free(sig_h);

        // Build the optional :skill_ids=foo,bar suffix (empty when no skills active).
        var skill_buf = std.ArrayListUnmanaged(u8){};
        defer skill_buf.deinit(self.allocator);
        if (self.pending_skill_ids.items.len > 0) {
            try skill_buf.appendSlice(self.allocator, ":skill_ids=");
            for (self.pending_skill_ids.items, 0..) |id, i| {
                if (i > 0) try skill_buf.append(self.allocator, ',');
                try skill_buf.appendSlice(self.allocator, id);
            }
        }

        const result = try std.fmt.allocPrint(self.allocator,
            "EVIDENCE:prev_stream={s}:stream={s}:state={s}:sig={s}:seq={d}{s}",
            .{ prev_h, stream_h, state_h, sig_h, next_seq, skill_buf.items },
        );

        // Build skill_ids CSV for evidence_log (comma-separated, "" when empty).
        var sids_csv = std.ArrayListUnmanaged(u8){};
        defer sids_csv.deinit(self.allocator);
        for (self.pending_skill_ids.items, 0..) |id, i| {
            if (i > 0) try sids_csv.append(self.allocator, ',');
            try sids_csv.appendSlice(self.allocator, id);
        }
        const sids_owned = try sids_csv.toOwnedSlice(self.allocator);

        // Record evidence entry before sig_log so OOM in either is recoverable.
        self.evidence_log.append(self.allocator, EvidenceRecord{
            .seq = next_seq,
            .prev_stream = prev_hash,
            .stream = self.stream_hash,
            .state = state_digest,
            .sig = sig_bytes,
            .skill_ids = sids_owned,
        }) catch |err| {
            self.allocator.free(sids_owned);
            return err;
        };
        errdefer {
            const popped = self.evidence_log.pop() orelse unreachable;
            self.allocator.free(popped.skill_ids);
        }

        // Record signature before committing — if this fails (OOM) neither
        // sequence nor sig_log will have advanced and the caller can retry.
        try self.sig_log.append(self.allocator, sig_bytes);

        // Commit state only after the bundle is fully built.
        self.sequence = next_seq;
        self.prev_stream_hash = self.stream_hash;
        for (self.pending_skill_ids.items) |s| self.allocator.free(s);
        self.pending_skill_ids.clearRetainingCapacity();
        self.stream_cond.broadcast();

        return result;
    }

    /// Returns the evidence bundle as a JSON object for the HTTP gateway.
    /// Caller must free the returned slice using `allocator`.
    pub fn getEvidenceBundleJson(self: *SecureLogger, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        // Same commit-last ordering as getEvidenceBundle: build the complete
        // JSON string before touching any persistent state so that an OOM
        // error leaves the continuity chain intact for a subsequent call.
        const next_seq = try std.math.add(u64, self.sequence, 1);
        const prev_hash = self.prev_stream_hash;
        const state_digest = self.vt.digestState();
        const sig = try self.signEvidence(prev_hash, self.stream_hash, state_digest, next_seq);
        const sig_bytes = sig.toBytes();

        const prev_h = try hex(allocator, &prev_hash);
        defer allocator.free(prev_h);
        const stream_h = try hex(allocator, &self.stream_hash);
        defer allocator.free(stream_h);
        const state_h = try hex(allocator, &state_digest);
        defer allocator.free(state_h);
        const sig_h = try hex(allocator, &sig_bytes);
        defer allocator.free(sig_h);

        // Build the executions JSON array.
        // Each entry: {"cmd":"...","stdout_hash":"...","stderr_hash":"...","exit_code":N,"seq":N}
        var execs_buf = std.ArrayListUnmanaged(u8){};
        defer execs_buf.deinit(allocator);
        try execs_buf.append(allocator, '[');
        for (self.executions.items, 0..) |rec, i| {
            if (i > 0) try execs_buf.append(allocator, ',');
            const sh = try hex(allocator, &rec.stdout_hash);
            defer allocator.free(sh);
            const eh = try hex(allocator, &rec.stderr_hash);
            defer allocator.free(eh);
            // JSON-escape the cmd string per RFC 8259.
            // Must handle all control characters (0x00-0x1F, 0x7F), not just
            // `"` and `\` — an unescaped newline or tab produces invalid JSON
            // that downstream parsers will reject or silently misparse.
            var escaped = std.ArrayListUnmanaged(u8){};
            defer escaped.deinit(allocator);
            for (rec.cmd) |ch| {
                switch (ch) {
                    '"'  => try escaped.appendSlice(allocator, "\\\""),
                    '\\' => try escaped.appendSlice(allocator, "\\\\"),
                    0x08 => try escaped.appendSlice(allocator, "\\b"),
                    0x09 => try escaped.appendSlice(allocator, "\\t"),
                    0x0A => try escaped.appendSlice(allocator, "\\n"),
                    0x0C => try escaped.appendSlice(allocator, "\\f"),
                    0x0D => try escaped.appendSlice(allocator, "\\r"),
                    0x00...0x07, 0x0B, 0x0E...0x1F, 0x7F => {
                        var tmp: [6]u8 = undefined;
                        const enc = std.fmt.bufPrint(&tmp, "\\u{x:0>4}", .{ch}) catch unreachable;
                        try escaped.appendSlice(allocator, enc);
                    },
                    else => try escaped.append(allocator, ch),
                }
            }
            const entry = try std.fmt.allocPrint(
                allocator,
                "{{\"cmd\":\"{s}\",\"stdout_hash\":\"{s}\",\"stderr_hash\":\"{s}\",\"exit_code\":{d},\"seq\":{d}}}",
                .{ escaped.items, sh, eh, rec.exit_code, rec.seq },
            );
            defer allocator.free(entry);
            try execs_buf.appendSlice(allocator, entry);
        }
        try execs_buf.append(allocator, ']');

        // Build skill_ids JSON array (always present; empty array when no skills active).
        var skill_ids_buf = std.ArrayListUnmanaged(u8){};
        defer skill_ids_buf.deinit(allocator);
        try skill_ids_buf.append(allocator, '[');
        for (self.pending_skill_ids.items, 0..) |id, i| {
            if (i > 0) try skill_ids_buf.append(allocator, ',');
            try skill_ids_buf.append(allocator, '"');
            for (id) |ch| {
                switch (ch) {
                    '"'  => try skill_ids_buf.appendSlice(allocator, "\\\""),
                    '\\' => try skill_ids_buf.appendSlice(allocator, "\\\\"),
                    else => try skill_ids_buf.append(allocator, ch),
                }
            }
            try skill_ids_buf.append(allocator, '"');
        }
        try skill_ids_buf.append(allocator, ']');

        const result = try std.fmt.allocPrint(allocator,
            \\{{"prev_stream":"{s}","stream":"{s}","state":"{s}","sig":"{s}","sequence":{d},"skill_ids":{s},"executions":{s}}}
        , .{ prev_h, stream_h, state_h, sig_h, next_seq, skill_ids_buf.items, execs_buf.items });

        // Build skill_ids CSV for evidence_log (comma-separated, "" when empty).
        var sids_csv = std.ArrayListUnmanaged(u8){};
        defer sids_csv.deinit(self.allocator);
        for (self.pending_skill_ids.items, 0..) |id, i| {
            if (i > 0) try sids_csv.append(self.allocator, ',');
            try sids_csv.appendSlice(self.allocator, id);
        }
        const sids_owned = try sids_csv.toOwnedSlice(self.allocator);

        self.evidence_log.append(self.allocator, EvidenceRecord{
            .seq = next_seq,
            .prev_stream = prev_hash,
            .stream = self.stream_hash,
            .state = state_digest,
            .sig = sig_bytes,
            .skill_ids = sids_owned,
        }) catch |err| {
            self.allocator.free(sids_owned);
            return err;
        };
        errdefer {
            const popped = self.evidence_log.pop() orelse unreachable;
            self.allocator.free(popped.skill_ids);
        }

        // Record signature before committing — if this fails (OOM) neither
        // sequence nor sig_log will have advanced and the caller can retry.
        try self.sig_log.append(self.allocator, sig_bytes);

        // Commit state only after the bundle is fully built.
        self.sequence = next_seq;
        self.prev_stream_hash = self.stream_hash;
        for (self.pending_skill_ids.items) |s| self.allocator.free(s);
        self.pending_skill_ids.clearRetainingCapacity();
        self.stream_cond.broadcast();

        return result;
    }

    /// Returns a JSON object containing all evidence records with seq in [from_seq, to_seq].
    /// Response: {"from":N,"to":N,"count":K,"packets":[{prev_stream,stream,state,sig,sequence,skill_ids},...]}
    /// Out-of-range queries return an empty packets array; no 400 is raised for unknown seq values.
    pub fn getEvidenceRange(
        self: *SecureLogger,
        allocator: std.mem.Allocator,
        from_seq: u64,
        to_seq: u64,
    ) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var buf = std.ArrayListUnmanaged(u8){};
        defer buf.deinit(allocator);

        const header = try std.fmt.allocPrint(allocator,
            "{{\"from\":{d},\"to\":{d},\"count\":",
            .{ from_seq, to_seq },
        );
        defer allocator.free(header);
        try buf.appendSlice(allocator, header);

        // Reserve space for count — we don't know it yet; fill in after building packets.
        // Instead: build packets first into a separate buffer, then assemble.
        var pkts_buf = std.ArrayListUnmanaged(u8){};
        defer pkts_buf.deinit(allocator);
        try pkts_buf.append(allocator, '[');

        var count: usize = 0;
        for (self.evidence_log.items) |rec| {
            if (rec.seq < from_seq or rec.seq > to_seq) continue;

            if (count > 0) try pkts_buf.append(allocator, ',');
            count += 1;

            const prev_h = try hex(allocator, &rec.prev_stream);
            defer allocator.free(prev_h);
            const stream_h = try hex(allocator, &rec.stream);
            defer allocator.free(stream_h);
            const state_h = try hex(allocator, &rec.state);
            defer allocator.free(state_h);
            const sig_h = try hex(allocator, &rec.sig);
            defer allocator.free(sig_h);

            // Convert comma-separated skill_ids to a JSON array.
            var sids_json = std.ArrayListUnmanaged(u8){};
            defer sids_json.deinit(allocator);
            try sids_json.append(allocator, '[');
            if (rec.skill_ids.len > 0) {
                var it = std.mem.splitScalar(u8, rec.skill_ids, ',');
                var first_sid = true;
                while (it.next()) |sid| {
                    if (!first_sid) try sids_json.append(allocator, ',');
                    first_sid = false;
                    try sids_json.append(allocator, '"');
                    try sids_json.appendSlice(allocator, sid);
                    try sids_json.append(allocator, '"');
                }
            }
            try sids_json.append(allocator, ']');

            const pkt = try std.fmt.allocPrint(allocator,
                "{{\"prev_stream\":\"{s}\",\"stream\":\"{s}\",\"state\":\"{s}\",\"sig\":\"{s}\",\"sequence\":{d},\"skill_ids\":{s}}}",
                .{ prev_h, stream_h, state_h, sig_h, rec.seq, sids_json.items },
            );
            defer allocator.free(pkt);
            try pkts_buf.appendSlice(allocator, pkt);
        }
        try pkts_buf.append(allocator, ']');

        const count_and_rest = try std.fmt.allocPrint(allocator,
            "{d},\"packets\":{s}}}",
            .{ count, pkts_buf.items },
        );
        defer allocator.free(count_and_rest);

        try buf.appendSlice(allocator, count_and_rest);
        return buf.toOwnedSlice(allocator);
    }

    /// Serializes one EvidenceRecord into a JSON packet string.
    /// Caller owns the returned slice.  Must be called without holding the mutex
    /// (or with a copy of the record) since it allocates.
    fn formatEvidencePacket(allocator: std.mem.Allocator, rec: EvidenceRecord) ![]u8 {
        const prev_h = try hex(allocator, &rec.prev_stream);
        defer allocator.free(prev_h);
        const stream_h = try hex(allocator, &rec.stream);
        defer allocator.free(stream_h);
        const state_h = try hex(allocator, &rec.state);
        defer allocator.free(state_h);
        const sig_h = try hex(allocator, &rec.sig);
        defer allocator.free(sig_h);

        var sids_json = std.ArrayListUnmanaged(u8){};
        defer sids_json.deinit(allocator);
        try sids_json.append(allocator, '[');
        if (rec.skill_ids.len > 0) {
            var it = std.mem.splitScalar(u8, rec.skill_ids, ',');
            var first = true;
            while (it.next()) |sid| {
                if (!first) try sids_json.append(allocator, ',');
                first = false;
                try sids_json.append(allocator, '"');
                try sids_json.appendSlice(allocator, sid);
                try sids_json.append(allocator, '"');
            }
        }
        try sids_json.append(allocator, ']');

        return std.fmt.allocPrint(allocator,
            "{{\"prev_stream\":\"{s}\",\"stream\":\"{s}\",\"state\":\"{s}\",\"sig\":\"{s}\",\"sequence\":{d},\"skill_ids\":{s}}}",
            .{ prev_h, stream_h, state_h, sig_h, rec.seq, sids_json.items },
        );
    }

    /// Blocks until new evidence records are available since `cursor` (or until
    /// `timeout_ns` elapses), then serializes each new record as a JSON packet
    /// string and appends it to `out`.  Returns the updated cursor.  If no new
    /// records arrive before the timeout, returns `cursor` unchanged and leaves
    /// `out` unmodified.  Caller owns all strings appended to `out`.
    pub fn pollEvidenceSince(
        self: *SecureLogger,
        allocator: std.mem.Allocator,
        cursor: usize,
        timeout_ns: u64,
        out: *std.ArrayListUnmanaged([]u8),
    ) !usize {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (cursor >= self.evidence_log.items.len) {
            self.stream_cond.timedWait(&self.mutex, timeout_ns) catch {};
            if (cursor >= self.evidence_log.items.len) return cursor;
        }

        const new_cursor = self.evidence_log.items.len;
        for (self.evidence_log.items[cursor..new_cursor]) |rec| {
            const json = try formatEvidencePacket(allocator, rec);
            errdefer allocator.free(json);
            try out.append(allocator, json);
        }
        return new_cursor;
    }

    /// SHA-256(sig[0] ‖ sig[1] ‖ … ‖ sig[N-1]).
    /// Caller must hold self.mutex.
    fn computeTerminalDigestLocked(self: *const SecureLogger) [32]u8 {
        var hasher = Sha256.init(.{});
        for (self.sig_log.items) |sig| hasher.update(&sig);
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        return digest;
    }

    /// Signs a TEMPORAL_PROOF packet (§5.7).
    ///
    /// Signature scope (137 bytes):
    ///   Magic "APXP"  (4)
    ///   FormatVer     (1)   0x01
    ///   Sequence      (8)   u64 LE
    ///   PrevL1Hash    (32)
    ///   L1Hash        (32)
    ///   Proof         (32)  Argon2id output
    ///   M             (4)   u32 LE
    ///   T             (4)   u32 LE
    ///   P             (4)   u32 LE
    ///   SessionID     (16)
    fn signTemporalProof(
        self: *SecureLogger,
        prev_l1hash: [32]u8,
        l1hash: [32]u8,
        proof: [32]u8,
        sequence: u64,
    ) !Ed25519.Signature {
        var msg: [137]u8 = undefined;
        var pos: usize = 0;

        @memcpy(msg[pos..][0..4], &[_]u8{ 'A', 'P', 'X', 'P' });               pos += 4;
        msg[pos] = 0x01;                                                          pos += 1;
        std.mem.writeInt(u64, msg[pos..][0..8], sequence, .little);              pos += 8;
        @memcpy(msg[pos..][0..32], &prev_l1hash);                                pos += 32;
        @memcpy(msg[pos..][0..32], &l1hash);                                     pos += 32;
        @memcpy(msg[pos..][0..32], &proof);                                      pos += 32;
        std.mem.writeInt(u32, msg[pos..][0..4], TEMPORAL_PROOF_M, .little);     pos += 4;
        std.mem.writeInt(u32, msg[pos..][0..4], TEMPORAL_PROOF_T, .little);     pos += 4;
        std.mem.writeInt(u32, msg[pos..][0..4], TEMPORAL_PROOF_P, .little);     pos += 4;
        @memcpy(msg[pos..][0..16], &self.session_id);                            pos += 16;

        std.debug.assert(pos == 137);
        return self.keypair.sign(&msg, null);
    }

    /// Emits a TEMPORAL_PROOF packet (0x09) at the current chain position (§9.5).
    ///
    /// Must be called immediately before sealed_state.capture() — the sealed
    /// checkpoint must NOT precede the TEMPORAL_PROOF emission (§9.5 ordering).
    ///
    /// The Argon2id computation (~240 ms at floor params on c5.xlarge) runs
    /// outside the mutex so it does not block concurrent readers.  The chain
    /// commit (sequence increment, hash advance, sig_log append) happens under
    /// the mutex after the computation completes.
    ///
    /// Caller must free result.line.
    pub fn emitTemporalProof(self: *SecureLogger, allocator: std.mem.Allocator) !TemporalProofResult {
        // Snapshot chain state for Argon2id input under a brief lock.
        var last_l1hash: [32]u8 = undefined;
        var session_id_snap: [16]u8 = undefined;
        var next_seq: u64 = 0;
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            last_l1hash    = self.prev_stream_hash;
            session_id_snap = self.session_id;
            next_seq       = try std.math.add(u64, self.sequence, 1);
        }

        // Build Argon2id input: LastEvidenceL1Hash ‖ SessionID ‖ Sequence (u64 LE)
        var argon_input: [56]u8 = undefined;
        @memcpy(argon_input[0..32], &last_l1hash);
        @memcpy(argon_input[32..48], &session_id_snap);
        std.mem.writeInt(u64, argon_input[48..][0..8], next_seq, .little);
        defer std.crypto.secureZero(u8, &argon_input);

        // Run Argon2id outside the mutex.
        const params = argon2.Params{ .t = TEMPORAL_PROOF_T, .m = TEMPORAL_PROOF_M, .p = TEMPORAL_PROOF_P };
        var argon_output: [32]u8 = undefined;
        try argon2.kdf(allocator, &argon_output, &argon_input, &TEMPORAL_PROOF_SALT, params, .argon2id);
        defer std.crypto.secureZero(u8, &argon_output);

        // Commit the proof to the chain under the mutex.
        self.mutex.lock();
        defer self.mutex.unlock();

        // Guard against concurrent evidence emission between snapshot and commit.
        const committed_seq = try std.math.add(u64, self.sequence, 1);
        if (committed_seq != next_seq) return error.TemporalProofSequenceMismatch;

        const prev_hash = self.prev_stream_hash;

        // New L1Hash: SHA-256(current_stream_hash ‖ argon_output)
        var new_stream_hash: [32]u8 = undefined;
        var h = Sha256.init(.{});
        h.update(&self.stream_hash);
        h.update(&argon_output);
        h.final(&new_stream_hash);

        const sig      = try self.signTemporalProof(prev_hash, new_stream_hash, argon_output, committed_seq);
        const sig_bytes = sig.toBytes();

        const prev_h   = try hex(allocator, &prev_hash);       defer allocator.free(prev_h);
        const stream_h = try hex(allocator, &new_stream_hash); defer allocator.free(stream_h);
        const proof_h  = try hex(allocator, &argon_output);    defer allocator.free(proof_h);
        const sig_h    = try hex(allocator, &sig_bytes);       defer allocator.free(sig_h);

        const line = try std.fmt.allocPrint(allocator,
            "TEMPORAL_PROOF:prev_stream={s}:stream={s}:proof={s}:m={d}:t={d}:p={d}:sig={s}:seq={d}",
            .{ prev_h, stream_h, proof_h, TEMPORAL_PROOF_M, TEMPORAL_PROOF_T, TEMPORAL_PROOF_P, sig_h, committed_seq },
        );
        errdefer allocator.free(line);

        var tp_hash: [32]u8 = undefined;
        Sha256.hash(line, &tp_hash, .{});

        // Commit: sig_log, sequence, and both hash fields advance.
        try self.sig_log.append(self.allocator, sig_bytes);
        self.sequence         = committed_seq;
        self.prev_stream_hash = new_stream_hash;
        self.stream_hash      = new_stream_hash;
        self.stream_cond.broadcast();

        return TemporalProofResult{ .line = line, .hash = tp_hash };
    }

    /// Signs a SESSION_RESUME boundary marker (§9.3).
    ///
    /// Signature scope (93 bytes):
    ///   Magic "APXS"  (4)
    ///   FormatVer     (1)   0x01
    ///   Sequence      (8)   u64 LE
    ///   PrevL1Hash   (32)
    ///   L1Hash       (32)
    ///   SessionID    (16)
    fn signSessionResume(
        self: *SecureLogger,
        prev_l1hash: [32]u8,
        l1hash: [32]u8,
        sequence: u64,
    ) !Ed25519.Signature {
        var msg: [93]u8 = undefined;
        var pos: usize = 0;

        @memcpy(msg[pos..][0..4], &[_]u8{ 'A', 'P', 'X', 'S' });   pos += 4;
        msg[pos] = 0x01;                                              pos += 1;
        std.mem.writeInt(u64, msg[pos..][0..8], sequence, .little);  pos += 8;
        @memcpy(msg[pos..][0..32], &prev_l1hash);                    pos += 32;
        @memcpy(msg[pos..][0..32], &l1hash);                         pos += 32;
        @memcpy(msg[pos..][0..16], &self.session_id);                pos += 16;

        std.debug.assert(pos == 93);
        return self.keypair.sign(&msg, null);
    }

    /// Emits a SESSION_RESUME packet (0x07) as the first packet of a resumed
    /// segment (§9.3). Must be called immediately after restoreLogger() and
    /// before any other chain-advancing operation.
    ///
    /// Wire format:
    ///   SESSION_RESUME:prev_stream=<hex>:stream=<hex>:session=<hex>:seq=<N>:sig=<hex>
    ///
    /// Caller must free the returned slice.
    pub fn emitSessionResume(self: *SecureLogger, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        const next_seq = try std.math.add(u64, self.sequence, 1);
        const prev_hash = self.prev_stream_hash;
        const l1hash = self.stream_hash;

        const sig = try self.signSessionResume(prev_hash, l1hash, next_seq);
        const sig_bytes = sig.toBytes();

        const prev_h = try hex(allocator, &prev_hash);     defer allocator.free(prev_h);
        const l1h    = try hex(allocator, &l1hash);         defer allocator.free(l1h);
        const sid_h  = try hex(allocator, &self.session_id); defer allocator.free(sid_h);
        const sig_h  = try hex(allocator, &sig_bytes);     defer allocator.free(sig_h);

        const line = try std.fmt.allocPrint(allocator,
            "SESSION_RESUME:prev_stream={s}:stream={s}:session={s}:seq={d}:sig={s}",
            .{ prev_h, l1h, sid_h, next_seq, sig_h },
        );
        errdefer allocator.free(line);

        try self.sig_log.append(self.allocator, sig_bytes);
        self.sequence = next_seq;
        // prev_stream_hash tracks the last committed L1Hash; at resume time
        // stream_hash and prev_stream_hash are identical (both from TEMPORAL_PROOF),
        // so this assignment is a no-op but makes the invariant explicit.
        self.prev_stream_hash = l1hash;
        self.stream_cond.broadcast();

        return line;
    }

    /// Records the policy hash for inclusion in the Bundle Seal (v2.10+, §7.1).
    /// Must be called before sealBundle(). A zero-filled hash means no policy.
    /// Safe to call from any thread — acquires the mutex internally.
    pub fn setPolicyHash(self: *SecureLogger, ph: [32]u8) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.policy_hash = ph;
    }

    /// Emits a Bundle Seal line (spec §7, v2.10+).
    ///
    ///   BUNDLE_SEAL:magic=APXZ:terminal_digest=<hex>:policy_hash=<hex>:bundle_hash=<hex>:seal_sig=<hex>
    ///
    /// TerminalDigest = SHA-256(all packet signatures in order)
    /// BundleHash     = SHA-256("APXB" ‖ session_id ‖ bootstrap_nonce ‖ signing_pub ‖ TerminalDigest ‖ PolicyHash)
    /// SealSig        = Ed25519(session_keypair, BundleHash)
    pub fn sealBundle(self: *SecureLogger, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        const terminal_digest = self.computeTerminalDigestLocked();
        const signing_pub = self.keypair.public_key.toBytes();

        var bh_hasher = Sha256.init(.{});
        bh_hasher.update("APXB");
        bh_hasher.update(&self.session_id);
        bh_hasher.update(&self.bootstrap_nonce);
        bh_hasher.update(&signing_pub);
        bh_hasher.update(&terminal_digest);
        bh_hasher.update(&self.policy_hash);
        var bundle_hash: [32]u8 = undefined;
        bh_hasher.final(&bundle_hash);

        const seal_sig = try self.keypair.sign(&bundle_hash, null);
        const seal_sig_bytes = seal_sig.toBytes();

        const td_h = try hex(allocator, &terminal_digest);
        defer allocator.free(td_h);
        const ph_h = try hex(allocator, &self.policy_hash);
        defer allocator.free(ph_h);
        const bh_h = try hex(allocator, &bundle_hash);
        defer allocator.free(bh_h);
        const ss_h = try hex(allocator, &seal_sig_bytes);
        defer allocator.free(ss_h);

        return std.fmt.allocPrint(
            allocator,
            "BUNDLE_SEAL:magic=APXZ:terminal_digest={s}:policy_hash={s}:bundle_hash={s}:seal_sig={s}",
            .{ td_h, ph_h, bh_h, ss_h },
        );
    }

    /// Emits a Settlement Block line (spec §6).
    ///
    ///   SETTLEMENT:magic=APXT:escrow_id=<hex>:amount=<str>:currency=<str>:
    ///              recipient=<hex>:condition=01:terminal_digest=<hex>:sig=<hex>
    ///
    /// SettlementSig = Ed25519(session_keypair, EscrowID ‖ Amount[32] ‖ Currency[8] ‖ Recipient[64] ‖ TerminalDigest)
    pub fn settleBundle(
        self: *SecureLogger,
        allocator: std.mem.Allocator,
        params: SettlementParams,
    ) ![]u8 {
        if (params.amount.len > 31) return error.AmountTooLong;

        self.mutex.lock();
        defer self.mutex.unlock();

        const terminal_digest = self.computeTerminalDigestLocked();

        // Fixed-width amount field: zero-padded to 32 bytes (spec §6).
        var amount_field: [32]u8 = [_]u8{0} ** 32;
        @memcpy(amount_field[0..params.amount.len], params.amount);

        // Signature scope: EscrowID(16) ‖ Amount(32) ‖ Currency(8) ‖ Recipient(64) ‖ TerminalDigest(32) = 152 bytes
        var sig_msg: [152]u8 = undefined;
        @memcpy(sig_msg[0..16], &params.escrow_id);
        @memcpy(sig_msg[16..48], &amount_field);
        @memcpy(sig_msg[48..56], &params.currency);
        @memcpy(sig_msg[56..120], &params.recipient);
        @memcpy(sig_msg[120..152], &terminal_digest);

        const settlement_sig = try self.keypair.sign(&sig_msg, null);
        const settlement_sig_bytes = settlement_sig.toBytes();

        const currency_str = std.mem.trimRight(u8, &params.currency, " \x00");

        const eid_h = try hex(allocator, &params.escrow_id);
        defer allocator.free(eid_h);
        const rec_h = try hex(allocator, &params.recipient);
        defer allocator.free(rec_h);
        const td_h = try hex(allocator, &terminal_digest);
        defer allocator.free(td_h);
        const ss_h = try hex(allocator, &settlement_sig_bytes);
        defer allocator.free(ss_h);

        return std.fmt.allocPrint(
            allocator,
            "SETTLEMENT:magic=APXT:escrow_id={s}:amount={s}:currency={s}:recipient={s}:condition=01:terminal_digest={s}:sig={s}",
            .{ eid_h, params.amount, currency_str, rec_h, td_h, ss_h },
        );
    }
};

/// Parameters for a settlement authorisation (spec §6).
pub const SettlementParams = struct {
    /// UUID v4 identifying the escrow contract.
    escrow_id: [16]u8,
    /// Decimal amount string (e.g. "100.00"). Must be ≤ 31 bytes.
    amount: []const u8,
    /// ISO 4217 or "USDT", space-padded to 8 bytes.
    currency: [8]u8,
    /// Opaque recipient identifier, zero-padded to 64 bytes.
    recipient: [64]u8,
};

// ── Tests ──────────────────────────────────────────────────────────────────

test "executions: empty before any EXEC" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    try std.testing.expectEqual(@as(usize, 0), logger.executions.items.len);
}

test "executions: appends in order across multiple EXEC calls" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    // First command.
    const r1 = try logger.runAndLog(&.{ "/bin/echo", "first" });
    r1.deinit(allocator);

    // Second command.
    const r2 = try logger.runAndLog(&.{ "/bin/echo", "second" });
    r2.deinit(allocator);

    // Third command.
    const r3 = try logger.runAndLog(&.{ "/bin/sh", "-c", "exit 7" });
    r3.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 3), logger.executions.items.len);
    try std.testing.expectEqualStrings("/bin/echo first", logger.executions.items[0].cmd);
    try std.testing.expectEqualStrings("/bin/echo second", logger.executions.items[1].cmd);
    try std.testing.expectEqualStrings("/bin/sh -c exit 7", logger.executions.items[2].cmd);
    try std.testing.expectEqual(@as(u8, 7), logger.executions.items[2].exit_code);
}

test "executions: JSON bundle contains all records" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const r1 = try logger.runAndLog(&.{ "/bin/echo", "hello" });
    r1.deinit(allocator);
    const r2 = try logger.runAndLog(&.{ "/bin/echo", "world" });
    r2.deinit(allocator);

    const json = try logger.getEvidenceBundleJson(allocator);
    defer allocator.free(json);

    // Both commands must appear in the JSON.
    try std.testing.expect(std.mem.indexOf(u8, json, "/bin/echo hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "/bin/echo world") != null);
    // The array field must be present.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"executions\":[") != null);
}

test "sealBundle: terminal_digest is sha256 of accumulated packet signatures" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    // Emit two packets so sig_log has two entries.
    const e1 = try logger.getEvidenceBundle();
    allocator.free(e1);
    const e2 = try logger.getEvidenceBundle();
    allocator.free(e2);

    try std.testing.expectEqual(@as(usize, 2), logger.sig_log.items.len);

    // Recompute expected terminal digest independently.
    var hasher = Sha256.init(.{});
    for (logger.sig_log.items) |sig| hasher.update(&sig);
    var expected: [32]u8 = undefined;
    hasher.final(&expected);

    const seal = try logger.sealBundle(allocator);
    defer allocator.free(seal);

    // Extract the terminal_digest field from the emitted line.
    const td_prefix = "terminal_digest=";
    const td_start = (std.mem.indexOf(u8, seal, td_prefix) orelse
        return error.MissingTerminalDigest) + td_prefix.len;
    const td_end = std.mem.indexOfScalarPos(u8, seal, td_start, ':') orelse seal.len;
    const td_hex = seal[td_start..td_end];

    var actual: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&actual, td_hex);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
}

test "sealBundle: seal_sig verifies against bundle_hash with session public key" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundle();
    allocator.free(e1);

    const seal = try logger.sealBundle(allocator);
    defer allocator.free(seal);

    // Parse bundle_hash and seal_sig from the emitted line.
    const bh_prefix = "bundle_hash=";
    const bh_start = (std.mem.indexOf(u8, seal, bh_prefix) orelse
        return error.MissingBundleHash) + bh_prefix.len;
    const bh_end = std.mem.indexOfScalarPos(u8, seal, bh_start, ':') orelse seal.len;

    const ss_prefix = "seal_sig=";
    const ss_start = (std.mem.indexOf(u8, seal, ss_prefix) orelse
        return error.MissingSealSig) + ss_prefix.len;

    var bundle_hash: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bundle_hash, seal[bh_start..bh_end]);
    var sig_bytes: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig_bytes, seal[ss_start..]);

    const sig = Ed25519.Signature.fromBytes(sig_bytes);
    try sig.verify(&bundle_hash, kp.public_key);
}

test "sealBundle: policy_hash field present in output, zero-filled when none set" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundle();
    allocator.free(e1);

    const seal = try logger.sealBundle(allocator);
    defer allocator.free(seal);

    // policy_hash field must appear in the line.
    try std.testing.expect(std.mem.indexOf(u8, seal, "policy_hash=") != null);

    // When no policy was set the field must be 64 zeroes.
    const ph_prefix = "policy_hash=";
    const ph_start = (std.mem.indexOf(u8, seal, ph_prefix) orelse return error.MissingPolicyHash) + ph_prefix.len;
    const ph_end = std.mem.indexOfScalarPos(u8, seal, ph_start, ':') orelse seal.len;
    const ph_hex = seal[ph_start..ph_end];
    try std.testing.expectEqualStrings("0" ** 64, ph_hex);
}

test "sealBundle: bundle_hash preimage includes policy_hash" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    const bootstrap_nonce = [_]u8{0xAB} ** 32;
    const session_id = [_]u8{0xCD} ** 16;
    var logger = try SecureLogger.init(allocator, bootstrap_nonce, session_id, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundle();
    allocator.free(e1);

    const policy_hash = [_]u8{0x42} ** 32;
    logger.setPolicyHash(policy_hash);

    const seal = try logger.sealBundle(allocator);
    defer allocator.free(seal);

    // Extract bundle_hash from the line.
    const bh_prefix = "bundle_hash=";
    const bh_start = (std.mem.indexOf(u8, seal, bh_prefix) orelse return error.MissingBundleHash) + bh_prefix.len;
    const bh_end = std.mem.indexOfScalarPos(u8, seal, bh_start, ':') orelse seal.len;
    var actual_bh: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&actual_bh, seal[bh_start..bh_end]);

    // Recompute independently: include policy_hash in preimage.
    const terminal_digest = logger.computeTerminalDigestLocked();
    const signing_pub = kp.public_key.toBytes();
    var hasher = Sha256.init(.{});
    hasher.update("APXB");
    hasher.update(&session_id);
    hasher.update(&bootstrap_nonce);
    hasher.update(&signing_pub);
    hasher.update(&terminal_digest);
    hasher.update(&policy_hash);
    var expected_bh: [32]u8 = undefined;
    hasher.final(&expected_bh);

    try std.testing.expectEqualSlices(u8, &expected_bh, &actual_bh);
}

test "sealBundle: non-zero policy_hash produces different bundle_hash than zero" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger_a = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger_a.deinit();
    var logger_b = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger_b.deinit();

    // Same chain state up to the seal.
    const e1a = try logger_a.getEvidenceBundle();
    allocator.free(e1a);
    const e1b = try logger_b.getEvidenceBundle();
    allocator.free(e1b);

    // logger_b gets a non-zero policy hash.
    logger_b.setPolicyHash([_]u8{0xFF} ** 32);

    const seal_a = try logger_a.sealBundle(allocator);
    defer allocator.free(seal_a);
    const seal_b = try logger_b.sealBundle(allocator);
    defer allocator.free(seal_b);

    const bh_prefix = "bundle_hash=";

    const bh_start_a = (std.mem.indexOf(u8, seal_a, bh_prefix) orelse return error.MissingBundleHashA) + bh_prefix.len;
    const bh_end_a = std.mem.indexOfScalarPos(u8, seal_a, bh_start_a, ':') orelse seal_a.len;
    const bh_start_b = (std.mem.indexOf(u8, seal_b, bh_prefix) orelse return error.MissingBundleHashB) + bh_prefix.len;
    const bh_end_b = std.mem.indexOfScalarPos(u8, seal_b, bh_start_b, ':') orelse seal_b.len;

    try std.testing.expect(!std.mem.eql(u8, seal_a[bh_start_a..bh_end_a], seal_b[bh_start_b..bh_end_b]));
}

test "settleBundle: settlement_sig verifies against escrow_id+amount+currency+recipient+terminal_digest" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundle();
    allocator.free(e1);

    var escrow_id: [16]u8 = undefined;
    std.crypto.random.bytes(&escrow_id);
    var currency: [8]u8 = [_]u8{' '} ** 8;
    @memcpy(currency[0..4], "USDT");
    const params = SettlementParams{
        .escrow_id = escrow_id,
        .amount = "100.00",
        .currency = currency,
        .recipient = [_]u8{0xAB} ** 64,
    };

    const line = try logger.settleBundle(allocator, params);
    defer allocator.free(line);

    // Confirm magic is present.
    try std.testing.expect(std.mem.indexOf(u8, line, "magic=APXT") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "condition=01") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "amount=100.00") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "currency=USDT") != null);

    // Re-derive terminal digest and reconstruct the signature scope.
    const terminal_digest = logger.computeTerminalDigestLocked();
    var amount_field: [32]u8 = [_]u8{0} ** 32;
    @memcpy(amount_field[0..6], "100.00");
    var sig_msg: [152]u8 = undefined;
    @memcpy(sig_msg[0..16], &escrow_id);
    @memcpy(sig_msg[16..48], &amount_field);
    @memcpy(sig_msg[48..56], &currency);
    @memcpy(sig_msg[56..120], &params.recipient);
    @memcpy(sig_msg[120..152], &terminal_digest);

    // Extract settlement sig from the line and verify it.
    const ss_prefix = "sig=";
    const ss_start = (std.mem.lastIndexOf(u8, line, ss_prefix) orelse
        return error.MissingSig) + ss_prefix.len;
    var sig_bytes: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig_bytes, line[ss_start..]);
    const sig = Ed25519.Signature.fromBytes(sig_bytes);
    try sig.verify(&sig_msg, kp.public_key);
}

test "settleBundle: amount longer than 31 bytes returns AmountTooLong" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const params = SettlementParams{
        .escrow_id = [_]u8{0} ** 16,
        .amount = "1" ** 32,
        .currency = [_]u8{' '} ** 8,
        .recipient = [_]u8{0} ** 64,
    };
    try std.testing.expectError(error.AmountTooLong, logger.settleBundle(allocator, params));
}

test "evidence_log: records one entry per emission" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    try std.testing.expectEqual(@as(usize, 0), logger.evidence_log.items.len);

    const e1 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e1);
    const e2 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e2);
    const e3 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e3);

    try std.testing.expectEqual(@as(usize, 3), logger.evidence_log.items.len);
    try std.testing.expectEqual(@as(u64, 1), logger.evidence_log.items[0].seq);
    try std.testing.expectEqual(@as(u64, 2), logger.evidence_log.items[1].seq);
    try std.testing.expectEqual(@as(u64, 3), logger.evidence_log.items[2].seq);
}

test "getEvidenceRange: returns only packets within [from, to]" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    // Emit 5 packets.
    for (0..5) |_| {
        const e = try logger.getEvidenceBundleJson(allocator);
        allocator.free(e);
    }

    // Query [2, 4] — should return packets with seq 2, 3, 4.
    const range = try logger.getEvidenceRange(allocator, 2, 4);
    defer allocator.free(range);

    try std.testing.expect(std.mem.indexOf(u8, range, "\"count\":3") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"sequence\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"sequence\":3") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"sequence\":4") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"sequence\":1") == null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"sequence\":5") == null);
}

test "getEvidenceRange: empty result for out-of-range query" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e1);

    const range = try logger.getEvidenceRange(allocator, 100, 200);
    defer allocator.free(range);

    try std.testing.expect(std.mem.indexOf(u8, range, "\"count\":0") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"packets\":[]") != null);
}

test "getEvidenceRange: skill_ids propagated into range response" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    // seq=1 with no skill, seq=2 with skill "alpha".
    const e1 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e1);
    try logger.noteSkillId("alpha");
    const e2 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e2);

    const range = try logger.getEvidenceRange(allocator, 1, 2);
    defer allocator.free(range);

    try std.testing.expect(std.mem.indexOf(u8, range, "\"alpha\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"count\":2") != null);
}

test "pollEvidenceSince: returns existing records immediately" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const e1 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e1);
    const e2 = try logger.getEvidenceBundleJson(allocator);
    allocator.free(e2);

    var out = std.ArrayListUnmanaged([]u8){};
    defer {
        for (out.items) |j| allocator.free(j);
        out.deinit(allocator);
    }
    const new_cursor = try logger.pollEvidenceSince(allocator, 0, std.time.ns_per_s, &out);

    try std.testing.expectEqual(@as(usize, 2), new_cursor);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expect(std.mem.indexOf(u8, out.items[0], "\"sequence\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items[1], "\"sequence\":2") != null);
}

test "pollEvidenceSince: times out with no new records" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    var out = std.ArrayListUnmanaged([]u8){};
    defer out.deinit(allocator);

    // 1ms timeout — should return immediately with cursor unchanged.
    const new_cursor = try logger.pollEvidenceSince(allocator, 0, std.time.ns_per_ms, &out);

    try std.testing.expectEqual(@as(usize, 0), new_cursor);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "pollEvidenceSince: wakes on emission from another thread" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    const T = struct {
        fn emit(l: *SecureLogger, a: std.mem.Allocator) void {
            std.time.sleep(10 * std.time.ns_per_ms);
            const e = l.getEvidenceBundleJson(a) catch return;
            a.free(e);
        }
    };
    const t = try std.Thread.spawn(.{}, T.emit, .{ &logger, allocator });

    var out = std.ArrayListUnmanaged([]u8){};
    defer {
        for (out.items) |j| allocator.free(j);
        out.deinit(allocator);
    }
    const new_cursor = try logger.pollEvidenceSince(allocator, 0, std.time.ns_per_s, &out);
    t.join();

    try std.testing.expectEqual(@as(usize, 1), new_cursor);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
}

test "emitSessionResume: advances sequence and emits correct wire format" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    const bootstrap_nonce = [_]u8{0xAB} ** 32;
    const session_id = [_]u8{0xCD} ** 16;
    var logger = try SecureLogger.init(allocator, bootstrap_nonce, session_id, kp);
    defer logger.deinit();

    // Emit one evidence packet to advance the chain (seq=1).
    const ev = try logger.getEvidenceBundleJson(allocator);
    allocator.free(ev);
    try std.testing.expectEqual(@as(u64, 1), logger.sequence);

    const stream_before = logger.stream_hash;

    // Emit SESSION_RESUME (seq=2).
    const line = try logger.emitSessionResume(allocator);
    defer allocator.free(line);

    // Sequence must advance.
    try std.testing.expectEqual(@as(u64, 2), logger.sequence);
    // sig_log must have two entries (evidence + session_resume).
    try std.testing.expectEqual(@as(usize, 2), logger.sig_log.items.len);
    // Stream hash is unchanged — SESSION_RESUME folds no data.
    try std.testing.expectEqualSlices(u8, &stream_before, &logger.stream_hash);

    // Wire format checks.
    try std.testing.expect(std.mem.startsWith(u8, line, "SESSION_RESUME:"));
    try std.testing.expect(std.mem.indexOf(u8, line, "prev_stream=") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "stream=") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "session=") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, ":seq=2") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "sig=") != null);
}

test "emitSessionResume: prev_stream matches stream of prior TEMPORAL_PROOF" {
    const allocator = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate();
    var logger = try SecureLogger.init(allocator, [_]u8{0} ** 32, [_]u8{0} ** 16, kp);
    defer logger.deinit();

    // seq=1: EVIDENCE
    const ev = try logger.getEvidenceBundleJson(allocator);
    allocator.free(ev);

    // seq=2: TEMPORAL_PROOF
    const tp = try logger.emitTemporalProof(allocator);
    defer allocator.free(tp.line);
    const tp_stream = logger.stream_hash;

    // seq=3: SESSION_RESUME — PrevL1Hash must equal L1Hash(TEMPORAL_PROOF)
    const line = try logger.emitSessionResume(allocator);
    defer allocator.free(line);

    // Format the expected prev_stream hex and check it appears in the line.
    const tp_stream_hex = std.fmt.bytesToHex(tp_stream, .lower);
    const expected = try std.fmt.allocPrint(allocator, "prev_stream={s}", .{tp_stream_hex});
    defer allocator.free(expected);
    try std.testing.expect(std.mem.indexOf(u8, line, expected) != null);
}
