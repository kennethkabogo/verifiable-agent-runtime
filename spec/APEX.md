# APEX: Attested Proof of EXecution
## Specification v2.11.1

**Status:** Draft  
**Authors:** Kenneth Kabogo  
**Repository:** https://github.com/kennethkabogo/verifiable-agent-runtime  
**Canonical URL:** https://kennethkabogo.github.io/apex-spec  

---

## Abstract

APEX defines a cryptographic wire format and verification protocol for producing tamper-evident, hardware-rooted proofs of AI agent execution. An APEX-compliant runtime produces an **Evidence Bundle**: a structured, signed record binding the agent's identity, actions, and outputs to a silicon-level measurement that any third party can verify independently, without trusting the operator or the host.

APEX is designed to be runtime-agnostic. The reference implementation is VAR (Verifiable Agent Runtime). Any runtime that produces APEX-compliant bundles can interoperate with APEX-compliant verifiers and settlement systems.

---

## Terminology

| Term | Definition |
|:---|:---|
| **Enclave** | A Trusted Execution Environment (TEE) running the agent. Reference: AWS Nitro Enclave. |
| **Host** | The parent instance operating the enclave. Treated as untrusted. |
| **Operator** | The entity running the enclave. Treated as untrusted by the verifier. |
| **Auditor** | Any third party performing independent verification of an Evidence Bundle. |
| **PCR** | Platform Configuration Register: a hardware measurement of the enclave image. |
| **Session** | A single continuous agent execution, identified by a UUID v4. |
| **Segment** | A contiguous slice of a session bounded by a single attestation quote. Sessions may span multiple segments across hibernate/resume cycles. |
| **Bootstrap Nonce** | The initial state of the L1 hash chain, derived from hardware attestation. |
| **L1 Hash** | The running SHA-256 hash of the raw PTY byte stream. |
| **L2 Hash** | The SHA-256 hash of the rendered terminal state at evidence emission time. |
| **Settlement System** | A system (e.g. Finfiti) that gates fund release on a valid APEX attestation. |
| **APEX-compliant** | A runtime or verifier that fully implements this specification. |

---

## 1. Design Principles

1. **Hardware root of trust.** The only enforcement mechanism that survives a fully compromised host is a hardware boundary. APEX is anchored to PCR measurements, not software policy.

2. **Operator untrusted.** An APEX verifier MUST NOT require trust in the operator to complete verification. All cryptographic material necessary for verification is embedded in the bundle or published by the hardware vendor.

3. **No gaps tolerated.** Any gap in the evidence chain (missing output, reordered packets, or a broken hash link) MUST cause verification to fail. Partial verification is not defined.

4. **Settlement is a first-class primitive.** APEX bundles may include a Settlement Block. A settlement system that consumes APEX bundles MUST gate fund release on a verified terminal digest. No valid attestation means no payout.

5. **Implementer portability.** The spec is implementation-agnostic. A QVAC agent, a coding agent, or an infrastructure agent can all produce APEX-compliant bundles provided they run inside a supported TEE and implement this wire format.

6. **Versioning is strict.** Verifiers MUST reject bundles with a higher MAJOR version than they implement. Verifiers MUST accept bundles with a higher MINOR version (unknown fields ignored). PATCH increments carry no byte-level change.

---

## 2. Bundle Structure

An APEX Evidence Bundle consists of five blocks, in order:

```
[ Bundle Header   ]  — session identity and hardware attestation
[ Segment Header  ]  — per-segment attestation quote and signing key
[ Evidence Chain  ]  — ordered, signed, hash-linked evidence packets
[ Settlement Block]  — optional; payment authorisation gated on attestation
[ Bundle Seal     ]  — terminal digest and bundle-level signature
```

---

## 3. Bundle Header

Emitted once per session at session start.

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXB"` (`0x41 0x50 0x58 0x42`) |
| SpecVersion | `[5]u8` | ASCII semver, e.g. `"2.0.0"` |
| BundleID | `[16]u8` | UUID v4 — globally unique per bundle |
| SessionID | `[16]u8` | UUID v4 — identifies the session across segments |
| AgentID | `[32]u8` | SHA-256 of the enclave image file (EIF or equivalent) |
| CreatedAt | `u64` LE | Nanoseconds since Unix epoch (UTC) |
| BootstrapNonce | `[32]u8` | See §3.1 — anchors the L1 chain to hardware attestation and constraint commitment |
| AllowedFunctionsHash | `[32]u8` | `SHA-256(manifest_bytes)` for constrained sessions (§3.2, §15); zero-filled for unconstrained sessions |

### 3.1 Bootstrap Nonce

The Bootstrap Nonce is the genesis state of the L1 hash chain. It MUST be derived inside the enclave before any agent call is processed.

**v2.8+ (constrained and unconstrained):**
```
BootstrapNonce = SHA-256(AttestationDoc ‖ SessionID ‖ AllowedFunctionsHash)
```

**v2.7 and below (legacy):**
```
BootstrapNonce = SHA-256(AttestationDoc ‖ SessionID)
```

Verifiers MUST select the derivation formula based on the bundle's SpecVersion MINOR field. Applying the v2.8 formula to a v2.7 bundle will produce a different nonce and MUST cause Step 3 of the verification algorithm to fail; this is correct behavior, not a bug.

For unconstrained v2.8+ bundles, AllowedFunctionsHash is zero-filled (`0x00 × 32`). The nonce is still derived with the zero-filled value, binding the unconstrained declaration to hardware at session origin.

This construction binds the initial chain state to a specific hardware attestation, a specific session UUID, and the declared function constraint set, all in a single value that anchors the entire L1 chain. An auditor who independently recomputes this value confirms that the constraint commitment was locked inside the enclave before any agent action occurred.

### 3.2 AllowedFunctions Commitment

The `AllowedFunctionsHash` field declares the set of functions the enclave will accept at dispatch time. It is committed at session initialization, before the first agent call, and is included in the BootstrapNonce derivation (§3.1), making it immutable for the life of the session.

A non-zero `AllowedFunctionsHash` places the bundle in **constrained mode**. The full protocol is defined in §15. In summary:

- The enclave MUST reject any dispatch call whose `fn` value does not appear in the registered manifest.
- A verifier in constrained mode MUST confirm that every recorded function call appears in the manifest corresponding to `AllowedFunctionsHash`.
- The enclave cannot selectively enforce the allowlist: the constraint is baked into the BootstrapNonce, so a bundle produced with a different manifest would fail Step 3 regardless of what the header claims.

A zero-filled `AllowedFunctionsHash` places the bundle in unconstrained mode. This is the v2.7 behavioral equivalent and is valid for v2.8+ bundles. Verifiers MAY emit a warning on unconstrained bundles but MUST NOT fail verification on this basis alone.

---

## 4. Segment Header

Emitted once per session segment. A session with no hibernate/resume cycles has exactly one segment.

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXS"` (`0x41 0x50 0x58 0x53`) |
| SegmentIndex | `u32` LE | 0-based. First segment = 0. |
| AttestationLen | `u32` LE | Byte length of the Attestation Document |
| AttestationDoc | `[AttestationLen]u8` | Hardware-signed COSE_Sign1 from the TEE |
| SessionPub | `[32]u8` | Ed25519 public key generated fresh inside the enclave for this segment |
| PCR0 | `[48]u8` | Enclave image measurement extracted from AttestationDoc |
| PCR1 | `[48]u8` | Kernel + bootstrap measurement |
| PCR2 | `[48]u8` | Application measurement |
| PCRCommitment | `[32]u8` | `SHA-256(PCR0 ‖ PCR1 ‖ PCR2)` |

The SessionPub MUST be embedded in the AttestationDoc `public_key` field, proving it was generated inside the enclave.

The Ed25519 signing keypair is NOT persisted across hibernate/resume. Each segment generates a fresh keypair.

---

## 5. Evidence Chain

### 5.1 L1 Stream Hash

The L1 hash is a sequential digest of the raw PTY byte stream:

```
L1[0] = BootstrapNonce
L1[n] = SHA-256(L1[n-1] ‖ data_chunk[n])
```

A verifier detects gaps or reordering by asserting `Packet[n].PrevL1Hash == Packet[n-1].L1Hash`.

### 5.2 L2 State Hash

The L2 hash captures the rendered terminal state at evidence emission time:

```
L2 = SHA-256(
    format_version  ‖   // u8, current: 0x01
    cursor_x        ‖   // u16 LE
    cursor_y        ‖   // u16 LE
    terminal_width  ‖   // u16 LE
    terminal_height ‖   // u16 LE
    cell_digest         // §5.2.1
)
```

#### 5.2.1 Cell Digest

Computed in row-major (top-to-bottom, left-to-right) order. For each cell:

```
cell_bytes =
    codepoint_utf8_padded   // UTF-8 encoded into zero-padded [4]u8; all codepoints
                             // in grapheme cluster included in sequence
    fg_color_rgb            // R, G, B (3 bytes)
    bg_color_rgb            // R, G, B (3 bytes)
    attrs_u8                // 1-byte attribute bitmask (§5.2.2)
```

Each cell contributes exactly 11 bytes per codepoint. Multi-codepoint grapheme clusters MUST include all codepoints in sequence; implementers MUST NOT hash only the first codepoint.

#### 5.2.2 Attribute Bitmask

| Bit | Attribute |
|:---|:---|
| 0 | Bold |
| 1 | Italic |
| 2 | Faint |
| 3 | Blink |
| 4 | Reverse |
| 5 | Invisible |
| 6 | Strikethrough |
| 7 | Underline |

### 5.3 Evidence Packet

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXE"` (`0x41 0x50 0x58 0x45`) |
| FormatVer | `u8` | Packet format version. Current: `0x01` |
| Sequence | `u64` LE | Monotonically increasing, starting at 1. No gaps permitted. |
| PrevL1Hash | `[32]u8` | `L1[n-1]`; enables gap detection |
| L1Hash | `[32]u8` | `L1[n]` |
| L2Hash | `[32]u8` | Terminal state at emission time |
| ActionType | `u8` | See §5.4. Validated by verifier but not included in signature scope. |
| PayloadLen | `u32` LE | Byte length of payload (0 in snapshot mode) |
| Payload | `[PayloadLen]u8` | Raw terminal data (empty in snapshot mode) |
| Signature | `[64]u8` | Ed25519 over 161-byte message (§5.5) |

### 5.4 Action Types

Unknown action types MUST cause verification to fail. Implementers MUST NOT silently ignore unknown values.

| Value | Name | Description |
|:---|:---|:---|
| `0x01` | STREAM | PTY byte stream chunk |
| `0x02` | EXEC | Subprocess execution record |
| `0x03` | SECRET_ACCESS | Secret provisioned to the agent (payload schema: §5.8) |
| `0x04` | SETTLEMENT_INIT | Settlement escrow opened |
| `0x05` | SETTLEMENT_FINAL | Settlement escrow released or rejected |
| `0x06` | SESSION_START | First packet of a session |
| `0x07` | SESSION_RESUME | First packet of a resumed segment |
| `0x08` | SNAPSHOT | Snapshot-mode emission (no payload) |
| `0x09` | TEMPORAL_PROOF | Sequential work function proof at a hibernate boundary |

### 5.5 Signature Scope

The enclave signs a fixed-length 161-byte message. ActionType is a packet field (§5.3) but is NOT included in the signed scope; it is validated by the verifier as a parsing step (§8 Step 5).

| Offset | Size | Field |
|---:|---:|:---|
| 0 | 4 | Magic `"APXE"` |
| 4 | 1 | FormatVer |
| 5 | 8 | Sequence (u64 LE) |
| 13 | 32 | PrevL1Hash |
| 45 | 32 | L1Hash |
| 77 | 32 | L2Hash |
| 109 | 4 | PayloadLen (u32 LE) |
| 113 | 32 | SHA-256(Payload); `SHA-256(b"")` in snapshot mode |
| 145 | 16 | SessionID |
| **161** | | **total** |

```
Signature = Ed25519_Sign(segment_secret_key, msg_161)
```

### 5.6 Execution Records

For `EXEC` packets, the payload carries a structured execution record:

| Field | Type | Description |
|:---|:---|:---|
| CmdLen | `u16` LE | Byte length of command string |
| Cmd | `[CmdLen]u8` | Space-joined command line |
| StdoutHash | `[32]u8` | `SHA-256(stdout_bytes)` |
| StderrHash | `[32]u8` | `SHA-256(stderr_bytes)` |
| ExitCode | `u8` | Process exit code (signal → 128 + signum) |
| Seq | `u64` LE | Sequence counter at execution time |

Execution records are append-only within a session. Implementers MUST NOT remove or reorder entries. stdout bytes MUST be folded into the L1 chain:

```
L1[n] = SHA-256(L1[n-1] ‖ stdout_bytes)
```

stderr is captured and hashed but NOT committed to the L1 chain.

### 5.7 TEMPORAL_PROOF Packet Payload

A `TEMPORAL_PROOF` packet (`0x09`) carries an Argon2id sequential work function output
that bounds the elapsed wall-clock time at each hibernate boundary.

| Field | Type | Description |
| :--- | :--- | :--- |
| ArgonOutput | `[32]u8` | Argon2id output over `LastEvidenceL1Hash ‖ SessionID ‖ Sequence` |
| m | `u32` LE | Argon2id memory parameter (KiB). MUST be ≥ 65536. |
| t | `u32` LE | Argon2id time parameter (iterations). MUST be ≥ 3. |
| p | `u8` | Argon2id parallelism. MUST equal 1. Values ≠ 1 are non-conformant and MUST be rejected. |

**Argon2id input derivation.** The verifier derives the Argon2id input from chain state rather than storing it in the packet:

```
argon_input = LastEvidenceL1Hash ‖ SessionID ‖ Sequence (u64 LE)
```

where `LastEvidenceL1Hash` is the L1Hash of the immediately preceding EVIDENCE packet and
`Sequence` is the sequence number of the TEMPORAL_PROOF packet itself.

**Parameter floor rationale.** `m ≥ 65536` and `t ≥ 3` match the RFC 9106 interactive
profile minimum. `p = 1` is fixed (not a floor) because parallelism defeats the sequential
property: the temporal proof is only meaningful if the computation cannot be accelerated by
adding cores. A TEMPORAL_PROOF with `p ≠ 1` MUST be rejected by the verifier at Step 11.

**Performance note.** Implementers SHOULD benchmark Argon2id at the floor parameters (`m=65536, t=3, p=1`) inside their TEE platform before finalising deployment params. On AWS Nitro Enclave (2 vCPU, 512 MiB) with 2026-07-04 hardware, measured latency at the floor was approximately 170 ms median (n=5 runs; host instance, CPUs shared with enclave). Because this falls below the 200 ms practical security floor, the reference implementation uses `m=131072` (128 MiB), which measured approximately 445 ms median inside a production-mode enclave with NSM attestation enabled (n=7 runs). Enclave vCPUs have reduced memory bandwidth relative to the host, so actual latency will exceed host-only projections. Downstream integrators SHOULD treat 500 ms as the practical upper bound per checkpoint on this hardware class; if measured latency significantly exceeds 500 ms, params MAY be adjusted within the normative floor, but such bundles MUST be flagged as non-standard-floor in a future registry extension.

---

### 5.8 External Decision Payload

For `SECRET_ACCESS` packets (`0x03`), the payload carries an **ExternalDecision** record: evidence that a named external provider approved or denied the agent's request for a credential or secret. This packet type is provider-agnostic; `ProviderRef` identifies which provider made the decision and the payload schema does not change for different providers.

#### 5.8.1 Evidentiary Tiers

Fields in this payload fall into two tiers with different evidentiary weight. Both tiers are covered by the APEX enclave signature (§5.5), making the full payload tamper-evident. Only the **witnessed** tier is independently verifiable without trusting the agent's own claims.

**Witnessed:** a verifier can confirm these without trusting the agent:

- The identity of the provider that made the decision (`ProviderRef`)
- The decision itself (`Decision`)
- The provider's cryptographic signature (`ProviderSigAlg`, `ProviderSignature`)

**Self-reported:** preserved faithfully in the provider signature scope and therefore tamper-evident after signing, but NOT independently verified by APEX:

- The credential being accessed (`CredentialRef`)
- The agent's scope assertion (`RequestedScope`)

`CredentialRef` and `RequestedScope` are included in the `ProviderSignature` scope (§5.8.3), so they cannot be altered after the provider's decision without invalidating that signature. However, whether the provider independently verified the agent's `RequestedScope` claim is a provider-level policy question outside APEX's scope. A provider that accepts the agent's scope assertion at face value still produces a valid APEX packet; the presence of a valid `ProviderSignature` does not imply that `RequestedScope` was independently confirmed.

**What a valid ExternalDecision packet proves:** a named external provider made a cryptographically attributable decision about a specific credential reference and scope claim at this point in the chain. It does not prove the scope claim is accurate.

#### 5.8.2 Payload Schema

| Field | Type | Tier | Description |
| :--- | :--- | :--- | :--- |
| ProviderRefLen | `u16` LE | — | Byte length of `ProviderRef` |
| ProviderRef | `[ProviderRefLen]u8` | Witnessed | Opaque identifier for the provider (e.g. SHA-256 of the provider's public key, a URL, or a registry handle). MUST uniquely identify a specific provider key in the verifier's provider key registry. |
| Decision | `u8` | Witnessed | `0x01` = APPROVE; `0x00` = DENY. Other values MUST cause verification to fail. |
| ProviderSigAlgLen | `u8` | — | Byte length of `ProviderSigAlg` |
| ProviderSigAlg | `[ProviderSigAlgLen]u8` | Witnessed | UTF-8 algorithm identifier (e.g. `"Ed25519"`, `"ES256"`, `"RS256"`). Providers MUST self-describe; verifiers MUST reject a packet whose `ProviderSigAlg` they do not recognise. |
| ProviderSigLen | `u16` LE | — | Byte length of `ProviderSignature` |
| ProviderSignature | `[ProviderSigLen]u8` | Witnessed | Provider's signature over the scope defined in §5.8.3 |
| CredentialRefLen | `u16` LE | — | Byte length of `CredentialRef` |
| CredentialRef | `[CredentialRefLen]u8` | Self-reported | Opaque reference to the credential (e.g. a key handle or content hash). MUST NOT contain raw key material. |
| RequestedScopeLen | `u16` LE | — | Byte length of `RequestedScope` |
| RequestedScope | `[RequestedScopeLen]u8` | Self-reported | Agent-asserted scope claim (opaque UTF-8 or structured bytes per provider convention). Not independently verified by APEX; see §5.8.1. |

#### 5.8.3 Provider Signature Scope

The provider signs the following concatenation:

```
provider_signed_scope =
    b"APEX-EXTDEC-v1"   (14 bytes, ASCII literal)
  ‖ ProviderSigAlg       (ProviderSigAlgLen bytes)
  ‖ Decision             (1 byte)
  ‖ CredentialRef        (CredentialRefLen bytes)
  ‖ RequestedScope       (RequestedScopeLen bytes)
  ‖ SessionID            (16 bytes, from Bundle Header §3)
  ‖ PrevL1Hash           (32 bytes, the PrevL1Hash field of this SECRET_ACCESS packet)
```

`ProviderSigAlg` is included in the signed scope so that the algorithm identifier is structurally bound to the signature it governs. Without this binding, the algorithm field in the payload could be altered to a different algorithm while the signature bytes remain valid, enabling algorithm-confusion attacks of the class seen in JWT `alg` header manipulation. Including it in the scope makes any such alteration produce a verification failure.

`SessionID` and `PrevL1Hash` together bind the provider's decision to a specific session and chain position, preventing replay of a valid provider approval from one session or position into another.

The verifier reconstructs `provider_signed_scope` from packet fields and the Bundle Header; it is not stored in the payload.

#### 5.8.4 Verifier Requirements

A verifier processing a `SECRET_ACCESS` packet with an ExternalDecision payload MUST:

1. Locate the provider's public key by resolving `ProviderRef` against the provider key registry. A `ProviderRef` that cannot be resolved MUST cause verification to fail. Transport of the provider key registry is not specified by this document; acceptable sources include an inline provider block appended to the bundle, an out-of-band registry, or a manifest entry keyed by `ProviderRef`.
2. Assert `ProviderSigAlg` is a recognised algorithm identifier. Unknown values MUST cause verification to fail.
3. Reconstruct `provider_signed_scope` (§5.8.3).
4. Verify `ProviderSignature` over `provider_signed_scope` using the resolved public key and `ProviderSigAlg`. A signature verification failure MUST cause the overall bundle verification to fail.
5. Assert `Decision` is `0x00` or `0x01`. Other values MUST cause verification to fail.
6. Record the `Decision` value in the verification report. A `Decision` of `0x00` (DENY) does not by itself invalidate the Evidence Chain; the chain records what happened, including denied requests. Higher-level policy MAY reject a session containing a DENY decision.
7. Treat `CredentialRef` and `RequestedScope` as self-reported (§5.8.1): confirm their byte contents are consistent with the provider-signed scope, but do not assert their semantic accuracy.

**Open question: human-in-the-loop approvals.** A human approval delivered through a channel that produces a signed, attributable decision (e.g. a hardware approval token or a signed authorisation from a delegated human reviewer) fits the ExternalDecision schema without modification: `ProviderRef` identifies the human-approval channel, `Decision` carries the approval or denial, and the rest of the schema applies unchanged. Defining standard `ProviderRef` conventions for human-approval channels is left as an open question for a future revision.

#### 5.8.5 Integration Completeness Requirement

**A conformant APEX enclave MUST** originate the credential request to the external provider, or proxy it such that the provider's response arrives directly at the enclave without passing through an agent-controlled relay. An architecture in which the agent obtains the provider's signed decision externally and subsequently presents it to the enclave for inclusion in a `SECRET_ACCESS` packet is **NOT conformant** under this section.

**Rationale:** §5.3's no-gaps requirement (sequential Sequence numbers) protects against omission of packets that exist in the chain. It does not protect against an agent that executes a credential access and simply never presents evidence of it to the enclave. A verifier receiving a complete, gapless Evidence Chain with no `SECRET_ACCESS` packet cannot distinguish a session where the credential was never accessed from a session where the access was suppressed at the agent layer. Routing the credential request through the enclave makes suppression architecturally impossible in a conformant implementation: the enclave learns of the access through its own outbound request, not the agent's relay.

**Implementation note:** In a TEE integration, the credential request must originate from within the enclave's security boundary. Provider integrations (e.g. Turnkey Agent Auth) should be invoked as enclave-originated outbound calls rather than having the agent-layer fetch a signed provider receipt and pass it inward.

**Known boundary:** This requirement governs the enclave's own outbound credential requests. Input-channel attestation (verifying that agent inputs were not synthetically replayed) remains a known open gap for v2.x; see §12.

---

## 6. Settlement Block (Optional)

A Settlement Block MAY be appended after the Evidence Chain. A settlement system MUST NOT release funds without a verified Settlement Block whose `TerminalDigest` matches the verified Evidence Chain.

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXT"` (`0x41 0x50 0x58 0x54`) |
| EscrowID | `[16]u8` | UUID v4 |
| Amount | `[32]u8` | Decimal string, zero-padded. No floating point. |
| Currency | `[8]u8` | ISO 4217 or `"USDT    "` (space-padded to 8 bytes) |
| Recipient | `[64]u8` | Opaque identifier, zero-padded |
| Condition | `u8` | `0x01` = attestation_valid_and_terminal_digest_confirmed |
| TerminalDigest | `[32]u8` | Must match Bundle Seal terminal digest |
| SettlementSig | `[64]u8` | Ed25519 over (EscrowID ‖ Amount ‖ Currency ‖ Recipient ‖ TerminalDigest) |

`Condition` MUST be `0x01`. Verifiers MUST reject a Settlement Block whose `Condition`
is any other value. `Condition` is intentionally outside the SettlementSig scope: no
second condition type is defined, so there is no alternate value an attacker could
substitute to change settlement semantics, and signing a field with exactly one valid
value adds no security. If a future revision defines additional condition types, this
field MUST move into the signed scope at that point.

---

## 7. Bundle Seal

Emitted once, after the final Evidence Packet (and Settlement Block if present).

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXZ"` (`0x41 0x50 0x58 0x5A`) |
| TerminalDigest | `[32]u8` | SHA-256 of all Packet Signatures in sequence order |
| PolicyHash | `[32]u8` | SHA-256(policy_bytes) if a compliance policy was evaluated; zero-filled (`0x00 × 32`) if none (v2.10+; absent in v2.9 and below) |
| BundleHash | `[32]u8` | v2.10+: SHA-256(`"APXB"` ‖ SessionID ‖ BootstrapNonce ‖ SessionPub ‖ TerminalDigest ‖ PolicyHash); v2.9 and below: SHA-256(`"APXB"` ‖ SessionID ‖ BootstrapNonce ‖ SessionPub ‖ TerminalDigest) |
| SealSig | `[64]u8` | Ed25519(last_segment_secret_key, BundleHash) |

### §7.1 PolicyHash Semantics

`PolicyHash` records which compliance policy the enclave evaluated against the execution trace. It is committed into `BundleHash` before `SealSig` is computed, making it tamper-evident: any change to the policy hash invalidates the seal signature.

- **Non-zero**: the enclave evaluated a policy with this SHA-256 digest. A verifier MAY compare this value against an expected policy hash to confirm that the session was governed by a specific policy and not an arbitrary or swapped one.
- **Zero-filled** (`0x00 × 32`): no policy was evaluated. Verifiers MUST NOT treat a zero-filled PolicyHash as satisfying a non-zero expected hash. Verifiers MAY emit a warning on zero-filled PolicyHash when a policy was expected.

The policy bytes themselves are not transmitted in the bundle. The verifier is expected to hold the canonical policy bytes out-of-band and recompute `SHA-256(policy_bytes)` for comparison. This is the same trust model as `AllowedFunctionsHash` in §3.2.

**Canonical serialization requirement**: `policy_bytes` MUST be the raw bytes of the policy document as loaded from disk or received from the operator, not any parsed or re-serialized form. The enclave and the operator hash the same byte sequence, so both can verify independently without agreeing on a serialization format.

**Magic byte disambiguation**: The `BUNDLE_SEAL` protocol line carries `magic=APXZ` as a line-type discriminator (distinct from the `BUNDLE_HEADER` magic `APXB`). The `BundleHash` preimage uses `"APXB"` unconditionally; implementations MUST take the preimage prefix from the `BUNDLE_HEADER` tag, not from the `BUNDLE_SEAL` line. Deriving the preimage prefix from `APXZ` produces an invalid `BundleHash`. The three distinct magic values in one bundle record (`APXB` in the header and preimage, `APXZ` on the seal line, `APXT` on the settlement line) each serve a different purpose; only the header magic enters any cryptographic computation.

**Verifier check (optional, for policy-gated flows):**
```
if expected_policy_hash is set:
    assert BundleSeal.PolicyHash != 0x00 × 32          // policy must have been evaluated
    assert BundleSeal.PolicyHash == expected_policy_hash  // correct policy was used
```

---

## 8. Verification Algorithm (Normative)

An APEX verifier MUST perform all steps in order. Failure at any step MUST abort with an error. Partial verification is not defined.

### Step 1: Parse and validate the Bundle Header
- Assert Magic == `"APXB"`
- Assert SpecVersion MAJOR <= implemented MAJOR
- Assert BundleID is a valid UUID v4

### Step 2: Validate each Segment Header
For each segment:
1. Parse AttestationDoc as COSE_Sign1 (RFC 8152)
2. Verify COSE signature using the TEE vendor root CA
3. Extract PCR0, PCR1, PCR2 via **CBOR map walk** (NOT byte scan)
4. Assert `PCRCommitment == SHA-256(PCR0 ‖ PCR1 ‖ PCR2)`
5. Assert SessionPub is present in AttestationDoc `public_key` field

### Step 3: Reconstruct the Bootstrap Nonce

Select the derivation formula based on SpecVersion:

- If SpecVersion MINOR >= 8 (v2.8+): `expected = SHA-256(Segment[0].AttestationDoc ‖ SessionID ‖ BundleHeader.AllowedFunctionsHash)`
- If SpecVersion MINOR < 8 (v2.7 and below): `expected = SHA-256(Segment[0].AttestationDoc ‖ SessionID)`

```
assert expected == BundleHeader.BootstrapNonce
```

### Step 3.5: Verify AllowedFunctions commitment (v2.8+ constrained bundles only)

Skip this step if SpecVersion MINOR < 8 or if `BundleHeader.AllowedFunctionsHash` is zero-filled.

1. Obtain the Function Manifest for this session (out-of-band or from a manifest registry; transport is not defined by this spec).
2. Assert `SHA-256(manifest_bytes) == BundleHeader.AllowedFunctionsHash`.
3. For each EXEC packet in the Evidence Chain, extract the recorded function name and assert it appears in the manifest. Any EXEC packet whose function name is absent from the manifest MUST cause verification to fail.

### Step 3.6: Verify Attestation Timestamp

Skip this step if `Segment[0]` is a simulation-mode bundle (§11): the attestation document is a placeholder with no real timestamp. Also skip if `BundleHeader.CreatedAt` is zero; the bundle predates this field.

1. From `Segment[0].AttestationDoc` (the COSE_Sign1 payload parsed in Step 2), extract the `timestamp` field (milliseconds since Unix epoch, u64).
2. Convert to nanoseconds: `attest_ns = AttestationDoc.timestamp × 1,000,000`.
3. Assert `|attest_ns − BundleHeader.CreatedAt| ≤ Δ` where Δ is the implementation's permitted clock skew (RECOMMENDED: `30,000,000,000` ns = 30 seconds).
4. If the assertion fails, FAIL with a descriptive error identifying the observed delta and both timestamp values.

This step verifies that the bundle's stated creation time is consistent with the wall-clock time recorded by the TEE vendor in the attestation document. Because the attestation document is signed by the TEE vendor root CA (verified in Step 2), `AttestationDoc.timestamp` cannot be backdated by the operator or agent. This upgrades wall-clock freshness from "available in the attestation document" to a normative, verified property.

**Note:** Only `Segment[0].AttestationDoc` is checked. Resumed segments carry later attestations that correctly post-date `BundleHeader.CreatedAt`; checking them against the original CreatedAt would cause false failures on legitimate multi-segment bundles.

### Step 4: Verify chain continuity
```
assert Packet[1].PrevL1Hash == BundleHeader.BootstrapNonce
for n in 2..N:
    assert Packet[n].PrevL1Hash == Packet[n-1].L1Hash
    assert Packet[n].Sequence == Packet[n-1].Sequence + 1
```

For multi-segment bundles, apply this check within each segment independently. Cross-segment continuity is verified in Step 10.

### Step 5: Verify each packet signature
For each packet:
1. Identify the segment whose index covers this packet's sequence number
2. Reconstruct the 161-byte message (§5.5)
3. `Ed25519_Verify(segment.SessionPub, msg_161, Packet[n].Signature)`
4. Assert ActionType is a known value (§5.4); this is field validation and is not part of the signed scope

### Step 6: Verify the Terminal Digest
```
assert BundleSeal.TerminalDigest == SHA-256(concat(Packet[1..N].Signature))
```

### Step 7: Verify the Bundle Seal

Select the BundleHash preimage based on SpecVersion:

- If SpecVersion MINOR >= 10 (v2.10+):
```
assert BundleSeal.BundleHash == SHA-256("APXB" ‖ SessionID ‖ BootstrapNonce ‖ SessionPub ‖ BundleSeal.TerminalDigest ‖ BundleSeal.PolicyHash)
```
- If SpecVersion MINOR < 10 (v2.9 and below):
```
assert BundleSeal.BundleHash == SHA-256("APXB" ‖ SessionID ‖ BootstrapNonce ‖ SessionPub ‖ BundleSeal.TerminalDigest)
```

Then in both cases:
```
Ed25519_Verify(last_segment.SessionPub, BundleSeal.BundleHash, BundleSeal.SealSig)
```

### Step 8: Verify Settlement Block (if present)
```
assert Settlement.TerminalDigest == BundleSeal.TerminalDigest
Ed25519_Verify(last_segment.SessionPub, EscrowID ‖ Amount ‖ Currency ‖ Recipient ‖ TerminalDigest, Settlement.SettlementSig)
```

### Step 9: L2 Verification (Optional)
Replay the PTY stream through a VT-compatible parser, compute L2 over the resulting grid (§5.2), and assert it matches each packet's L2Hash. This confirms the signed terminal state corresponds to the actual visible output.

### Step 10: Verify segment boundaries (multi-segment bundles only)
If the bundle contains more than one segment, for each boundary between segment N and segment N+1:

1. Assert the first packet of segment N+1 has ActionType == SESSION_RESUME (`0x07`). Do not infer segment boundaries from timing gaps alone.
2. Assert `first_packet(segment[N+1]).PrevL1Hash == last_evidence_packet(segment[N]).L1Hash`.
3. Assert sequence numbers are strictly monotonically increasing across the boundary: `first_packet(segment[N+1]).Sequence == last_packet(segment[N]).Sequence + 1`. No reset is permitted.
4. WARN if the timestamp gap between `last_packet(segment[N])` and `first_packet(segment[N+1])` exceeds the configured threshold (implementation default: 3600 seconds). Do not FAIL; a crash recovery gap is expected and legitimate. The WARN surfaces the gap for audit without invalidating an otherwise intact chain.

### Step 11: Verify TEMPORAL_PROOF packets at segment boundaries (multi-segment bundles only)

For each boundary between segment N and segment N+1, let `tp_seq = last_evidence_packet(segment[N]).Sequence + 1`.

**Rule A: TEMPORAL_PROOF present at `tp_seq`:**

1. Assert `packet[tp_seq].ActionType == TEMPORAL_PROOF` (`0x09`).
2. Assert `packet[tp_seq].p == 1`. If `p ≠ 1`, FAIL: non-conformant parallelism.
3. Assert `packet[tp_seq].m ≥ 65536` and `packet[tp_seq].t ≥ 3`. If below floor, FAIL.
4. Derive `argon_input = last_evidence_packet(segment[N]).L1Hash ‖ SessionID ‖ tp_seq (u64 LE)`.
5. Re-run `Argon2id(argon_input, m=packet[tp_seq].m, t=packet[tp_seq].t, p=1)`.
6. Assert the output matches `packet[tp_seq].ArgonOutput`. If not, FAIL.
7. If the sealed state for this boundary includes `TemporalProofHash`:
   - Assert `TemporalProofHash == SHA-256(full wire bytes of packet[tp_seq])`. If not, FAIL.
8. If the sealed state does NOT include `TemporalProofHash`:
   - FAIL: the sealed state claims no temporal proof exists, but one is present in the chain.

**Rule B: no TEMPORAL_PROOF at `tp_seq`:**

1. If the sealed state includes `TemporalProofHash`: FAIL: hash references a proof that is not in the chain.
2. If the sealed state does NOT include `TemporalProofHash`: the hibernate boundary is temporally unattested. Continue verification; WARN with `TEMPORALLY_UNATTESTED`.
3. For sessions containing a `SETTLEMENT_INIT` packet (`0x04`): treat Rule B as a FAIL rather than a WARN. Settlement verifiers MUST require temporal attestation at all hibernate boundaries.

### Step 12: Compute the Evidence Coverage Ratio (ECR)

The ECR is a summary metric reporting what fraction of a session's hibernate boundaries are temporally attested by a valid TEMPORAL_PROOF. It is a verifier output, not a wire field.

**A verifier MUST NOT compute or report ECR until Steps 1–7 (including BundleSeal verification) are complete.** Partial or unverified bundles MUST NOT be scored.

#### Definitions

| Symbol | Meaning |
| :--- | :--- |
| K | Number of hibernate boundaries in the bundle. Equal to the number of SESSION_RESUME packets. Single-segment sessions have K = 0. |
| K_tp | Number of boundaries where Step 11 Rule A passed (TEMPORAL_PROOF present and valid). |

#### Computation

1. If K = 0 (single-segment session): ECR = 1.0. No hibernate gaps exist to be unattested.
2. If K > 0: `ECR = K_tp / K`, a real number in [0.0, 1.0].

#### Interpretation

| ECR | Meaning |
| :--- | :--- |
| 1.0 | All hibernate gaps have a valid TEMPORAL_PROOF. Every gap is bounded below by the Argon2id sequential work function (≥ 240 ms at the floor on the reference platform; see §5.7). |
| (0, 1) | Mixed attestation. `K_tp` boundaries are attested; `K − K_tp` are not. |
| 0.0 | No hibernate boundaries have temporal attestation. |

#### Settlement interaction

A conformant settlement system MUST require ECR = 1.0 before releasing funds. This is the formal expression of the constraint already enforced per-boundary in Step 11 Rule B.3: if any boundary triggered Rule B.3 (settlement FAIL), the bundle cannot have reached Step 12 with a Settlement Block intact. ECR = 1.0 is therefore a necessary, verifiable precondition.

---

## 9. Hibernate / Resume Protocol

Sessions may span multiple enclave lifecycles. Each resume creates a new segment with a fresh keypair.

### 9.1 Planned Hibernate / Resume

```
Agent → Enclave   RESUME:<hex_sealed_blob>
Enclave → Agent   BUNDLE_HEADER:…:session=<orig_session_id>:nonce=<orig_bootstrap_nonce>
Enclave → Agent   READY
Enclave → Agent   RESUMED:session=<orig_session_id>:seq=<last_seq+1>
```

### 9.2 Crash Recovery (Unclean Exit)

An unclean exit (OOM kill, SIGKILL, hardware reset) may occur at any point during a session. To guarantee a recoverable chain, the enclave writes a sealed checkpoint after each EVIDENCE emission (§10.3), before returning acknowledgment to the agent. No separate crash-handling path is required; the same `RESUME` flow applies.

**In-flight data policy.** Log lines accumulated since the last EVIDENCE emission and not yet included in an EVIDENCE packet are not included in the sealed checkpoint and are not recoverable. The resumed segment begins from the last committed EVIDENCE packet. Verifiers MUST NOT expect continuity at sub-EVIDENCE granularity across a segment boundary.

### 9.3 Session Resume First Packet

The first packet of every resumed segment MUST have ActionType == SESSION_RESUME (`0x07`). This provides an explicit boundary marker; verifiers MUST NOT infer segment boundaries from timing gaps alone.

### 9.4 Verifier Requirements for Multi-Segment Sessions

A verifier processing a resumed session MUST:

1. Accept that SessionPub changes across segments for the same SessionID.
2. Verify each segment's signatures against that segment's SessionPub.
3. Apply Step 10 at each segment boundary (§8 Step 10).
4. Apply Step 11 at each segment boundary (§8 Step 11).

### 9.5 TEMPORAL_PROOF Emission at Hibernate Boundaries

The enclave MUST emit a `TEMPORAL_PROOF` packet (`0x09`) immediately before writing the
sealed checkpoint at each hibernate boundary. The packet occupies sequence `LastSeq + 1`
(the position immediately after the last committed EVIDENCE packet and immediately before
the sealed checkpoint write). The SESSION_RESUME packet of the next segment MUST have
`PrevL1Hash == L1Hash(TEMPORAL_PROOF[LastSeq+1])`: the temporal proof is a normal link
in the chain and no additional anchoring is required.

**Emission order (normative):**

```
EVIDENCE[N]          emit and sign
TEMPORAL_PROOF[N+1]  emit and sign (Argon2id over L1Hash[N] ‖ SessionID ‖ N+1)
sealed checkpoint    write (sealed payload includes TemporalProofHash referencing TEMPORAL_PROOF[N+1])
[process hibernates]
SESSION_RESUME[N+2]  PrevL1Hash = L1Hash(TEMPORAL_PROOF[N+1])
```

The sealed checkpoint write MUST NOT precede the TEMPORAL_PROOF emission. A crash
between EVIDENCE[N] and TEMPORAL_PROOF[N+1] leaves the checkpoint from the prior cycle
(EVIDENCE[N-1]) as the recoverable state; the TEMPORAL_PROOF for the N cycle is not
recoverable and the N cycle hibernate is treated as temporally unattested on RESUME.

**Crash recovery within the hibernate window.** Two narrow crash windows require explicit handling.

*Window 1: crash between Argon2id completion and TEMPORAL_PROOF emission.* The Argon2id output was computed but the packet was never signed or sent. On restart, the enclave MUST re-derive and re-emit from the prior sealed checkpoint (EVIDENCE[N-1]). Because the Argon2id output is fully deterministic over its inputs (`LastEvidenceL1Hash ‖ SessionID ‖ Sequence` with the same params), the re-emitted packet is byte-for-byte identical and no intermediate state needs to be persisted. Implementations MUST NOT cache the Argon2id output across a crash boundary; re-derivation is the correct path.

*Window 2: crash between TEMPORAL_PROOF emission and sealed checkpoint write.* The TEMPORAL_PROOF packet is in the chain but the sealed checkpoint was not written. The recoverable state on restart is the prior sealed checkpoint (EVIDENCE[N-1]). Because the sealed state carries no `TemporalProofHash` for this boundary, it is treated as temporally unattested on RESUME (Rule B of Step 11). The chain remains valid; the gap surfaces as `TEMPORALLY_UNATTESTED`.

---

## 10. Sealed State

### 10.1 Blob Format

```
[ sealed_dek_len : 4 bytes  ]  u32 LE
[ sealed_dek     : N bytes  ]  KMS ciphertext of AES-256 DEK
[ nonce          : 12 bytes ]  AES-GCM nonce
[ tag            : 16 bytes ]  AES-GCM authentication tag
[ ciphertext     : M bytes  ]  AES-256-GCM of serialised payload (§10.2)
```

### 10.2 Sealed Payload

The plaintext inside the AES-GCM ciphertext contains the minimum state required to resume the evidence chain:

| Field | Type | Description |
| :--- | :--- | :--- |
| SessionID | `[36]u8` | UUID of the original session |
| BootstrapNonce | `[32]u8` | Original nonce from segment 0; replayed in `BUNDLE_HEADER` on resume |
| SegmentIndex | `u32` LE | Index of the next segment to be created on resume |
| LastSeq | `u64` LE | Sequence number of the last committed EVIDENCE packet |
| LastEvidenceL1Hash | `[32]u8` | L1Hash of the last committed EVIDENCE packet; becomes `PrevL1Hash` of the first packet in the resumed segment |
| TemporalProofHash | `[32]u8` (optional) | SHA-256 of the full wire bytes of the `TEMPORAL_PROOF` packet at sequence `LastSeq+1`. Present if and only if the enclave emitted a conformant `TEMPORAL_PROOF` packet before this checkpoint. |

The Ed25519 signing keypair MUST NOT be included in the sealed payload. Each resumed segment generates a fresh keypair bound to a new attestation quote.

**`SegmentIndex` is an audit convenience field, not a security verification input.** A verifier MUST NOT rely on `SegmentIndex` alone to establish ordering or detect gaps; the L1 hash chain (`LastEvidenceL1Hash` → `PrevL1Hash` of the first resumed packet) and `seq` are the normative ordering mechanism. `SegmentIndex` allows human audit tooling to label and count segments without traversing the full hash chain. A conformant verifier MUST accept a sealed payload whose `SegmentIndex` is monotonically increasing across checkpoints but MAY treat a non-monotonic value as a warning rather than a hard rejection, since the hash chain is sufficient to detect any actual evidence-ordering attack.

### 10.3 Checkpoint Timing

The enclave MUST write a sealed checkpoint synchronously after each successful EVIDENCE emission, before returning acknowledgment to the agent. A crash between two evidence windows loses at most the in-flight window opened since the last checkpoint.

The TERMINATE path SHOULD write a final checkpoint in the same format. No separate terminal-seal format is defined.

---

## 11. Simulation Mode

When TEE hardware is absent (e.g. development environments), an APEX-compliant runtime MAY operate in simulation mode:

- AttestationDoc is a 96-byte placeholder (`0xAA`-filled)
- PCR0 = `0xAA…AA` (48 bytes)
- All hash chain and signature operations remain identical

Simulation-mode bundles MUST be clearly marked. An APEX verifier MUST reject simulation-mode bundles when hardware attestation is required (e.g. prior to settlement).

---

## 12. Security Considerations

| Threat | Mitigation |
|:---|:---|
| Binary swap on host | PCR0 measurement binds the running image; a swapped binary changes PCR0 and fails Step 2 |
| Log tampering by host | L1 hash chain is hardware-signed; any gap or alteration breaks chain continuity in Step 4 |
| Cross-session replay | SessionID is included in every packet signature scope (Step 5) |
| False PCR extraction | CBOR map walk (Step 2) prevents byte-scan false matches across map entries |
| Key persistence attack | Ed25519 keypair is not persisted across hibernate/resume (§10) |
| Settlement detachment | TerminalDigest is bound in both the Bundle Seal and Settlement Block signatures (Step 8) |
| Short CBOR slice | Verifiers MUST bounds-check all CBOR bstr reads; a truncated document MUST fail, not yield a short slice |
| ECDSA signature truncation | Settlement signatures MUST be validated for correct length before r/s extraction |
| Input-channel attestation (known gap) | APEX attests the output side of process attestation: what the agent produced. Input-channel attestation (verifying that inputs were not synthetically replayed) is out of scope for v2.x and is a known gap for adversarial input replay on owned hardware. |
| `SpecVersion` outside `BundleHash` preimage (known gap) | `BundleHeader.SpecVersion` is not included in the `BundleHash` preimage (§7). A targeted tamper that flips only the `SpecVersion` byte — leaving all other fields intact — causes the verifier to select the wrong `BootstrapNonce` or `BundleHash` formula and fail at Steps 3 or 7, producing a spurious rejection. This is not a bypass: a self-consistent forgery still requires a valid `SealSig` over the real `BundleHash`, which requires the enclave's Ed25519 key. Impact is denial-of-service against specific bundles (forced spurious rejection), not false acceptance. Tracked for a future revision; fix is to include `SpecVersion` in the `BundleHash` preimage, which constitutes a breaking wire-format change and requires a MAJOR or MINOR version bump. |
| Indirect prompt injection via external content | A malicious document, repository, or web page consumed by the agent may embed instructions targeting the agent's reasoning. APEX records what the agent decided with tamper-evidence; it does not prevent a poisoned input from producing a bad decision. Constrained dispatch (§15) is the architectural mitigation: if the agent's action surface is limited to registered functions, injected instructions cannot invoke capabilities outside the manifest regardless of how the agent was manipulated. Constrained mode reduces the blast radius of a successful injection to the declared function set. |
| Stale sealed-state replay under partition | An attacker forces a crash during a network partition (S_D→S_F in the session lifecycle), then replays a stale sealed checkpoint on RESUME. The KMS will unseal it (the PCR measurement is valid). Mitigation: the `TEMPORAL_PROOF` packet (`0x09`) at each hibernate boundary bounds the replay window to the Argon2id wall-clock cost; an attacker cannot replay a stale checkpoint faster than the memory-hard function allows. **Conformance caveat:** mitigation requires `p = 1` enforcement at Step 11. A non-conformant implementation that accepts `p > 1` reduces the sequential work bound proportionally. Full KMS-layer anti-replay (rejecting any RESUME whose sealed sequence number was already seen) remains a defence-in-depth complement and a v3.x candidate. |

### 12.1 BN254 Advisory (SP1 Dependency, Classical — Not Quantum)

On December 6, 2026, the Ethereum Foundation (Justin Drake, Antonio Sanso) published a security
advisory stating BN254 "should now be treated as insecure, including against classical,
non-quantum attackers." No technical mechanism, CVE, or paper has been published alongside the
advisory as of this writing. This is unrelated to the lattice/quantum concerns tracked in §13.5;
BN254's weakness is classical and curve-specific (its known thin embedding-degree/discrete-log
margin), not a lattice assumption.

**Exposure:** APEX itself does not use BN254 for any of its three Ed25519 signature surfaces
(§13.1). BN254 enters the dependency tree transitively through SP1, the zkVM used for policy-
compliance proofs (`p3-bn254-fr`, `slop-bn254`). As of v2.10.0, APEX's host code invokes SP1's
`.compressed()` proof mode only; `p3-bn254-fr`/`slop-bn254` are used solely as BN254's scalar
field (Fr) for FRI-based recursive proof compression — polynomial arithmetic secured by hash
collision-resistance, not by BN254's pairing operation. The pairing-dependent path the EF
advisory concerns (Groth16/PLONK, via `sp1-recursion-gnark-ffi`, used for cheap on-chain/EVM
verification) is present in the dependency tree but is never invoked by APEX's host code.

**Conformance requirement:** APEX implementations MUST NOT enable SP1's `.groth16()` or
`.plonk()` proof modes for on-chain/EVM verification without first re-assessing this advisory;
those modes rely on BN254's pairing structure and are squarely in scope for the weakness the EF
advisory describes. The `.compressed()` path used in v2.10.0 is not implicated by this advisory
under current cryptographic understanding, but no public technical writeup exists yet to confirm
that with certainty.

**Monitoring:** Track the Ethereum Foundation's follow-up technical disclosure ("A security
warning about the BN254 curve," blog.ethereum.org, Dec 6 2026) and SP1/Succinct's own response.
If a concrete mechanism is published that extends beyond pairing operations to BN254's
scalar-field arithmetic generally, this assessment MUST be revisited.

---

## 13. Post-Quantum Migration Path

### 13.1 Exposure

APEX uses Ed25519 (Curve25519) at three points:

| Surface | Usage | Forgery consequence |
| :--- | :--- | :--- |
| Evidence packet signatures | Signs the 161-byte scope per packet | Fabricated audit trail |
| BundleSeal signature | Signs BundleHash over TerminalDigest | False proof of clean termination |
| SettlementSig | Signs 152-byte APXT scope | **Redirected funds** |

Ed25519 is an elliptic curve scheme. Shor's algorithm breaks the elliptic curve discrete
logarithm problem on a sufficiently capable quantum computer; the curve choice (Curve25519
vs secp256k1) does not affect this exposure.

**What is already quantum-resistant:**

The L1/L2 hash chain, TerminalDigest, BundleHash, and bootstrap nonce are all SHA-256.
SHA-256 provides approximately 128 bits of quantum security under Grover's algorithm —
adequate at current projections. The protocol skeleton survives post-quantum migration intact;
only the three signature surfaces above require replacement.

### 13.2 Migration Target

| Scheme | Standard | Basis | Sig size | Status |
| :--- | :--- | :--- | :--- | :--- |
| ML-DSA | NIST FIPS 204 (2024) | Lattice (Module-LWE) | ~2.4–4.6 KB | Co-primary: preferred when sig size is acceptable |
| SPHINCS+ | NIST FIPS 205 (2024) | Hash (Merkle tree) | ~8–50 KB | Co-primary: preferred when hedging lattice assumptions |

Both schemes are NIST-standardized and suitable for all three signature surfaces. The choice
between them is a deployment-time decision, not a protocol decision; APEX v3.0.0 will
accommodate either. Implementations SHOULD NOT treat ML-DSA as the unconditional default
given active cryptographic scrutiny of lattice assumptions (see §13.5 below).

The signed scope format changes in width, not structure. The 161-byte evidence packet scope,
152-byte APXT settlement scope, and 32-byte BundleHash input remain structurally unchanged;
only the signature bytes appended to each grow. A MAJOR version bump (v3.0.0) handles the
transition cleanly; v2.x and v3.x bundles are distinguishable by the version field in the
Bundle Header.

Hybrid signatures are the recommended transitional approach; both signatures must verify.
The recommended hybrid pairing depends on the operator's lattice risk posture:

- **Conservative posture (hedge lattice risk):** Ed25519 + SPHINCS+
- **Standard posture:** Ed25519 + ML-DSA

Operators in regulated environments or running long-lived settlement records SHOULD adopt
the conservative posture until CIRG's full assessment (§13.5) is published.

### 13.3 Migration Priority

Replace in this order:

1. **SettlementSig:** financial forgery risk. An attacker who breaks the session keypair can redirect an in-flight settlement. This is the highest-value target and the first surface to harden.
2. **BundleSeal signature:** proof-of-termination forgery risk. A forged BundleSeal breaks the clean-termination guarantee that `POST /terminate` relies on.
3. **Evidence packet signatures:** audit trail forgery risk. Lower urgency because the L1 hash chain itself is quantum-resistant; a forged packet signature alone does not let an attacker alter the hash chain without detection.

### 13.4 Timeline Guidance

NIST, Google, and Cloudflare have each named 2029 as the target completion date for
post-quantum migration. The US government (NSA/NIST) currently specifies 2035 as the
deadline for retiring quantum-vulnerable cryptography in federal use; this date is widely
regarded as a floor, not a ceiling.

APEX implementations targeting regulated environments or long-lived settlement records
SHOULD begin planning SettlementSig migration no later than 2028 to allow adequate
verification tooling and key infrastructure lead time.

Implementations SHOULD NOT begin ML-DSA production integration until CIRG's full
assessment is published (§13.5). SPHINCS+ carries no such hold; operators can begin
SPHINCS+ migration work now without waiting for CIRG's conclusion.

### 13.5 Lattice Risk Watch: CIRG

In late November 2026, the Cryptography Incident Review Group (CIRG), an independent
21-member panel including Dan Boneh (Stanford), Matthew Green (Johns Hopkins), Yael
Tauman Kalai and Vinod Vaikuntanathan (MIT), and others, was formed in response to
Anthropic research describing a theoretical quantum attack on lattice-based cryptography.

CIRG's initial assessment ("Initial Assessment of Anthropic's Findings on Lattice
Cryptography", November 30, 2026) is a preliminary finding; a full assessment is pending.

**Impact on APEX:** The current APEX v2.x production protocol uses Ed25519 (elliptic
curve, not lattice-based) and is unaffected. The planned ML-DSA migration target is
lattice-based and falls within the scope of CIRG's review. SPHINCS+ is hash-based with
no lattice dependency and is unaffected regardless of CIRG's outcome.

**Monitoring:** Track CIRG output at cirg.org. If CIRG's full assessment recommends
against deploying new lattice-based cryptography, APEX SHOULD designate SPHINCS+ as the
sole primary migration target, retire the ML-DSA path, and update the hybrid pairing
guidance in §13.2 accordingly.

---

## 14. Test Vectors

### §14.1 Scope and Notation

The following test vectors give a fully-worked single-packet session using
known synthetic inputs. A third-party implementer who can reproduce every
value independently has confirmed correct byte layout, correct endianness,
and correct hash chaining without running VAR.

**§14.9: Two-segment session with TEMPORAL_PROOF.** See §14.9 for the
fully-worked two-segment fixture covering `TEMPORAL_PROOF` (`0x09`),
`SESSION_RESUME` (`0x07`), `TemporalProofHash`, and the multi-segment
bundle seal.  The fixture shape is:

```text
SESSION_START[1] → EVIDENCE[2] → TEMPORAL_PROOF[3] → SESSION_RESUME[4] → SETTLEMENT_FINAL[5]
```

#### Notation

- `‖` denotes byte concatenation.
- All hex strings are lowercase, no spaces, unless formatted as byte blocks.
- `u64 LE` / `u32 LE` = little-endian unsigned integer.
- Values labelled **SYNTHETIC / TEST-ONLY** MUST NOT appear in production bundles.

> **Implementation note.** The VAR reference implementation
> (`src/runtime/shell.zig`) uses a **161-byte** signature scope (ActionType byte omitted).
> All magic bytes now use the `APX*` prefix (`APXE`, `APXB`, `APXS`, `APXP`).

---

### §14.2 Fixed Inputs

#### Ed25519 Signing Keypair (SYNTHETIC / TEST-ONLY)

| Field | Value |
|:------|:------|
| Seed (32 bytes) | `0000000000000000000000000000000000000000000000000000000000000000` |
| Public key (32 bytes) | `3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29` |

#### Platform Configuration Registers (SYNTHETIC, all-zero simulation)

| Register | Value (48 bytes) |
|:---------|:-----------------|
| PCR0 | `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| PCR1 | `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| PCR2 | `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| PCRCommitment | `81c611f35bff79491538b2f7cf201c7597a661a5c549633541c62bdc8af1613f` |

#### Session Identity

| Field | Value |
|:------|:------|
| SessionID (16 bytes) | `00000000000040008000000000000001` |
| BundleID (16 bytes) | `deadbeefdead40008000deadbeef0001` |
| AgentID (32 bytes) | `3f89a1b22305afcc23f99eeb2310bf4b1a1398aac586b5cd102feab8ebb90aa9` |
| CreatedAt (u64 LE ns) | `000057c07e681618` = 1735689600000000000 ns |

#### Attestation Document (SYNTHETIC, simulation mode §11)

96 bytes of `0xaa`, representing the placeholder attestation used in
simulation mode when Nitro hardware is absent:

```
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
  aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
```

#### Packet Payload

| Field | Value |
|:------|:------|
| Payload bytes | `68656c6c6f` (`hello`) |
| PayloadLen | 5 |
| ActionType | `01` (STREAM) |
| Sequence | 1 |

---

### §14.3 Bootstrap Nonce

```
BootstrapNonce = SHA-256(AttestationDoc ‖ SessionID)
```

| Input | Bytes | Hex |
|:------|------:|:----|
| AttestationDoc | 96 | `aaaaaaaaaaaaaaaa…` (96 × 0xaa) |
| SessionID | 16 | `00000000000040008000000000000001` |
| **BootstrapNonce** | **32** | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |

> **L1 chain genesis:** `L1[0] = BootstrapNonce`

---

### §14.4 L1 Hash After One Packet

```
L1[1] = SHA-256(L1[0] ‖ payload)
      = SHA-256(BootstrapNonce ‖ b"hello")
```

| Field | Value |
|:------|:------|
| L1[0] = BootstrapNonce | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| Payload (`hello`) | `68656c6c6f` |
| **L1[1]** | **`a231fcd1c04fef6e333954f22b311425d7d55ce3994b9a6d38a7cb72eedce64b`** |

---

### §14.5 L2 State Hash

Computed over a minimal terminal state (80 × 24, cursor at origin, empty cell grid):

```
L2 = SHA-256(format_version ‖ cursor_x ‖ cursor_y ‖ width ‖ height ‖ cell_digest)
```

| Component | Size | Value |
|:----------|-----:|:------|
| format_version (u8) | 1 | `01` |
| cursor_x (u16 LE) | 2 | `0000` |
| cursor_y (u16 LE) | 2 | `0000` |
| terminal_width (u16 LE = 80) | 2 | `5000` |
| terminal_height (u16 LE = 24) | 2 | `1800` |
| cell_digest = SHA-256(`""`) | 32 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| **L2Hash** | **32** | **`d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71`** |

---

### §14.6 Evidence Packet: 161-byte Signature Scope

The enclave signs this fixed-length 161-byte message:

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXE"`) | `41505845` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 1) | `0100000000000000` |
| 13 | 32 | PrevL1Hash (= BootstrapNonce) | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| 45 | 32 | L1Hash | `a231fcd1c04fef6e333954f22b311425d7d55ce3994b9a6d38a7cb72eedce64b` |
| 77 | 32 | L2Hash | `d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71` |
| 109 | 4 | PayloadLen (u32 LE = 5) | `05000000` |
| 113 | 32 | SHA-256(Payload) | `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` |
| 145 | 16 | SessionID | `00000000000040008000000000000001` |
| **161** | | **total** | |

Full scope (161 bytes):

```
  41 50 58 45 01 01 00 00 00 00 00 00 00 b7 51 e7
  86 08 6c 23 13 51 23 cf 48 6a d4 63 34 9f eb e3
  08 f9 c5 4c 58 c0 44 78 a4 53 af 0e 63 a2 31 fc
  d1 c0 4f ef 6e 33 39 54 f2 2b 31 14 25 d7 d5 5c
  e3 99 4b 9a 6d 38 a7 cb 72 ee dc e6 4b d4 16 43
  42 44 a2 ce 82 76 e6 f3 d7 2c c5 3f 95 3f 5e 3f
  58 1f 2e 68 62 e5 e3 6f ad be 10 ab 71 05 00 00
  00 2c f2 4d ba 5f b0 a3 0e 26 e8 3b 2a c5 b9 e2
  9e 1b 16 1e 5c 1f a7 42 5e 73 04 33 62 93 8b 98
  24 00 00 00 00 00 00 40 00 80 00 00 00 00 00 00
  01
```

#### Packet Signature

```
Signature = Ed25519_Sign(signing_key, scope_161)
```

| Field | Value |
|:------|:------|
| Signature (64 bytes) | `aacb74fddf9bd1c4d759a600e080f1fb3798793dfa18adb701236c823c487dddf86a08920340f62d3b4f1e0e64873f36be633a1fa44bf2659ef3b4680d6c2200` |

---

### §14.7 Terminal Digest and Bundle Seal

Single-packet session; TerminalDigest covers exactly one signature.

```
TerminalDigest = SHA-256(Packet[1].Signature)
BundleHash     = SHA-256("APXB" ‖ SessionID ‖ BootstrapNonce ‖ SigningPub ‖ TerminalDigest)
SealSig        = Ed25519_Sign(signing_key, BundleHash)
```

| Field | Value |
|:------|:------|
| Packet[1].Signature | `aacb74fddf9bd1c4d759a600e080f1fb3798793dfa18adb701236c823c487dddf86a08920340f62d3b4f1e0e64873f36be633a1fa44bf2659ef3b4680d6c2200` |
| **TerminalDigest** | **`e413a0e508a058ecd6238aa23176fc3624c85be8d5cb559f3b8b3e0ea5897258`** |
| `"APXB"` prefix | `41505842` |
| SessionID | `00000000000040008000000000000001` |
| BootstrapNonce | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| SigningPub | `3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29` |
| **BundleHash** | **`a8de27e18199d9f823f7de3ddc4c3acb93a8380fccfe3ab4b0224d1850aa649b`** |
| **SealSig** | **`78c98301f221dde4cc569a9ddffeceaba60080491437c27aad94ca9efd2ae288d055b4e7ed26880ea978bdf485ab393dafbe79c2a32f874a0f7b71c1b8029806`** |

---

### §14.8 Summary

A compliant implementation MUST produce these exact values given the inputs in §14.2:

| Value | Expected |
|:------|:---------|
| BootstrapNonce | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| L1[1] | `a231fcd1c04fef6e333954f22b311425d7d55ce3994b9a6d38a7cb72eedce64b` |
| L2Hash | `d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71` |
| Packet[1].Signature | `aacb74fddf9bd1c4d759a600e080f1fb3798793dfa18adb701236c823c487dddf86a08920340f62d3b4f1e0e64873f36be633a1fa44bf2659ef3b4680d6c2200` |
| TerminalDigest | `e413a0e508a058ecd6238aa23176fc3624c85be8d5cb559f3b8b3e0ea5897258` |
| BundleHash | `a8de27e18199d9f823f7de3ddc4c3acb93a8380fccfe3ab4b0224d1850aa649b` |
| SealSig | `78c98301f221dde4cc569a9ddffeceaba60080491437c27aad94ca9efd2ae288d055b4e7ed26880ea978bdf485ab393dafbe79c2a32f874a0f7b71c1b8029806` |

---

## §14.9 Two-Segment Session: TEMPORAL_PROOF and SESSION_RESUME

### §14.9.1 Scope

This section extends §14 with a minimal two-segment session exercising:

- `SESSION_START` (0x06): first packet, empty payload
- `TEMPORAL_PROOF` (0x09): 137-byte APXP scope, Argon2id SWF
- `SESSION_RESUME` (0x07): 93-byte APXS scope, segment-2 keypair
- Multi-segment `TerminalDigest` and `BundleHash`
- `SETTLEMENT_FINAL` block (`APXT`) over the four-packet digest

Segment 1 uses **Keypair A** (seed = `0x00 × 32`).
Segment 2 uses **Keypair B** (seed = `0x01 × 32`), a fresh per-segment
keypair; Keypair A is not persisted across the hibernate boundary.

All §14.2 fixed inputs (SessionID, BundleID, AttestationDoc,
L2Hash) carry over unchanged.

---

### §14.9.2 Additional Fixed Inputs

#### Ed25519 Keypair B (Segment 2, SYNTHETIC / TEST-ONLY)

| Field | Value |
|:------|:------|
| Seed (32 bytes) | `0101010101010101010101010101010101010101010101010101010101010101` |
| Public key (32 bytes) | `8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c` |

---

### §14.9.3 L1 Chain: Five Steps

```
L1[0] = BootstrapNonce
L1[1] = SHA-256(L1[0] ‖ b"")        — SESSION_START (empty payload)
L1[2] = SHA-256(L1[1] ‖ b"hello")   — EVIDENCE
L1[3] = SHA-256(L1[2] ‖ ArgonOutput) — TEMPORAL_PROOF
         L1[3] = prev_stream_hash = stream_hash at SESSION_RESUME time
```

| Hash | Value |
|:-----|:------|
| L1[0] (BootstrapNonce) | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| L1[1] | `e45c897ebe0fe84f41fb3fedda6b69e8e01c99dfc23eb58bb4433069a600a16c` |
| L1[2] | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` |
| L1[3] | `f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f` |

---

### §14.9.4 Packet 1: SESSION_START

ActionType `0x06`. Payload is empty (`PayloadLen = 0`). Uses the standard
161-byte APXE scope (§5.5) with `SHA-256(b"")` in the payload-hash field.

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXE"`) | `41505845` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 1) | `0100000000000000` |
| 13 | 32 | PrevL1Hash (= BootstrapNonce) | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| 45 | 32 | L1Hash (= L1[1]) | `e45c897ebe0fe84f41fb3fedda6b69e8e01c99dfc23eb58bb4433069a600a16c` |
| 77 | 32 | L2Hash | `d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71` |
| 109 | 4 | PayloadLen (u32 LE = 0) | `00000000` |
| 113 | 32 | SHA-256(b"") | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 145 | 16 | SessionID | `00000000000040008000000000000001` |
| **161** | | **total** | |

Full scope (161 bytes):

```
  41 50 58 45 01 01 00 00 00 00 00 00 00 b7 51 e7
  86 08 6c 23 13 51 23 cf 48 6a d4 63 34 9f eb e3
  08 f9 c5 4c 58 c0 44 78 a4 53 af 0e 63 e4 5c 89
  7e be 0f e8 4f 41 fb 3f ed da 6b 69 e8 e0 1c 99
  df c2 3e b5 8b b4 43 30 69 a6 00 a1 6c d4 16 43
  42 44 a2 ce 82 76 e6 f3 d7 2c c5 3f 95 3f 5e 3f
  58 1f 2e 68 62 e5 e3 6f ad be 10 ab 71 00 00 00
  00 e3 b0 c4 42 98 fc 1c 14 9a fb f4 c8 99 6f b9
  24 27 ae 41 e4 64 9b 93 4c a4 95 99 1b 78 52 b8
  55 00 00 00 00 00 00 40 00 80 00 00 00 00 00 00
  01
```

| Field | Value |
|:------|:------|
| **Sig[1]** | **`99fddb38d80c8fc9497bd174b1890bda8c6f443962eb2073055ff91a11c96a5526fa07dc6bb50bf6aa9f56e7b189f01d7be8390c6b4aef75c66ee897b419bc0f`** |

---

### §14.9.5 Packet 2: EVIDENCE

ActionType `0x01` (STREAM). Payload `"hello"` (5 bytes). Same 161-byte
APXE scope as §14.6 but with updated PrevL1Hash and L1Hash.

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXE"`) | `41505845` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 2) | `0200000000000000` |
| 13 | 32 | PrevL1Hash (= L1[1]) | `e45c897ebe0fe84f41fb3fedda6b69e8e01c99dfc23eb58bb4433069a600a16c` |
| 45 | 32 | L1Hash (= L1[2]) | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` |
| 77 | 32 | L2Hash | `d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71` |
| 109 | 4 | PayloadLen (u32 LE = 5) | `05000000` |
| 113 | 32 | SHA-256(`"hello"`) | `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` |
| 145 | 16 | SessionID | `00000000000040008000000000000001` |
| **161** | | **total** | |

Full scope (161 bytes):

```
  41 50 58 45 01 02 00 00 00 00 00 00 00 e4 5c 89
  7e be 0f e8 4f 41 fb 3f ed da 6b 69 e8 e0 1c 99
  df c2 3e b5 8b b4 43 30 69 a6 00 a1 6c 68 b3 9d
  a0 21 3e b4 ef 7a cc 70 82 a6 89 fd df 3c d7 5b
  31 51 24 f7 89 b1 54 30 36 c6 e8 2a 8f d4 16 43
  42 44 a2 ce 82 76 e6 f3 d7 2c c5 3f 95 3f 5e 3f
  58 1f 2e 68 62 e5 e3 6f ad be 10 ab 71 05 00 00
  00 2c f2 4d ba 5f b0 a3 0e 26 e8 3b 2a c5 b9 e2
  9e 1b 16 1e 5c 1f a7 42 5e 73 04 33 62 93 8b 98
  24 00 00 00 00 00 00 40 00 80 00 00 00 00 00 00
  01
```

| Field | Value |
|:------|:------|
| **Sig[2]** | **`7e6f6c36ada44432f630198ee95d17640bd7799551af965a69c63fc88e00aa3ee12e1a39ce02d21a5f1380a032b99a09fcd8fd37dcfa06cd6defd90e38638e04`** |

---

### §14.9.6 Packet 3: TEMPORAL_PROOF

ActionType `0x09`. Emitted at the hibernate boundary, immediately before
the sealed checkpoint (§9.5). Uses a 137-byte **APXP** scope, distinct
from the APXE scope, to prevent cross-packet signature confusion.

**Argon2id input derivation** (56 bytes):

```
argon_input = LastEvidenceL1Hash ‖ SessionID ‖ Sequence (u64 LE)
            = L1[2] ‖ SessionID ‖ 0x0300000000000000
```

| Component | Bytes | Value |
|:----------|------:|:------|
| L1[2] (LastEvidenceL1Hash) | 32 | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` |
| SessionID | 16 | `00000000000040008000000000000001` |
| Sequence (u64 LE = 3) | 8 | `0300000000000000` |
| **argon_input (56 bytes)** | | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` `000000000000400080000000000000010300000000000000` |

**Argon2id parameters:** m=65536, t=3, p=1, salt=`APEX_SWFv1\x00\x00\x00\x00\x00\x00` (16 bytes)

| Field | Value |
|:------|:------|
| **ArgonOutput (32 bytes)** | **`32a4a37d9f56d5027485b38fc65e5865698cab7379d56b6c4f44763dfd2e5f3f`** |

**L1 chain advance:**

```
L1[3] = SHA-256(L1[2] ‖ ArgonOutput)
      = SHA-256(68b39da0... ‖ 32a4a37d...)
      = f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f
```

**TEMPORAL_PROOF signature scope (137 bytes, APXP magic):**

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXP"`) | `41505850` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 3) | `0300000000000000` |
| 13 | 32 | PrevL1Hash (= L1[2]) | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` |
| 45 | 32 | L1Hash (= L1[3]) | `f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f` |
| 77 | 32 | ArgonOutput | `32a4a37d9f56d5027485b38fc65e5865698cab7379d56b6c4f44763dfd2e5f3f` |
| 109 | 4 | m (u32 LE = 65536) | `00000100` |
| 113 | 4 | t (u32 LE = 3) | `03000000` |
| 117 | 4 | p (u32 LE = 1) | `01000000` |
| 121 | 16 | SessionID | `00000000000040008000000000000001` |
| **137** | | **total** | |

Full scope (137 bytes):

```
  41 50 58 50 01 03 00 00 00 00 00 00 00 68 b3 9d
  a0 21 3e b4 ef 7a cc 70 82 a6 89 fd df 3c d7 5b
  31 51 24 f7 89 b1 54 30 36 c6 e8 2a 8f f9 72 ac
  03 2f ff 65 74 0d ee 0b e8 39 b8 6c 55 28 16 1c
  39 3c e2 98 f9 cc 4e 96 11 f4 06 ba 1f 32 a4 a3
  7d 9f 56 d5 02 74 85 b3 8f c6 5e 58 65 69 8c ab
  73 79 d5 6b 6c 4f 44 76 3d fd 2e 5f 3f 00 00 01
  00 03 00 00 00 01 00 00 00 00 00 00 00 00 00 40
  00 80 00 00 00 00 00 00 01
```

| Field | Value |
|:------|:------|
| **Sig[3]** | **`61cd5040de303e9a595faae5a431a386220d61d09f1b22d3beef915bbf90d15b8cf506fb908bda94f3fbe476991a6ab876efde08fb6bf1efaa067c976d12b305`** |

**Wire line and TemporalProofHash:**

The full wire-format line emitted by the runtime and stored in `sig_log`:

```
TEMPORAL_PROOF:prev_stream=68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f:stream=f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f:proof=32a4a37d9f56d5027485b38fc65e5865698cab7379d56b6c4f44763dfd2e5f3f:m=65536:t=3:p=1:sig=61cd5040de303e9a595faae5a431a386220d61d09f1b22d3beef915bbf90d15b8cf506fb908bda94f3fbe476991a6ab876efde08fb6bf1efaa067c976d12b305:seq=3
```

```
TemporalProofHash = SHA-256(wire_line_bytes)
                 = 4c1931a50e49569bfaf6f55e01e919ce73666d4c55cadc23b3cba340a1ecf90f
```

This value is stored in the sealed payload `TemporalProofHash` field (§10.2).

---

### §14.9.7 Packet 4: SESSION_RESUME

ActionType `0x07`. First packet of segment 2. Signed with **Keypair B**.

At the start of segment 2, the sealed payload is restored: both `stream_hash`
and `prev_stream_hash` equal `L1[3]` (TEMPORAL_PROOF left them identical).
Therefore `PrevL1Hash == L1Hash == L1[3]` in this packet.

**SESSION_RESUME signature scope (93 bytes, APXS magic):**

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXS"`) | `41505853` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 4) | `0400000000000000` |
| 13 | 32 | PrevL1Hash (= L1[3]) | `f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f` |
| 45 | 32 | L1Hash (= L1[3]) | `f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f` |
| 77 | 16 | SessionID | `00000000000040008000000000000001` |
| **93** | | **total** | |

Full scope (93 bytes):

```
  41 50 58 53 01 04 00 00 00 00 00 00 00 f9 72 ac
  03 2f ff 65 74 0d ee 0b e8 39 b8 6c 55 28 16 1c
  39 3c e2 98 f9 cc 4e 96 11 f4 06 ba 1f f9 72 ac
  03 2f ff 65 74 0d ee 0b e8 39 b8 6c 55 28 16 1c
  39 3c e2 98 f9 cc 4e 96 11 f4 06 ba 1f 00 00 00
  00 00 00 40 00 80 00 00 00 00 00 00 01
```

| Field | Value |
|:------|:------|
| **Sig[4]** | **`53fd25c6e94c31e7c991c4f1e0183fa285c587b8f451ba205d19fae2d16e2944b68e2a47bdfda7a250b7a970d39f61f730707a157031f9e500811bbfdc5aeb06`** |

---

### §14.9.8 Terminal Digest: Four-Packet Two-Segment Session

```
TerminalDigest = SHA-256(Sig[1] ‖ Sig[2] ‖ Sig[3] ‖ Sig[4])
```

> **Order is binding.** Concatenation is in ascending sequence order. Any
> permutation produces a different digest and MUST be rejected.

| Field | Value |
|:------|:------|
| Sig[1] (SESSION_START) | `99fddb38d80c8fc9497bd174b1890bda8c6f443962eb2073055ff91a11c96a5526fa07dc6bb50bf6aa9f56e7b189f01d7be8390c6b4aef75c66ee897b419bc0f` |
| Sig[2] (EVIDENCE) | `7e6f6c36ada44432f630198ee95d17640bd7799551af965a69c63fc88e00aa3ee12e1a39ce02d21a5f1380a032b99a09fcd8fd37dcfa06cd6defd90e38638e04` |
| Sig[3] (TEMPORAL_PROOF) | `61cd5040de303e9a595faae5a431a386220d61d09f1b22d3beef915bbf90d15b8cf506fb908bda94f3fbe476991a6ab876efde08fb6bf1efaa067c976d12b305` |
| Sig[4] (SESSION_RESUME) | `53fd25c6e94c31e7c991c4f1e0183fa285c587b8f451ba205d19fae2d16e2944b68e2a47bdfda7a250b7a970d39f61f730707a157031f9e500811bbfdc5aeb06` |
| **TerminalDigest** | **`25d82d7967728c23910c9c29a49b7be3076df3ea57565365eb048197c2d58a22`** |

---

### §14.9.9 Bundle Seal: Two-Segment Session

The bundle seal uses **Keypair B** (the final segment's keypair) and the
final segment's public key (`PubB`) in the BundleHash computation.

```
BundleHash = SHA-256("APXB" ‖ SessionID ‖ BootstrapNonce ‖ PubB ‖ TerminalDigest)
SealSig    = Ed25519_Sign(keypair_B, BundleHash)
```

| Field | Value |
|:------|:------|
| `"APXB"` prefix | `41505842` |
| SessionID | `00000000000040008000000000000001` |
| BootstrapNonce | `b751e786086c23135123cf486ad463349febe308f9c54c58c04478a453af0e63` |
| PubB (segment-2 public key) | `8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c` |
| TerminalDigest | `25d82d7967728c23910c9c29a49b7be3076df3ea57565365eb048197c2d58a22` |
| **BundleHash** | **`a73c9d4c36dd5ab879d00020a2d9f3ffec3bff628eb27fff14c284cc1477e85f`** |
| **SealSig** | **`5117b5ef8503d0b70982d9d517064881ae540e337953ad5240071928157c4c89ce11e4a95d88865ca044e939b01999cd70d2d05c757701180ece1b64e9c04206`** |

---

### §14.9.10 Settlement Block: APXT Signature Scope

The 152-byte settlement scope uses the same structure as §15.7 but over the
four-packet `TerminalDigest`. Signed by **Keypair B**.

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 16 | EscrowID | `deadbeefdead40008000deadbeef0001` |
| 16 | 32 | Amount (decimal, zero-padded) | `3130303030303000000000000000000000000000000000000000000000000000` |
| 48 | 8 | Currency (space-padded) | `5553444320202020` |
| 56 | 64 | Recipient (zero-padded) | `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| 120 | 32 | TerminalDigest | `25d82d7967728c23910c9c29a49b7be3076df3ea57565365eb048197c2d58a22` |
| **152** | | **total** | |

```
SettlementSig = Ed25519_Sign(keypair_B, settle_scope_152)
```

| Field | Value |
|:------|:------|
| **SettlementSig** | **`a12dbb03b2ee89eb2bb200a8212b8523667c291431c7d244270dc4a3499542dbfb161771d15b6fbf0d492c98c950fdc981fe5ab61ddc5ef14f6b0ab77d52c601`** |

---

### §14.9.11 Summary

A compliant implementation MUST produce these exact values given the §14.2
inputs and the §14.9.2 additional inputs:

| Value | Expected |
|:------|:---------|
| L1[1] (after SESSION_START) | `e45c897ebe0fe84f41fb3fedda6b69e8e01c99dfc23eb58bb4433069a600a16c` |
| L1[2] (after EVIDENCE) | `68b39da0213eb4ef7acc7082a689fddf3cd75b315124f789b1543036c6e82a8f` |
| ArgonOutput | `32a4a37d9f56d5027485b38fc65e5865698cab7379d56b6c4f44763dfd2e5f3f` |
| L1[3] (after TEMPORAL_PROOF) | `f972ac032fff65740dee0be839b86c5528161c393ce298f9cc4e9611f406ba1f` |
| TemporalProofHash | `4c1931a50e49569bfaf6f55e01e919ce73666d4c55cadc23b3cba340a1ecf90f` |
| Sig[1] SESSION_START | `99fddb38d80c8fc9497bd174b1890bda8c6f443962eb2073055ff91a11c96a5526fa07dc6bb50bf6aa9f56e7b189f01d7be8390c6b4aef75c66ee897b419bc0f` |
| Sig[2] EVIDENCE | `7e6f6c36ada44432f630198ee95d17640bd7799551af965a69c63fc88e00aa3ee12e1a39ce02d21a5f1380a032b99a09fcd8fd37dcfa06cd6defd90e38638e04` |
| Sig[3] TEMPORAL_PROOF | `61cd5040de303e9a595faae5a431a386220d61d09f1b22d3beef915bbf90d15b8cf506fb908bda94f3fbe476991a6ab876efde08fb6bf1efaa067c976d12b305` |
| Sig[4] SESSION_RESUME | `53fd25c6e94c31e7c991c4f1e0183fa285c587b8f451ba205d19fae2d16e2944b68e2a47bdfda7a250b7a970d39f61f730707a157031f9e500811bbfdc5aeb06` |
| TerminalDigest | `25d82d7967728c23910c9c29a49b7be3076df3ea57565365eb048197c2d58a22` |
| BundleHash | `a73c9d4c36dd5ab879d00020a2d9f3ffec3bff628eb27fff14c284cc1477e85f` |
| SealSig | `5117b5ef8503d0b70982d9d517064881ae540e337953ad5240071928157c4c89ce11e4a95d88865ca044e939b01999cd70d2d05c757701180ece1b64e9c04206` |
| SettlementSig | `a12dbb03b2ee89eb2bb200a8212b8523667c291431c7d244270dc4a3499542dbfb161771d15b6fbf0d492c98c950fdc981fe5ab61ddc5ef14f6b0ab77d52c601` |

---

### §14.9.12 ECR Computation

Applying Step 12 to the §14.9 bundle:

| Symbol | Value | Derivation |
| :--- | :--- | :--- |
| K | 1 | One SESSION_RESUME packet (Seq = 4) → one hibernate boundary |
| K_tp | 1 | Step 11 Rule A passes at Seq = 3 (TEMPORAL_PROOF present and valid) |
| **ECR** | **1.0** | K_tp / K = 1 / 1 |

For reference: the §14 base fixture is a single-segment session (K = 0), so ECR = **1.0** vacuously.

A hypothetical two-segment bundle identical to §14.9 but with the TEMPORAL_PROOF packet absent (Rule B path) would yield K = 1, K_tp = 0, ECR = **0.0**, and the settlement step would FAIL per Rule B.3.

---

## 15. Constrained Dispatch Protocol

### 15.1 Overview

APEX bundles operate in one of two modes, determined by the `AllowedFunctionsHash` field in the Bundle Header (§3.2):

- **Unconstrained mode** (`AllowedFunctionsHash` zero-filled): the enclave attests what the agent did. The agent's action surface is defined outside the bundle. This is the v2.7 behavioral equivalent and remains valid for v2.8+ bundles.
- **Constrained mode** (`AllowedFunctionsHash` non-zero): the agent's action surface is a first-class commitment in the bundle. The enclave enforces the allowlist at dispatch time. A verifier can confirm not only what the agent did, but that it was physically incapable of calling functions outside the declared set during this session.

The security guarantee of constrained mode: given a valid v2.8+ bundle with non-zero `AllowedFunctionsHash`, a verifier can assert that any function call outside the manifest would have been rejected by the enclave before producing an evidence packet, not merely that no such call was recorded.

### 15.2 Function Manifest

The Function Manifest is the canonical description of the allowlist. It is a UTF-8 document with one function name per line, sorted in lexicographic (byte) order, with a trailing newline. No blank lines, no comments, no whitespace padding around names.

Example:
```
deny
pay
sign
verify
```

The `AllowedFunctionsHash` in the Bundle Header MUST equal `SHA-256(manifest_bytes)` where `manifest_bytes` is the UTF-8 encoding of the complete manifest.

Function names MUST be non-empty, MUST consist only of printable ASCII characters, and MUST NOT contain whitespace. Maximum name length is 64 bytes. A manifest with duplicate names, names that violate these constraints, or names not in sorted order MUST be rejected by verifiers.

### 15.3 Enclave Enforcement (Normative)

At session initialization, before processing any agent call, the enclave MUST:

1. Receive or derive the Function Manifest for this session.
2. Compute `AllowedFunctionsHash = SHA-256(manifest_bytes)`.
3. Include `AllowedFunctionsHash` in the BootstrapNonce derivation (§3.1). This locks the constraint commitment to the hardware attestation before the first agent action.
4. Emit `AllowedFunctionsHash` in the Bundle Header.

During session execution, the enclave MUST:

1. Reject any dispatch call whose `fn` value does not appear in the manifest. Rejected calls MUST NOT produce an evidence packet and MUST NOT advance the L1 hash chain.
2. Log rejected calls to stderr. The enclave MAY terminate the session on a rejected call at operator discretion; it MUST NOT silently succeed.

The enclave cannot selectively enforce the allowlist. Because `AllowedFunctionsHash` is committed in the BootstrapNonce (step 3), a bundle produced with a different manifest (or with enforcement bypassed) would fail Step 3 of the verification algorithm regardless of what the header claims.

### 15.4 Verifier Requirements

**Unconstrained bundles** (zero-filled `AllowedFunctionsHash`): verifiers MUST NOT fail verification solely because no constraint is declared. A verifier MAY emit a warning: `UNCONSTRAINED_SESSION`.

**Constrained bundles** (non-zero `AllowedFunctionsHash`): at Step 3.5 of the verification algorithm (§8), the verifier MUST:

1. Obtain the Function Manifest. Transport is not defined by this spec; acceptable sources include: an inline manifest block appended to the bundle (see §15.5), a manifest registry keyed by `AllowedFunctionsHash`, or out-of-band delivery.
2. Assert `SHA-256(manifest_bytes) == BundleHeader.AllowedFunctionsHash`. A mismatch MUST cause verification to fail.
3. For each EXEC packet in the Evidence Chain, assert the recorded function name appears in the manifest. An EXEC packet with an unregistered function name MUST cause verification to fail.

### 15.5 Manifest Block (Optional)

A manifest MAY be embedded in the bundle as a Manifest Block, positioned immediately after the Bundle Header and before the first Segment Header. Embedding the manifest makes the bundle self-contained for verification.

| Field | Type | Description |
|:---|:---|:---|
| Magic | `[4]u8` | `"APXM"` (`0x41 0x50 0x58 0x4D`) |
| ManifestLen | `u32` LE | Byte length of the manifest |
| Manifest | `[ManifestLen]u8` | UTF-8 function manifest (§15.2) |

A verifier that encounters an `APXM` block MUST verify it against `BundleHeader.AllowedFunctionsHash` before trusting its contents. The block is informational; the hash in the header is authoritative.

### 15.6 Trust Model Comparison

| Property | Unconstrained (v2.7 / v2.8 zero-hash) | Constrained (v2.8 non-zero hash) |
|:---|:---|:---|
| Tamper-evident record of what the agent did | ✓ | ✓ |
| Operator cannot modify the record after the fact | ✓ | ✓ |
| Any third party can verify the record independently | ✓ | ✓ |
| Declared function set committed in hardware at session start | — | ✓ |
| Agent cannot call functions outside the manifest | — | ✓ (enforced inside enclave) |
| Verifier can confirm agent operated within declared constraints | — | ✓ |
| Indirect prompt injection blast radius bounded by manifest | — | ✓ |

### 15.7 Relationship to Indirect Prompt Injection

A constrained session does not prevent a malicious input from influencing an agent's reasoning, but it bounds what the agent can do regardless of how it was influenced. An agent that processes a hostile document and is manipulated into attempting `fn: exfiltrate` will have that call rejected at the enclave boundary if `exfiltrate` is not in the manifest, and the rejection is not committed to the evidence chain.

This means:
- The evidence chain for a constrained session is a complete record of all *successful* function calls; by construction, every recorded call was within the declared allowlist.
- The absence of a function call from the evidence chain does not prove the agent never attempted it; it proves only that any attempt was rejected.
- For most agentic workflows, bounding the action surface is the correct security primitive. Detection of injection attempts is a separate problem and out of scope for this spec.

---

## 16. Settlement Block Test Vectors

### §15.1 Scope

§15 extends the §14 session by one additional evidence packet and a Settlement
Block.  The two-packet session verifies:

- TerminalDigest computation over **multiple** concatenated signatures
- Scope[2] byte layout for a packet with sequence > 1
- Settlement signature scope (152 bytes: `EscrowID ‖ Amount ‖ Currency ‖ Recipient ‖
  TerminalDigest`)

All §14.2 fixed inputs carry over unchanged.

---

### §15.2 Additional Fixed Inputs

#### Second Packet

| Field | Value |
|:------|:------|
| Payload bytes | `776f726c64` (`world`) |
| PayloadLen | 5 |
| ActionType | `01` (STREAM) |
| Sequence | 2 |

#### Settlement Block Inputs (SYNTHETIC / TEST-ONLY)

The settlement signature scope sizes match §6: EscrowID=16 bytes, Amount=32
bytes (decimal string zero-padded), Currency=8 bytes (space-padded).

| Field | Size | Value |
|:------|-----:|:------|
| EscrowID | 16 | `deadbeefdead40008000deadbeef0001` (BundleID from §14.2) |
| Amount | 32 | `31303030303030000000000000000000` `00000000000000000000000000000000` (ASCII `"1000000"`, zero-padded) |
| Currency | 8 | `5553444320202020` (ASCII `"USDC    "`, space-padded) |

---

### §15.3 L1 Chain Extension

```
L1[2] = SHA-256(L1[1] ‖ b"world")
```

| Field | Value |
|:------|:------|
| L1[1] (from §14) | `a231fcd1c04fef6e333954f22b311425d7d55ce3994b9a6d38a7cb72eedce64b` |
| Payload (`world`) | `776f726c64` |
| **L1[2]** | **`cd84b951c893096829a4c78ac9d3efc65f4dc9b3c3896df0653ea887d50142fe`** |

---

### §15.4 Scope[2]: 161-byte Signature Scope for Packet 2

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 4 | Magic (`"APXE"`) | `41505845` |
| 4 | 1 | FormatVer | `01` |
| 5 | 8 | Sequence (u64 LE = 2) | `0200000000000000` |
| 13 | 32 | PrevL1Hash (= L1[1]) | `a231fcd1c04fef6e333954f22b311425d7d55ce3994b9a6d38a7cb72eedce64b` |
| 45 | 32 | L1Hash (= L1[2]) | `cd84b951c893096829a4c78ac9d3efc65f4dc9b3c3896df0653ea887d50142fe` |
| 77 | 32 | L2Hash (same as §14) | `d416434244a2ce8276e6f3d72cc53f953f5e3f581f2e6862e5e36fadbe10ab71` |
| 109 | 4 | PayloadLen (u32 LE = 5) | `05000000` |
| 113 | 32 | SHA-256(Payload) | `486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7` |
| 145 | 16 | SessionID | `00000000000040008000000000000001` |
| **161** | | **total** | |

Full scope (161 bytes):

```
  41 50 58 45 01 02 00 00 00 00 00 00 00 a2 31 fc
  d1 c0 4f ef 6e 33 39 54 f2 2b 31 14 25 d7 d5 5c
  e3 99 4b 9a 6d 38 a7 cb 72 ee dc e6 4b cd 84 b9
  51 c8 93 09 68 29 a4 c7 8a c9 d3 ef c6 5f 4d c9
  b3 c3 89 6d f0 65 3e a8 87 d5 01 42 fe d4 16 43
  42 44 a2 ce 82 76 e6 f3 d7 2c c5 3f 95 3f 5e 3f
  58 1f 2e 68 62 e5 e3 6f ad be 10 ab 71 05 00 00
  00 48 6e a4 62 24 d1 bb 4f b6 80 f3 4f 7c 9a d9
  6a 8f 24 ec 88 be 73 ea 8e 5a 6c 65 26 0e 9c b8
  a7 00 00 00 00 00 00 40 00 80 00 00 00 00 00 00
  01
```

#### Packet 2 Signature

```
Sig[2] = Ed25519_Sign(signing_key, Scope[2])
```

| Field | Value |
|:------|:------|
| Sig[2] (64 bytes) | `1a5cefd8b7b320d582e6d763187b05b1ec499108f1d8d7357bc24a5c7b5e17982d460e8a6c7990e4458812f9ece7d2e18a3608b9a48d09b52b2f8fab47fcb402` |

---

### §15.5 Terminal Digest: Two-Packet Session

TerminalDigest covers all packet signatures in sequence order by concatenation.

```
TerminalDigest = SHA-256(Sig[1] ‖ Sig[2])
```

> **Order is binding.** `SHA-256(Sig[2] ‖ Sig[1])` produces a different digest
> and MUST be rejected.

| Field | Value |
|:------|:------|
| Sig[1] (from §14) | `aacb74fddf9bd1c4d759a600e080f1fb3798793dfa18adb701236c823c487dddf86a08920340f62d3b4f1e0e64873f36be633a1fa44bf2659ef3b4680d6c2200` |
| Sig[2] | `1a5cefd8b7b320d582e6d763187b05b1ec499108f1d8d7357bc24a5c7b5e17982d460e8a6c7990e4458812f9ece7d2e18a3608b9a48d09b52b2f8fab47fcb402` |
| **TerminalDigest** | **`b4d8cd5d6a7ecbe3ce8898bf111031fa70b3fd5426f9119cfa114d374236cc85`** |

The §14 single-packet TerminalDigest (`e413a0e5…`) MUST NOT match this value.

---

### §15.6 Bundle Seal: Two-Packet Session

```
BundleHash = SHA-256("APXB" ‖ SessionID ‖ BootstrapNonce ‖ SigningPub ‖ TerminalDigest)
SealSig    = Ed25519_Sign(signing_key, BundleHash)
```

| Field | Value |
|:------|:------|
| **BundleHash** | **`eda0949b09a795f5b0f8974079252e32210f5d9c21e30d9939842d7edfded5e7`** |
| **SealSig** | **`7a56c7866c0c20a74aafbd3dd675d299292bdebbad195067f8d362df2e149f3ca893808b4bd88ffb33eeb09d152e45132f839d5658dc56ec10b5aa3afb89e10c`** |

---

### §15.7 Settlement Block: APXT Signature Scope

The 152-byte settlement signature scope (`APXT`) is formed by concatenating five
fields in order, matching the Settlement Block wire format (§6):

| Offset | Size | Field | Value |
|-------:|-----:|:------|:------|
| 0 | 16 | EscrowID | `deadbeefdead40008000deadbeef0001` |
| 16 | 32 | Amount (decimal, zero-padded) | `3130303030303000000000000000000000000000000000000000000000000000` |
| 48 | 8 | Currency (space-padded) | `5553444320202020` |
| 56 | 64 | Recipient (zero-padded) | `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| 120 | 32 | TerminalDigest | `b4d8cd5d6a7ecbe3ce8898bf111031fa70b3fd5426f9119cfa114d374236cc85` |
| **152** | | **total** | |

```
SettlementSig = Ed25519_Sign(signing_key, settle_scope_152)
```

| Field | Value |
|:------|:------|
| **SettlementSig** | **`a92bf1a3be00fbc62d4e4d35d1d2afe5415b4367848a4874b81b3510cdc267f427cd936755fec72532851af5a6842fbca1464a29d0d867fa720893c2e1ba0a06`** |

---

### §15.8 Summary

A compliant implementation MUST produce these exact values given the §14.2
inputs plus the §15.2 additional inputs:

| Value | Expected |
|:------|:---------|
| L1[2] | `cd84b951c893096829a4c78ac9d3efc65f4dc9b3c3896df0653ea887d50142fe` |
| Sig[2] | `1a5cefd8b7b320d582e6d763187b05b1ec499108f1d8d7357bc24a5c7b5e17982d460e8a6c7990e4458812f9ece7d2e18a3608b9a48d09b52b2f8fab47fcb402` |
| TerminalDigest | `b4d8cd5d6a7ecbe3ce8898bf111031fa70b3fd5426f9119cfa114d374236cc85` |
| BundleHash | `eda0949b09a795f5b0f8974079252e32210f5d9c21e30d9939842d7edfded5e7` |
| SealSig | `7a56c7866c0c20a74aafbd3dd675d299292bdebbad195067f8d362df2e149f3ca893808b4bd88ffb33eeb09d152e45132f839d5658dc56ec10b5aa3afb89e10c` |
| SettlementSig | `a92bf1a3be00fbc62d4e4d35d1d2afe5415b4367848a4874b81b3510cdc267f427cd936755fec72532851af5a6842fbca1464a29d0d867fa720893c2e1ba0a06` |

---

## 17. Version History

| Version | Changes |
|:---|:---|
| 2.11.1 | §6 clarifies that `Condition` MUST be `0x01`; verifiers MUST reject any other value. Found by applying the same destination-binding check that surfaced the `Recipient` gap (2.11.0) to the Settlement Block's other unsigned field. Unlike `Recipient`, `Condition` has no second defined value to substitute, so it stays outside the signed scope rather than triggering another wire-format break; the fix is a verifier-side reject, not a scope change. All three reference verifiers (`verify.py`, `apex_verify.py`, `finfiti_demo.py`) updated; conformance test added. |
| 2.11.0 | **Breaking wire-format change:** `Recipient` field added to SettlementSig scope (§6); scope expands from 88 bytes to 152 bytes (`EscrowID ‖ Amount ‖ Currency ‖ Recipient ‖ TerminalDigest`). Previously `Recipient` was present in the Settlement Block wire format but absent from the signed scope, allowing a valid `SettlementSig` to verify over any `Recipient` value (recipient-substitution attack). All fixture vectors in §14.9/§15/§16 regenerated. Verifier, fixture generators, and conformance tests updated. Implementations MUST re-verify any settlement block parsed under v2.10.x or earlier. |
| 2.10.1 | §12.1 BN254 advisory added: documents Ethereum Foundation's Dec 6 2026 classical-attack warning on BN254; scopes VAR/SP1 exposure to scalar-field-only path via `.compressed()`; pairing path confirmed dead code in v2.10.x; adds MUST-NOT conformance rule blocking `.groth16()`/`.plonk()` modes pending EF mechanism disclosure |
| 2.10.0 | §7 Bundle Seal gains `PolicyHash` field (`[32]u8`): SHA-256 of the compliance policy evaluated during the session, or zero-filled if none; §7.1 PolicyHash Semantics added; §8 Step 7 updated with version-conditional BundleHash preimage (v2.10+ includes PolicyHash; v2.9 and below unchanged); closes the swap-P attack surface for compliance-gated settlement flows |
| 2.9.1 | §5.8 security fixes: (1) `ProviderSigAlg` added to `provider_signed_scope` (§5.8.3); algorithm identifier was previously unsigned, enabling algorithm-confusion attacks; (2) §5.8.5 Integration Completeness Requirement added: conformant enclaves MUST originate the credential request directly rather than accepting agent-relayed provider receipts, closing the packet-suppression gap that §5.3 no-gaps alone cannot address; (3) version header corrected to v2.9.1 (was v2.8.1) |
| 2.9.0 | §5.8 External Decision Payload added for `SECRET_ACCESS` (`0x03`) packets: ExternalDecision schema (§5.8.2), provider signature scope (§5.8.3), verifier requirements (§5.8.4); explicit witnessed/self-reported evidentiary tier split (§5.8.1); provider-agnostic `ProviderRef` + self-describing `ProviderSigAlg`; session-binding via `SessionID ‖ PrevL1Hash` in provider signature scope; DENY decision preserved in chain without invalidating verification; open question noted for human-in-the-loop approval channels; §5.4 `SECRET_ACCESS` row updated to reference §5.8 |
| 2.8.1 | §8 Step 3.6 added: Attestation Timestamp; verifier extracts `AttestationDoc.timestamp` (ms, TEE-vendor-signed), converts to ns, and asserts `\|attest_ns − BundleHeader.CreatedAt\| ≤ 30,000,000,000 ns`; upgrades wall-clock freshness from available-but-unchecked to normative; §18 Conformance updated |
| 2.8.0 | §3 Bundle Header gains `AllowedFunctionsHash` field; §3.1 BootstrapNonce derivation updated (v2.8+ includes AllowedFunctionsHash); §3.2 AllowedFunctions Commitment added; §8 Step 3 updated for version-aware nonce derivation; §8 Step 3.5 added (constrained bundle verification); §12 indirect prompt injection row added; §15 Constrained Dispatch Protocol added (§15.1–§15.7); §16 Settlement Block Test Vectors renumbered from §15; §18 Conformance updated |
| 2.7.1 | §5.7 performance note updated with measured Argon2id latency on current AWS Nitro hardware: ~170 ms (median 169.8 ms, n=5) at floor params m=65536 t=3 p=1; reference implementation bumped to m=131072 (128 MiB) to strengthen memory-hardness property and maintain margin above the 200 ms security floor; 400 ms practical upper bound documented; multi-segment reference fixture regenerated with m=131072 (tests/fixtures/multi_bundle_20260704.log) |
| 2.7.0 | §8 Step 12 added: Evidence Coverage Ratio (ECR), a verifier-computed metric reporting the fraction of hibernate boundaries with a valid TEMPORAL_PROOF; MUST NOT be reported before BundleSeal verification; ECR = K_tp / K (K = 0 → 1.0); settlement precondition formalized; §14.9.12 ECR test vector (K=1, K_tp=1, ECR=1.0); §18 Conformance updated to Steps 1–12 |
| 2.6.1 | TEMPORAL_PROOF (0x09) signature scope magic renamed VART→APXP; all §14.9 fixture vectors updated (Sig[3], TemporalProofHash, TerminalDigest, BundleHash, SealSig, SettlementSig); gen_fixture_14n.py updated to APXP; shell.zig scope comment updated |
| 2.5.0 | §14.9 two-segment session test vectors added: SESSION_START (0x06) 161-byte APXE scope, TEMPORAL_PROOF (0x09) 137-byte APXP scope with Argon2id SWF, SESSION_RESUME (0x07) 93-byte APXS scope, four-packet TerminalDigest, two-keypair bundle seal; gen_fixture_14n.py generation script; §14.1 "Planned" stub replaced with §14.9 reference |
| 2.4.1 | §5.7 performance note updated with measured Argon2id latency on AWS Nitro c5.xlarge: ~240 ms (mean 239.81 ms, p50 241.22 ms, p95 247.09 ms) at floor params m=65536 t=3 p=1; 250 ms practical upper bound documented; §14 TEMPORAL_PROOF fixture note updated (benchmark settled, fixture unblocked) |
| 2.4.0 | ActionType `0x09 TEMPORAL_PROOF` added (§5.4); §5.7 TEMPORAL_PROOF packet payload schema (ArgonOutput, m, t, p); normative parameter floor m≥65536, t≥3, p=1 fixed; §9.5 TEMPORAL_PROOF emission ordering at hibernate boundaries; §10.2 sealed payload extended with optional `TemporalProofHash`; §8 Step 11 checkpoint-local verifier rules (Rule A/B, settlement escalation); §12 stale sealed-state replay moved from known gap to mitigated with conformance caveat; §18 Conformance updated |
| 2.3.0 | §9 Hibernate/Resume expanded to four subsections covering crash recovery (§9.2), SESSION_RESUME first-packet requirement (§9.3), and verifier rules (§9.4); §10 Sealed State expanded with sealed payload field table (§10.2) and checkpoint timing (§10.3); §8 Step 10 added for multi-segment boundary verification; §18 Conformance updated; input-channel attestation gap documented in §12 |
| 2.2.0 | §16 Settlement Block Test Vectors: two-packet session, TerminalDigest over multiple signatures, 88-byte APXT settlement signature scope; §13 roadmap marked complete |
| 2.1.0 | §14 Test Vectors: fully-worked single-packet session with known synthetic inputs |
| 2.0.0 | APEX spec. New magic bytes, named action types, Settlement Block, Bundle Seal, strict unknown-type rejection, grapheme cluster correction |
| 1.5 | VAR evidence_spec: CBOR map walk for PCR extraction, CBOR bounds check, session_pub_cert |
| 1.4 | executions array replaces last_exec; cover-up attack prevention |
| 1.3 | EXEC command, stdout commitment to L1, stderr hash |
| 1.2 | SessionID in signature scope, snapshot mode, sealed state, KMS recipient flow |
| 1.1 | Initial public draft |

---

## 18. Conformance

An implementation is **APEX-compliant** if it:

1. Produces bundles that pass all Steps 1–12 of the verification algorithm (§8)
2. Rejects unknown ActionType values rather than passing them through
3. Performs CBOR map walk (not byte scan) for PCR extraction
4. Does not persist the Ed25519 signing keypair across hibernate/resume cycles
5. Gates settlement on a verified TerminalDigest
6. Writes a sealed checkpoint after each EVIDENCE emission (§10.3) and emits SESSION_RESUME as the first packet of every resumed segment (§9.3)
7. Emits a `TEMPORAL_PROOF` packet (`0x09`) immediately before each sealed checkpoint write at hibernate boundaries, with `p = 1`, `m ≥ 65536`, and `t ≥ 3` (§9.5)
8. Includes `TemporalProofHash` in the sealed payload whenever a conformant `TEMPORAL_PROOF` was emitted for that checkpoint (§10.2)
9. (v2.8+ constrained mode) Locks `AllowedFunctionsHash` in the BootstrapNonce before processing any agent call, rejects dispatch calls to unregistered functions, and does not produce evidence packets for rejected calls (§15.3)

A verifier is **APEX-compliant** if it implements all Steps 1–12 (including Step 3.5 for v2.8+ constrained bundles and Step 3.6 for all bundles) and correctly handles multi-segment sessions per §9.4 and §9.5.

---

*APEX is an open specification. Third-party implementations are encouraged. The reference implementation is VAR: https://github.com/kennethkabogo/verifiable-agent-runtime*
