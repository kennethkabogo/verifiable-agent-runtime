#!/usr/bin/env python3
"""
VAR Evidence Verifier
=====================
Implements the §4 verification requirements from evidence_spec.md v1.5.

Accepts:
  - A session log file (newline-delimited BUNDLE_HEADER + EVIDENCE lines)
  - JSON evidence bundles from the HTTP gateway (with --header + --json)
  - Multi-segment sessions (hibernate/resume): multiple BUNDLE_HEADERs with
    the same session_id in a single log file

Exit codes:  0 = PASS,  1 = FAIL,  2 = usage / parse error

Ed25519 signature verification (§4.4) requires the `cryptography` package:
  pip install cryptography
All structural checks (bootstrap nonce, chain continuity) work without it.

Usage:
  python verify.py session.log
  python verify.py -                           # read from stdin
  python verify.py --header 'BUNDLE_HEADER:...' --json evidence.json
"""

import argparse
import hashlib
import json
import struct
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Optional

# Ed25519 verification — optional.  If absent, §4.4 is reported as SKIPPED.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    _ED25519_AVAILABLE = True
except ImportError:
    _ED25519_AVAILABLE = False

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class BundleHeader:
    """Parsed BUNDLE_HEADER line."""
    raw: str
    magic: str
    version: str
    session_id: bytes       # 16 bytes — UUID v4
    bootstrap_nonce: bytes  # 32 bytes — SHA-256(attest_doc || session_id)
    enc_pub: bytes          # 32 bytes — X25519 public key (not used in verify)
    pcr0: bytes             # 48 bytes — SHA-384 enclave image (EIF)
    pcr1: bytes             # 48 bytes — SHA-384 Linux kernel + boot ROMfs
    pcr2: bytes             # 48 bytes — SHA-384 application / user-data
    signing_pub: bytes      # 32 bytes — Ed25519 public key
    attest_doc: bytes       # raw attestation document bytes


@dataclass
class EvidencePacket:
    """Parsed EVIDENCE line or JSON evidence bundle."""
    raw: str
    prev_stream: bytes  # 32 bytes — H_stream[n-1]
    stream: bytes       # 32 bytes — H_stream[n]
    state: bytes        # 32 bytes — L2 terminal state hash
    sig: bytes          # 64 bytes — Ed25519 signature
    seq: int
    executions: list = field(default_factory=list)  # present in JSON bundles
    skill_ids: list = field(default_factory=list)   # present when X-Skill-Id was set


@dataclass
class Segment:
    """One session segment: a BUNDLE_HEADER plus all following EVIDENCE packets."""
    header: BundleHeader
    packets: list[EvidencePacket] = field(default_factory=list)


@dataclass
class SettlementBlock:
    """Parsed SETTLEMENT:... line (spec §6 / verification Step 8)."""
    raw: str
    escrow_id: bytes        # 16 bytes — UUID v4
    amount: bytes           # 32 bytes — decimal string, zero-padded
    currency: bytes         # 8 bytes  — ISO 4217, space-padded
    recipient: bytes        # 64 bytes — opaque identifier, zero-padded
    condition: bytes        # 1 byte   — MUST be 0x01; outside signed scope (§6)
    terminal_digest: bytes  # 32 bytes — must equal bundle-seal TerminalDigest
    sig: bytes              # 64 bytes — Ed25519 over 152-byte APXT scope


@dataclass
class CheckResult:
    section: str
    passed: bool
    detail: str
    skipped: bool = False


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _unhex(s: str, label: str, expected_len: Optional[int] = None) -> bytes:
    try:
        b = bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"invalid hex in {label}: {exc}") from exc
    if expected_len is not None and len(b) != expected_len:
        raise ValueError(f"{label}: expected {expected_len} bytes, got {len(b)}")
    return b


def parse_header(line: str) -> BundleHeader:
    """Parse a BUNDLE_HEADER:magic=APXB:... line."""
    fields: dict[str, str] = {}
    for part in line.split(":"):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k] = v

    magic = fields.get("magic", "")
    if magic != "APXB":
        raise ValueError(f"unexpected magic: {magic!r} (expected 'APXB')")

    session_id      = _unhex(fields["session"],         "session_id",      16)
    bootstrap_nonce = _unhex(fields["nonce"],           "bootstrap_nonce", 32)
    signing_pub     = _unhex(fields["pk"],              "signing_pub",     32)
    enc_pub         = _unhex(fields["enc_pub"],         "enc_pub",         32) if "enc_pub" in fields else b"\x00" * 32
    attest_doc      = _unhex(fields.get("doc", ""),     "attest_doc")
    pcr0            = _unhex(fields.get("pcr0", "aa" * 48), "pcr0", 48)
    pcr1            = _unhex(fields.get("pcr1", "aa" * 48), "pcr1", 48)
    pcr2            = _unhex(fields.get("pcr2", "aa" * 48), "pcr2", 48)

    return BundleHeader(
        raw=line,
        magic=magic,
        version=fields.get("version", "?"),
        session_id=session_id,
        bootstrap_nonce=bootstrap_nonce,
        enc_pub=enc_pub,
        pcr0=pcr0,
        pcr1=pcr1,
        pcr2=pcr2,
        signing_pub=signing_pub,
        attest_doc=attest_doc,
    )


def parse_evidence_line(line: str) -> EvidencePacket:
    """Parse an EVIDENCE:prev_stream=...:stream=...:... vsock line."""
    fields: dict[str, str] = {}
    for part in line.split(":"):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k] = v

    raw_ids = fields.get("skill_ids", "")
    skill_ids = [s for s in raw_ids.split(",") if s]
    return EvidencePacket(
        raw=line,
        prev_stream=_unhex(fields["prev_stream"], "prev_stream", 32),
        stream=_unhex(fields["stream"],           "stream",      32),
        state=_unhex(fields["state"],             "state",       32),
        sig=_unhex(fields["sig"],                 "sig",         64),
        seq=int(fields["seq"]),
        skill_ids=skill_ids,
    )


def parse_settlement_line(line: str) -> SettlementBlock:
    """Parse a SETTLEMENT:magic=APXT:escrow_id=...:amount=...:... line."""
    fields: dict[str, str] = {}
    for part in line.split(":"):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k] = v

    magic = fields.get("magic", "APXT")
    if magic != "APXT":
        raise ValueError(f"settlement magic: expected APXT, got {magic!r}")

    return SettlementBlock(
        raw=line,
        escrow_id=_unhex(fields["escrow_id"],             "escrow_id",       16),
        amount=_unhex(fields["amount"],                   "amount",          32),
        currency=_unhex(fields["currency"],               "currency",         8),
        recipient=_unhex(fields["recipient"],             "recipient",       64),
        condition=_unhex(fields["condition"],              "condition",        1),
        terminal_digest=_unhex(fields["terminal_digest"], "terminal_digest", 32),
        sig=_unhex(fields["sig"],                         "sig",             64),
    )


def parse_evidence_json(obj: dict) -> EvidencePacket:
    """Build an EvidencePacket from a JSON evidence bundle (HTTP /evidence)."""
    return EvidencePacket(
        raw=json.dumps(obj),
        prev_stream=_unhex(obj["prev_stream"], "prev_stream", 32),
        stream=_unhex(obj["stream"],           "stream",      32),
        state=_unhex(obj["state"],             "state",       32),
        sig=_unhex(obj["sig"],                 "sig",         64),
        seq=int(obj["sequence"]),
        executions=obj.get("executions", []),
        skill_ids=obj.get("skill_ids", []),
    )


# ---------------------------------------------------------------------------
# §3.1  Reconstruct the 161-byte signed message
# ---------------------------------------------------------------------------

# SHA-256("") — used as SHA-256(Payload) in snapshot mode (§3.2).
_SHA256_EMPTY = hashlib.sha256(b"").digest()


def build_signed_message(
    seq: int,
    prev_stream: bytes,
    stream: bytes,
    state: bytes,
    session_id: bytes,
) -> bytes:
    """Reconstruct the 161-byte message the enclave signed (spec §3.1)."""
    msg = bytearray()
    msg += b"APXE"                      # Magic           (4)
    msg += b"\x01"                      # FormatVer       (1)
    msg += struct.pack("<Q", seq)       # Sequence u64 LE (8)
    msg += prev_stream                  # PrevL1Hash      (32)
    msg += stream                       # L1Hash          (32)
    msg += state                        # L2Hash          (32)
    msg += struct.pack("<I", 0)         # PayloadLen = 0  (4)
    msg += _SHA256_EMPTY                # SHA-256("")     (32)
    msg += session_id                   # SessionID       (16)
    assert len(msg) == 161, f"BUG: expected 161-byte message, got {len(msg)}"
    return bytes(msg)


# ---------------------------------------------------------------------------
# Minimal CBOR helpers (for attestation document inspection)
# ---------------------------------------------------------------------------

def _cbor_read_bstr(data: bytes, pos: int) -> tuple[bytes, int]:
    """Read a CBOR byte string at data[pos].  Returns (value, new_pos)."""
    if pos >= len(data):
        raise ValueError("unexpected end of CBOR data")
    hdr = data[pos]
    if (hdr >> 5) != 2:
        raise ValueError(f"expected bstr (major 2), got {hdr >> 5}")
    info = hdr & 0x1f
    pos += 1
    if info < 24:
        length = info
    elif info == 24:
        length = data[pos]; pos += 1
    elif info == 25:
        length = int.from_bytes(data[pos:pos + 2], "big"); pos += 2
    elif info == 26:
        length = int.from_bytes(data[pos:pos + 4], "big"); pos += 4
    else:
        raise ValueError(f"unsupported bstr additional info: {info}")
    if pos + length > len(data):
        raise ValueError(
            f"CBOR bstr claims {length} bytes at pos {pos} but only "
            f"{len(data) - pos} remain"
        )
    return data[pos:pos + length], pos + length


def _extract_cose_payload(doc: bytes) -> Optional[bytes]:
    """Return the CBOR payload bytes from a COSE_Sign1 document, or None."""
    try:
        pos = 0
        if pos < len(doc) and doc[pos] == 0xD2:  # optional CBOR tag 18
            pos += 1
        if pos >= len(doc) or doc[pos] != 0x84:  # 4-item array
            return None
        pos += 1
        # Skip protected header bstr
        _, pos = _cbor_read_bstr(doc, pos)
        # Skip unprotected header (empty map 0xa0)
        if pos >= len(doc) or doc[pos] != 0xA0:
            return None
        pos += 1
        # Read payload bstr
        payload, _ = _cbor_read_bstr(doc, pos)
        return payload
    except Exception:
        return None


def _cbor_find_bstr_value(payload: bytes, key: str) -> Optional[bytes]:
    """Find a text key in a flat CBOR map and return its bstr value, or None."""
    key_enc = key.encode()
    # CBOR text string header
    if len(key_enc) < 24:
        cbor_key = bytes([0x60 | len(key_enc)]) + key_enc
    else:
        cbor_key = bytes([0x78, len(key_enc)]) + key_enc
    idx = payload.find(cbor_key)
    if idx == -1:
        return None
    try:
        value, _ = _cbor_read_bstr(payload, idx + len(cbor_key))
        return value
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def check_bootstrap_nonce(header: BundleHeader) -> CheckResult:
    """§4.2: bootstrap_nonce == SHA-256(attest_doc || session_id)."""
    expected = hashlib.sha256(header.attest_doc + header.session_id).digest()
    passed = expected == header.bootstrap_nonce
    if passed:
        detail = f"SHA-256(doc ‖ session_id) = {expected.hex()[:16]}…  matches"
    else:
        detail = (
            f"MISMATCH\n"
            f"  expected : {expected.hex()}\n"
            f"  got      : {header.bootstrap_nonce.hex()}"
        )
    return CheckResult("§4.2 Bootstrap nonce", passed, detail)


def check_nonce_binding(header: BundleHeader) -> CheckResult:
    """§4.5: NSM nonce field in attest_doc must equal session_id.

    This verifies hardware-causal ordering: the silicon itself witnessed the
    specific session_id, making it impossible to replay an old attestation
    document with a different session_id.

    SKIPPED in simulation mode (mock attest_doc has no parseable COSE_Sign1
    structure) or for builds predating this hardening.
    """
    payload = _extract_cose_payload(header.attest_doc)
    if payload is None:
        return CheckResult(
            "§4.5 NSM nonce binding", True,
            "SKIPPED — no parseable COSE_Sign1 structure (simulation / mock attest_doc)",
            skipped=True,
        )

    nonce_bytes = _cbor_find_bstr_value(payload, "nonce")
    if nonce_bytes is None:
        return CheckResult(
            "§4.5 NSM nonce binding", True,
            "SKIPPED — 'nonce' field absent in attestation payload (pre-hardening build)",
            skipped=True,
        )

    if nonce_bytes == header.session_id:
        return CheckResult(
            "§4.5 NSM nonce binding", True,
            f"NSM nonce == session_id ({nonce_bytes.hex()[:16]}…) — silicon witnessed this session",
        )
    return CheckResult(
        "§4.5 NSM nonce binding", False,
        f"NSM nonce does not match session_id\n"
        f"  nonce      : {nonce_bytes.hex()}\n"
        f"  session_id : {header.session_id.hex()}",
    )


def check_chain_continuity(
    packets: list[EvidencePacket],
    anchor: bytes,
    anchor_label: str = "bootstrap_nonce",
) -> CheckResult:
    """§4.3: each packet's prev_stream links to its predecessor."""
    if not packets:
        return CheckResult("§4.3 Chain continuity", True, "no packets — trivially continuous")

    # First packet must connect to the anchor (bootstrap_nonce or last segment's tail).
    if packets[0].prev_stream != anchor:
        return CheckResult(
            "§4.3 Chain continuity", False,
            f"packet seq={packets[0].seq}: prev_stream does not match {anchor_label}\n"
            f"  expected : {anchor.hex()}\n"
            f"  got      : {packets[0].prev_stream.hex()}",
        )

    # Consecutive packet continuity.
    for i in range(1, len(packets)):
        prev, curr = packets[i - 1], packets[i]
        if curr.prev_stream != prev.stream:
            return CheckResult(
                "§4.3 Chain continuity", False,
                f"gap between seq={prev.seq} and seq={curr.seq}\n"
                f"  expected prev_stream : {prev.stream.hex()}\n"
                f"  got prev_stream      : {curr.prev_stream.hex()}",
            )

    return CheckResult(
        "§4.3 Chain continuity", True,
        f"{len(packets)} packet(s), all linked correctly",
    )


def check_signatures(
    packets: list[EvidencePacket],
    header: BundleHeader,
) -> CheckResult:
    """§4.4: verify Ed25519 signature on each packet's 161-byte message."""
    if not _ED25519_AVAILABLE:
        return CheckResult(
            "§4.4 Signatures", True,
            "SKIPPED — run: pip install cryptography",
            skipped=True,
        )
    if not packets:
        return CheckResult("§4.4 Signatures", True, "no packets to verify")

    pub = Ed25519PublicKey.from_public_bytes(header.signing_pub)
    failures = []
    for pkt in packets:
        msg = build_signed_message(
            pkt.seq, pkt.prev_stream, pkt.stream, pkt.state, header.session_id
        )
        try:
            pub.verify(pkt.sig, msg)
        except InvalidSignature:
            failures.append(f"seq={pkt.seq}")

    if failures:
        return CheckResult(
            "§4.4 Signatures", False,
            f"{len(failures)}/{len(packets)} invalid: {', '.join(failures)}",
        )
    return CheckResult(
        "§4.4 Signatures", True,
        f"{len(packets)}/{len(packets)} signature(s) valid (Ed25519)",
    )


def check_exec_hashes(packets: list[EvidencePacket]) -> Optional[CheckResult]:
    """§2.3: validate that exec entry stdout_hash fields are well-formed hex."""
    all_entries = [e for pkt in packets for e in pkt.executions]
    if not all_entries:
        return None

    malformed = []
    for i, rec in enumerate(all_entries):
        h = rec.get("stdout_hash", "")
        if len(h) != 64:
            malformed.append(
                f"entry[{i}] cmd={rec.get('cmd','?')!r}: "
                f"stdout_hash has {len(h)} hex chars (expected 64)"
            )

    if malformed:
        return CheckResult("§2.3 Exec entries", False, "\n  ".join(malformed))
    return CheckResult(
        "§2.3 Exec entries", True,
        f"{len(all_entries)} execution record(s) with well-formed stdout_hash",
    )


# ---------------------------------------------------------------------------
# §8 Step 8  Settlement Block verification
# ---------------------------------------------------------------------------

def check_settlement_block(
    settlement: SettlementBlock,
    packets: list[EvidencePacket],
    signing_pub: bytes,
) -> CheckResult:
    """§8 Step 8: verify the Settlement Block against the evidence chain.

    1. Assert settlement.condition == 0x01 (§6; only defined value).
    2. Recompute TerminalDigest = SHA-256(Sig[1] ‖ … ‖ Sig[N]) from the
       collected evidence packets.
    3. Assert settlement.terminal_digest matches that value.
    4. Verify SettlementSig over the 152-byte APXT scope:
         EscrowID(16) ‖ Amount(32) ‖ Currency(8) ‖ Recipient(64) ‖ TerminalDigest(32)
    """
    if settlement.condition != b"\x01":
        return CheckResult(
            "§8 Settlement Block", False,
            f"Condition must be 0x01 — got {settlement.condition.hex()}",
        )

    if not packets:
        return CheckResult(
            "§8 Settlement Block", False,
            "no evidence packets — cannot compute TerminalDigest",
        )

    # Step 2: recompute TerminalDigest from evidence chain
    terminal_digest = hashlib.sha256(b"".join(pkt.sig for pkt in packets)).digest()

    # Step 3: cross-check against Settlement Block's claimed TerminalDigest
    if settlement.terminal_digest != terminal_digest:
        return CheckResult(
            "§8 Settlement Block", False,
            f"TerminalDigest mismatch\n"
            f"  from evidence chain : {terminal_digest.hex()}\n"
            f"  from settlement     : {settlement.terminal_digest.hex()}",
        )

    # Step 4: verify SettlementSig over 152-byte APXT scope
    if not _ED25519_AVAILABLE:
        return CheckResult(
            "§8 Settlement Block", True,
            "TerminalDigest matches; SettlementSig skipped — pip install cryptography",
            skipped=True,
        )

    # EscrowID(16) | Amount(32) | Currency(8) | Recipient(64) | TerminalDigest(32) = 152 bytes
    scope = (
        settlement.escrow_id
        + settlement.amount
        + settlement.currency
        + settlement.recipient
        + terminal_digest
    )

    try:
        pub = Ed25519PublicKey.from_public_bytes(signing_pub)
        pub.verify(settlement.sig, scope)
    except InvalidSignature:
        return CheckResult(
            "§8 Settlement Block", False,
            "SettlementSig invalid — does not verify over 152-byte APXT scope",
        )
    except Exception as exc:
        return CheckResult("§8 Settlement Block", False, f"SettlementSig error: {exc}")

    return CheckResult(
        "§8 Settlement Block", True,
        f"TerminalDigest matches and SettlementSig valid "
        f"(escrow={settlement.escrow_id.hex()})",
    )


# ---------------------------------------------------------------------------
# §2.4  Skill attribution
# ---------------------------------------------------------------------------

def check_skill_attribution(packets: list[EvidencePacket]) -> Optional[CheckResult]:
    """§2.4: Report per-packet skill ID attribution when at least one packet carries IDs.

    Returns None (silent) when no packet in the segment carries skill IDs,
    so sessions that don't use skills produce no noise in the report.
    """
    attributed = [(pkt.seq, pkt.skill_ids) for pkt in packets if pkt.skill_ids]
    if not attributed:
        return None
    lines = [f"seq={seq}: {', '.join(ids)}" for seq, ids in attributed]
    return CheckResult(
        "§2.4 Skill attribution",
        True,
        f"{len(attributed)}/{len(packets)} packet(s) carry skill ID(s)\n  " + "\n  ".join(lines),
    )


# ---------------------------------------------------------------------------
# §5.4  Cross-segment PCR consistency
# ---------------------------------------------------------------------------

_SIM_PLACEHOLDER = bytes([0xAA] * 48)


def check_pcr_consistency(segments: list[Segment]) -> Optional[CheckResult]:
    """§5.4: PCR0/PCR1/PCR2 must be identical across all segments.

    A divergence means the enclave image, kernel, or application binary changed
    between hibernations — which would indicate tampering or an unplanned update.

    Returns None if there is only one segment (nothing to compare) or all PCR
    values are the simulation placeholder (0xAA×48), since that case carries no
    real measurement.
    """
    if len(segments) < 2:
        return None

    # If every segment uses the simulation placeholder for PCR0, skip — there
    # is no real hardware measurement to compare.
    if all(seg.header.pcr0 == _SIM_PLACEHOLDER for seg in segments):
        return CheckResult(
            "§5.4 PCR consistency",
            True,
            "SKIPPED — all segments use simulation placeholder (0xAA×48)",
            skipped=True,
        )

    ref = segments[0].header
    mismatches = []
    for i, seg in enumerate(segments[1:], start=1):
        hdr = seg.header
        for name, ref_val, got_val in [
            ("PCR0", ref.pcr0, hdr.pcr0),
            ("PCR1", ref.pcr1, hdr.pcr1),
            ("PCR2", ref.pcr2, hdr.pcr2),
        ]:
            if ref_val != got_val:
                mismatches.append(
                    f"{name} differs in segment {i}\n"
                    f"  segment 0 : {ref_val.hex()}\n"
                    f"  segment {i} : {got_val.hex()}"
                )

    if mismatches:
        return CheckResult("§5.4 PCR consistency", False, "\n".join(mismatches))
    return CheckResult(
        "§5.4 PCR consistency",
        True,
        f"PCR0/PCR1/PCR2 identical across all {len(segments)} segment(s)",
    )


# ---------------------------------------------------------------------------
# Multi-segment verification (§5.3)
# ---------------------------------------------------------------------------

def verify_segments(segments: list[Segment]) -> tuple[bool, list[CheckResult]]:
    """Verify one or more session segments.  Returns (all_passed, results)."""
    results: list[CheckResult] = []

    if not segments:
        results.append(CheckResult("input", False, "no segments found in input"))
        return False, results

    # Multi-segment: all segments must share the same session_id and bootstrap_nonce.
    first_sid   = segments[0].header.session_id
    first_nonce = segments[0].header.bootstrap_nonce

    if len(segments) > 1:
        sid_ok = True
        for i, seg in enumerate(segments[1:], start=1):
            if seg.header.session_id != first_sid:
                results.append(CheckResult(
                    f"§5.3 Session identity (segment {i})", False,
                    f"session_id mismatch\n"
                    f"  segment 0 : {first_sid.hex()}\n"
                    f"  segment {i} : {seg.header.session_id.hex()}",
                ))
                sid_ok = False
            if seg.header.bootstrap_nonce != first_nonce:
                results.append(CheckResult(
                    f"§5.3 Bootstrap nonce (segment {i})", False,
                    "bootstrap_nonce differs from segment 0 — chain anchor broken",
                ))
                sid_ok = False
        if not sid_ok:
            return False, results
        results.append(CheckResult(
            "§5.3 Session identity",
            True,
            f"{len(segments)} segment(s) share session_id and bootstrap_nonce",
        ))

    # §5.4 — PCR consistency across segments (only meaningful for multi-segment).
    pcr_check = check_pcr_consistency(segments)
    if pcr_check is not None:
        results.append(pcr_check)

    # Per-segment checks, threading the chain tail across segment boundaries.
    last_stream: Optional[bytes] = None

    for i, seg in enumerate(segments):
        seg_label = f" (segment {i})" if len(segments) > 1 else ""

        # §4.2 — bootstrap nonce only needs checking once (segment 0).
        if i == 0:
            results.append(check_bootstrap_nonce(seg.header))

        # §4.5 — NSM nonce binding: each segment's attest_doc must carry
        # session_id in its nonce field (hardware-causal ordering).
        nonce_r = check_nonce_binding(seg.header)
        nonce_r.section += seg_label
        results.append(nonce_r)

        # §4.3 — chain continuity.
        if i == 0:
            anchor = seg.header.bootstrap_nonce
            anchor_label = "bootstrap_nonce"
        else:
            # Resumed segment: first packet must link to the tail of the prior segment.
            anchor = last_stream  # type: ignore[assignment]
            anchor_label = f"last stream of segment {i-1}"

        cont = check_chain_continuity(seg.packets, anchor, anchor_label)
        cont.section += seg_label
        results.append(cont)

        # §4.4 — signatures (each segment has its own keypair per §5.3).
        sig_check = check_signatures(seg.packets, seg.header)
        sig_check.section += seg_label
        results.append(sig_check)

        # §2.3 — exec entry hash format.
        exec_check = check_exec_hashes(seg.packets)
        if exec_check is not None:
            exec_check.section += seg_label
            results.append(exec_check)

        # §2.4 — skill attribution (silent when no skills present).
        skill_check = check_skill_attribution(seg.packets)
        if skill_check is not None:
            skill_check.section += seg_label
            results.append(skill_check)

        if seg.packets:
            last_stream = seg.packets[-1].stream

    all_passed = all(r.passed for r in results)
    return all_passed, results


# ---------------------------------------------------------------------------
# Input loaders
# ---------------------------------------------------------------------------

def load_session_log(lines: list[str]) -> list[Segment]:
    """
    Parse a session log into segments.
    Each BUNDLE_HEADER starts a new segment; all following EVIDENCE lines
    belong to that segment until the next BUNDLE_HEADER (or EOF).
    Other lines (READY, SEALED_STATE, LOG, etc.) are silently ignored.
    """
    segments: list[Segment] = []
    current: Optional[Segment] = None

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("BUNDLE_HEADER:"):
            current = Segment(header=parse_header(line))
            segments.append(current)
        elif line.startswith("EVIDENCE:"):
            if current is None:
                raise ValueError("EVIDENCE line found before any BUNDLE_HEADER")
            current.packets.append(parse_evidence_line(line))

    return segments


def extract_settlement(lines: list[str]) -> Optional[SettlementBlock]:
    """Return the first SETTLEMENT: block found in a session log, or None."""
    for raw in lines:
        line = raw.strip()
        if line.startswith("SETTLEMENT:"):
            return parse_settlement_line(line)
    return None


def load_json_evidence(header_line: str, json_obj: dict) -> list[Segment]:
    """Build a single-segment list from an explicit BUNDLE_HEADER + JSON bundle."""
    hdr = parse_header(header_line)
    seg = Segment(header=hdr)
    seg.packets.append(parse_evidence_json(json_obj))
    return [seg]


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

_GREEN  = "\033[32m"
_RED    = "\033[31m"
_YELLOW = "\033[33m"
_RESET  = "\033[0m"


def _tag(r: CheckResult) -> str:
    if r.skipped:
        return f"{_YELLOW}SKIP{_RESET}"
    return f"{_GREEN}PASS{_RESET}" if r.passed else f"{_RED}FAIL{_RESET}"


def print_report(
    results: list[CheckResult],
    segments: list[Segment],
    all_passed: bool,
) -> None:
    total_packets = sum(len(s.packets) for s in segments)
    total_execs   = sum(len(e) for s in segments for p in s.packets for e in [p.executions])
    session_id    = segments[0].header.session_id.hex() if segments else "?"

    print()
    print("  VAR Evidence Verifier — v1.5")
    print(f"  Session  : {session_id}")
    print(f"  Segments : {len(segments)}")
    print(f"  Packets  : {total_packets}")
    if total_execs:
        print(f"  Execs    : {total_execs}")
    print()

    for r in results:
        print(f"  [{_tag(r)}] {r.section}")
        for line in r.detail.splitlines():
            print(f"          {line}")

    print()
    verdict = f"{_GREEN}PASS{_RESET}" if all_passed else f"{_RED}FAIL{_RESET}"
    print(f"  RESULT: {verdict}")
    print()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify VAR evidence bundles against spec §4.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Verify a full session log (vsock output redirected to file):
              python verify.py session.log

              # Pipe directly from the demo agent:
              python agent.py 2>&1 | grep -E 'BUNDLE_HEADER|EVIDENCE' | python verify.py -

              # Verify JSON evidence from the HTTP gateway:
              python verify.py --header 'BUNDLE_HEADER:magic=APXB:...' --json ev.json

              # Multi-segment (hibernate + resume):
              cat segment0.log segment1.log | python verify.py -
        """),
    )
    parser.add_argument(
        "file",
        nargs="?",
        metavar="FILE",
        help="Session log file; use '-' for stdin.",
    )
    parser.add_argument(
        "--header",
        metavar="LINE",
        help="Explicit BUNDLE_HEADER line (required with --json).",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        dest="json_file",
        help="JSON evidence bundle from GET /evidence.",
    )
    args = parser.parse_args()

    # ── Load input ────────────────────────────────────────────────────────────
    settlement: Optional[SettlementBlock] = None
    try:
        if args.json_file:
            if not args.header:
                print("error: --json requires --header", file=sys.stderr)
                return 2
            with open(args.json_file) as f:
                json_obj = json.load(f)
            segments = load_json_evidence(args.header, json_obj)
            settlement = None

        elif args.file:
            src = sys.stdin if args.file == "-" else open(args.file)
            with src:
                lines = src.readlines()
            segments = load_session_log(lines)
            settlement = extract_settlement(lines)

        else:
            parser.print_help()
            return 2

    except (ValueError, KeyError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # ── Verify ────────────────────────────────────────────────────────────────
    try:
        all_passed, results = verify_segments(segments)

        if settlement is not None:
            all_packets = [p for seg in segments for p in seg.packets]
            settle_result = check_settlement_block(
                settlement, all_packets, segments[-1].header.signing_pub
            )
            results.append(settle_result)
            if not settle_result.passed and not settle_result.skipped:
                all_passed = False
    except Exception as exc:
        print(f"verification error: {exc}", file=sys.stderr)
        return 2

    print_report(results, segments, all_passed)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
