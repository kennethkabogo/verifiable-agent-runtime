#!/usr/bin/env python3
"""
VAR MCP Server — hardware-rooted attestation for AI agents as MCP tools.

Wraps the VAR HTTP gateway (running inside an AWS Nitro Enclave) and exposes
attestation as composable MCP tools. Call commit() before any high-stakes
action; the enclave produces a cryptographically signed evidence packet
proving the agent's decision state at that exact moment.

Requirements:
    pip install mcp httpx

Usage:
    VAR_BASE_URL=http://127.0.0.1:8765 python3 tools/var_mcp_server.py

Claude Desktop / Claude Code config:
    {
      "mcpServers": {
        "var": {
          "command": "python3",
          "args": ["/path/to/VAR/tools/var_mcp_server.py"],
          "env": {"VAR_BASE_URL": "http://127.0.0.1:8765"}
        }
      }
    }
"""

import os
import httpx
from mcp.server.fastmcp import FastMCP

BASE = os.environ.get("VAR_BASE_URL", "http://127.0.0.1:8765")
mcp = FastMCP("VAR")


def _get(path: str, **params) -> dict:
    r = httpx.get(f"{BASE}{path}", params=params, timeout=10)
    r.raise_for_status()
    return r.json()


def _post(path: str, body: dict | None = None) -> dict:
    r = httpx.post(f"{BASE}{path}", json=body or {}, timeout=10)
    r.raise_for_status()
    return r.json()


@mcp.tool()
def commit(action: str, action_id: str = "") -> dict:
    """
    Attest an agent action before it executes.

    Logs the action to the VAR evidence chain inside the Nitro Enclave and
    returns a signed evidence packet proving the agent's decision state at
    this moment. Call this before any high-stakes action — a payment, an
    external API call, a file write — to create an unforgeable audit record
    of what the agent saw and decided before it fired.

    The returned `stream` field is the running L1 hash committing to
    everything the agent has done since session start. The `sig` is the
    enclave's Ed25519 signature over that hash, rooted in the Nitro hardware
    cert chain. These two fields are the proof.

    Args:
        action:    Description of the action being attested
                   (e.g. "authorize $50k payment to vendor X, invoice #1234").
        action_id: Optional stable identifier linking this packet to an
                   external record (payment ID, order ID, trace ID).

    Returns:
        Signed evidence packet with fields: prev_stream, stream, state,
        sig, sequence. Save this alongside the BUNDLE_HEADER from
        session_info() to produce a verifiable audit record.
    """
    body: dict = {"msg": action}
    if action_id:
        body["action_id"] = action_id
    _post("/log", body)
    return _get("/evidence")


@mcp.tool()
def get_bundle(from_seq: int = 1, to_seq: int = 9999) -> dict:
    """
    Retrieve signed evidence packets from the current session.

    Read-only. Returns all packets in [from_seq, to_seq]. Each packet's
    stream hash chains into the next, so any tampering breaks the chain.
    Pass the result to apex_verify.py with the BUNDLE_HEADER from
    session_info() to verify the full bundle offline.

    Args:
        from_seq: First sequence number to include (default 1 = session start).
        to_seq:   Last sequence number to include (default all).
    """
    return _get("/evidence", **{"from": from_seq, "to": to_seq})


@mcp.tool()
def seal_session() -> dict:
    """
    Terminate the VAR session and return the sealed evidence bundle.

    Emits a final evidence packet, computes the TerminalDigest over the
    full packet chain, and returns the BUNDLE_SEAL. Together with the
    BUNDLE_HEADER from session_info(), this forms the complete APXB bundle —
    a self-contained cryptographic proof of everything the agent did this
    session, verifiable against the Nitro hardware cert chain without
    trusting the operator.

    Note: this ends the session. The gateway shuts down after responding.
    """
    return _post("/terminate")


@mcp.tool()
def session_info() -> dict:
    """
    Return the current session's attestation metadata.

    Includes the BUNDLE_HEADER line containing PCR measurements, session ID,
    bootstrap nonce, and the NSM attestation document. Save this at session
    start — it anchors the entire evidence chain to the hardware.
    """
    return _get("/session")


if __name__ == "__main__":
    mcp.run()
