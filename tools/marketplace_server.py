#!/usr/bin/env python3
"""
marketplace_server.py — ERC-8004 agent browse/compare marketplace, backed by VAR.

Reads real agents from the ERC-8004 Identity Registry on BNB Smart Chain via
plain JSON-RPC eth_call (no web3.py — same stdlib-only pattern as
src/agent/wallet_monitor.py) and serves a browse/compare UI. For any agent
with a resolvable wallet address, the compare view can pull a live
VAR-attested evidence bundle for that wallet by reusing wallet_monitor.py's
check-and-attest logic — showing the gap between "onchain identity claims"
(ERC-8004 metadata, self-reported) and "cryptographically attested execution
evidence" (VAR's hash-chained, signed record).

Usage:
    python3 tools/marketplace_server.py [--port 8090] [--registry 0x...] [--rpc URL]

Environment variables:
    VAR_GATEWAY   base URL of the VAR gateway (default: http://127.0.0.1:8765)
    VAR_API_TOKEN bearer token for the gateway, if configured
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import re
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

# ── Load wallet_monitor.py as a module (reuse its gateway + RPC helpers) ────

_TOOLS_DIR = Path(__file__).parent
_WALLET_MONITOR_PATH = _TOOLS_DIR.parent / "src" / "agent" / "wallet_monitor.py"
_spec = importlib.util.spec_from_file_location("wallet_monitor", _WALLET_MONITOR_PATH)
wallet_monitor = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
sys.modules["wallet_monitor"] = wallet_monitor
_spec.loader.exec_module(wallet_monitor)  # type: ignore[union-attr]

_MARKETPLACE_HTML_PATH = _TOOLS_DIR / "marketplace.html"

DEFAULT_RPC = "https://bsc-dataseed.binance.org"
DEFAULT_REGISTRY = "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432"  # ERC-8004 Identity Registry, BSC mainnet
TOKEN_URI_SELECTOR = "0xc87b56dd"  # tokenURI(uint256)

RPC_URL = DEFAULT_RPC
REGISTRY_ADDR = DEFAULT_REGISTRY


# ── ERC-8004 Identity Registry client (plain JSON-RPC, no deps) ─────────────

def _rpc(method: str, params: list) -> dict:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(
        RPC_URL, data=payload, headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as resp:
        return json.loads(resp.read())


def _decode_abi_string(hex_result: str) -> str:
    """Decode a Solidity `string` return value: [offset(32)][length(32)][data]."""
    raw = bytes.fromhex(hex_result[2:])
    if len(raw) < 64:
        raise ValueError("response too short to be an ABI-encoded string")
    length = int.from_bytes(raw[32:64], "big")
    return raw[64:64 + length].decode("utf-8", errors="replace")


def _token_uri_raw(agent_id: int) -> str | None:
    """Call tokenURI(agent_id). Returns None if the call reverts (unregistered/burned id)."""
    data = TOKEN_URI_SELECTOR + format(agent_id, "064x")
    result = _rpc("eth_call", [{"to": REGISTRY_ADDR, "data": data}, "latest"])
    if "error" in result:
        return None
    return _decode_abi_string(result["result"])


def _extract_wallet(meta: dict) -> str | None:
    """ERC-8004 metadata may embed an operator wallet as a services[] entry
    named "agentWallet" with endpoint "eip155:<chainId>:<address>" (CAIP-10-ish)."""
    for svc in meta.get("services") or []:
        if isinstance(svc, dict) and svc.get("name") == "agentWallet":
            endpoint = svc.get("endpoint", "")
            parts = endpoint.split(":")
            if parts and parts[-1].startswith("0x"):
                return parts[-1]
    return None


def _normalize(agent_id: int, meta: dict) -> dict:
    return {
        "agent_id": agent_id,
        "name": meta.get("name"),
        "description": meta.get("description"),
        "image": meta.get("image"),
        "services": meta.get("services"),
        "x402_support": meta.get("x402Support"),
        "active": meta.get("active"),
        "supported_trust": meta.get("supportedTrust"),
        "wallet": _extract_wallet(meta),
        "malformed": False,
    }


def _parse_metadata(agent_id: int, raw: str) -> dict:
    """Parse a tokenURI() result into a normalized agent record.

    Real registry data is inconsistent (confirmed live: some agents' tokenURI
    is a bare address or a plain URL, not JSON at all) — malformed entries are
    surfaced honestly rather than hidden or defaulted away.
    """
    json_text: str | None = None
    if raw.startswith("data:application/json;base64,"):
        try:
            json_text = base64.b64decode(raw.split(",", 1)[1]).decode("utf-8")
        except Exception:
            return {"agent_id": agent_id, "raw": raw, "malformed": True}
    elif raw.strip().startswith("{"):
        json_text = raw

    if json_text is not None:
        try:
            meta = json.loads(json_text)
            if isinstance(meta, dict):
                return _normalize(agent_id, meta)
        except json.JSONDecodeError:
            pass

    return {"agent_id": agent_id, "raw": raw, "malformed": True}


def fetch_agent(agent_id: int) -> dict | None:
    """Fetch and normalize one agent record. None if the id isn't registered."""
    raw = _token_uri_raw(agent_id)
    if raw is None:
        return None
    return _parse_metadata(agent_id, raw)


def list_agents(start: int = 1, count: int = 60) -> list[dict]:
    """Probe a sequential id range (this registry has no ERC721Enumerable
    totalSupply(), confirmed live — reverts — so there's no single call to
    list all agents; sequential ids are dense in practice)."""
    agents = []
    for agent_id in range(start, start + count):
        agent = fetch_agent(agent_id)
        if agent is not None:
            agents.append(agent)
    return agents


# ── VAR evidence tie-in (reuses wallet_monitor.py's gateway helpers) ────────

def get_var_evidence(wallet: str) -> dict:
    if not wallet_monitor.health_check():
        return {"verified": False, "reason": "VAR gateway unreachable"}
    try:
        balance_wei = wallet_monitor.get_balance_wei(RPC_URL, wallet)
        nonce = wallet_monitor.get_nonce(RPC_URL, wallet)
        block = wallet_monitor.get_block_number(RPC_URL)
    except Exception as exc:
        return {"verified": False, "reason": f"chain read failed: {exc}"}

    balance_bnb = balance_wei / 10**18
    check = {
        "wallet": wallet,
        "balance_bnb": round(balance_bnb, 8),
        "nonce": nonce,
        "block": block,
        "timestamp": int(time.time()),
        "source": "marketplace_verify",
    }
    wallet_monitor.log(
        f"marketplace verify: {wallet} balance={balance_bnb:.6f} BNB nonce={nonce} block={block}"
    )
    wallet_monitor.compute("echo", check)

    return {
        "verified": True,
        "check": check,
        "evidence": wallet_monitor.get_evidence(),
        "attestation": wallet_monitor.get_attestation(),
    }


# ── HTTP server ──────────────────────────────────────────────────────────────

_AGENT_PATH_RE = re.compile(r"^/api/agents/(\d+)(/verify)?$")


class MarketplaceHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[marketplace_server] {self.client_address[0]} - {fmt % args}\n")

    def _send_json(self, status: int, payload) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_html(self) -> None:
        try:
            body = _MARKETPLACE_HTML_PATH.read_bytes()
        except OSError as exc:
            self._send_json(500, {"ok": False, "error": f"marketplace.html not found: {exc}"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._serve_html()
            return

        if path == "/api/agents":
            qs = parse_qs(parsed.query)
            try:
                start = int(qs.get("start", ["1"])[0])
                count = min(int(qs.get("count", ["60"])[0]), 200)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "start/count must be integers"})
                return
            try:
                agents = list_agents(start=start, count=count)
                self._send_json(200, {"ok": True, "agents": agents})
            except Exception as exc:
                self._send_json(502, {"ok": False, "error": f"registry read failed: {exc}"})
            return

        m = _AGENT_PATH_RE.match(path)
        if m:
            agent_id = int(m.group(1))
            is_verify = m.group(2) == "/verify"
            try:
                agent = fetch_agent(agent_id)
            except Exception as exc:
                self._send_json(502, {"ok": False, "error": f"registry read failed: {exc}"})
                return
            if agent is None:
                self._send_json(404, {"ok": False, "error": f"agent {agent_id} not registered"})
                return
            if not is_verify:
                self._send_json(200, {"ok": True, "agent": agent})
                return
            wallet = agent.get("wallet")
            if not wallet:
                self._send_json(200, {"ok": True, "verified": False, "reason": "agent has no resolvable wallet"})
                return
            try:
                result = get_var_evidence(wallet)
            except Exception as exc:
                self._send_json(502, {"ok": False, "error": f"VAR evidence check failed: {exc}"})
                return
            self._send_json(200, {"ok": True, **result})
            return

        self._send_json(404, {"ok": False, "error": "not found"})


def main() -> int:
    global RPC_URL, REGISTRY_ADDR

    parser = argparse.ArgumentParser(description="VAR-backed ERC-8004 marketplace server.")
    parser.add_argument("--port", type=int, default=8090, metavar="PORT")
    parser.add_argument("--rpc", default=DEFAULT_RPC, metavar="URL", help="BSC JSON-RPC endpoint")
    parser.add_argument("--registry", default=DEFAULT_REGISTRY, metavar="0x...",
                         help="ERC-8004 Identity Registry contract address")
    args = parser.parse_args()

    RPC_URL = args.rpc
    REGISTRY_ADDR = args.registry

    server = ThreadingHTTPServer(("127.0.0.1", args.port), MarketplaceHandler)
    print(f"[marketplace_server] listening on http://127.0.0.1:{args.port}")
    print(f"[marketplace_server] registry={REGISTRY_ADDR} rpc={RPC_URL}")
    print(f"[marketplace_server] VAR gateway={wallet_monitor.GATEWAY}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
