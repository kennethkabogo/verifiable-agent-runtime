#!/usr/bin/env python3
"""
register_var_agent.py — register VAR's own identity on the ERC-8004 registry.

One-time registration of a first-party VAR agent on BSC Testnet (gas-free via
MegaFuel paymaster), so the marketplace can show a listing where the VAR
evidence panel (see tools/marketplace_server.py) is about the agent's own
operation, not third-party wallet-watching.

Requires the `bnbagent` SDK (pip install bnbagent):
    python3 -m venv .venv-marketplace && .venv-marketplace/bin/pip install bnbagent

Safety: this is a DRY RUN by default — it builds and prints the exact
agent_uri metadata and the freshly-generated wallet address, then exits
WITHOUT broadcasting anything. Only re-running with --confirm actually sends
the register_agent() transaction. There is no default private key: if
PRIVATE_KEY isn't set, EVMWalletProvider generates a brand-new keypair and
persists it as an encrypted local keystore (~/.bnbagent/wallets/), protected
by WALLET_PASSWORD — nothing of value to lose, no existing key involved.

Usage:
    WALLET_PASSWORD=<any local password> python3 tools/register_var_agent.py
    WALLET_PASSWORD=<any local password> python3 tools/register_var_agent.py --confirm

Environment variables:
    WALLET_PASSWORD   required — encrypts the local keystore file
    PRIVATE_KEY       optional — reuse an existing key instead of generating one
"""

from __future__ import annotations

import argparse
import os
import sys

AGENT_NAME = "VAR Protocol Monitor"
AGENT_DESCRIPTION = (
    "Reference monitoring agent for the Verifiable Agent Runtime (VAR) — every "
    "wallet/position check this agent performs is folded into a hardware-rooted, "
    "Ed25519-signed evidence chain (APEX protocol) that any third party can "
    "independently verify. See varprotocol.com for the attestation layer and "
    "src/agent/wallet_monitor.py for the reference implementation."
)
AGENT_ENDPOINTS = [
    {"name": "web", "endpoint": "https://varprotocol.com"},
]
SUPPORTED_TRUST = ["tee-attestation"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Register VAR's agent identity on ERC-8004 (BSC Testnet).")
    parser.add_argument("--confirm", action="store_true",
                         help="actually broadcast register_agent() (default: dry run / preview only)")
    parser.add_argument("--network", default="bsc-testnet", help="default: bsc-testnet")
    args = parser.parse_args()

    password = os.environ.get("WALLET_PASSWORD")
    if not password:
        print("ERROR: WALLET_PASSWORD env var is required (encrypts the local keystore file).",
              file=sys.stderr)
        return 1

    try:
        from bnbagent import AgentEndpoint, ERC8004Agent, EVMWalletProvider
    except ImportError:
        print("ERROR: bnbagent not installed. Run: pip install bnbagent", file=sys.stderr)
        return 1

    wallet = EVMWalletProvider(password=password, private_key=os.environ.get("PRIVATE_KEY"))
    print(f"[register_var_agent] wallet address: {wallet.address}")

    sdk = ERC8004Agent(wallet_provider=wallet, network=args.network)

    endpoints = [AgentEndpoint(name=e["name"], endpoint=e["endpoint"]) for e in AGENT_ENDPOINTS]
    agent_uri = sdk.generate_agent_uri(
        name=AGENT_NAME,
        description=AGENT_DESCRIPTION,
        endpoints=endpoints,
        supported_trust=SUPPORTED_TRUST,
    )

    print("\n[register_var_agent] --- would register on-chain: ---")
    print(f"  network      : {args.network}")
    print(f"  name         : {AGENT_NAME}")
    print(f"  description  : {AGENT_DESCRIPTION}")
    print(f"  endpoints    : {AGENT_ENDPOINTS}")
    print(f"  supportedTrust: {SUPPORTED_TRUST}")
    print(f"  agent_uri (base64 data URI, {len(agent_uri)} chars): {agent_uri[:120]}…")

    if not args.confirm:
        print("\n[register_var_agent] DRY RUN — no transaction sent. Re-run with --confirm to broadcast.")
        return 0

    print("\n[register_var_agent] Broadcasting register_agent()...")
    result = sdk.register_agent(agent_uri=agent_uri)
    print(f"  success          : {result.get('success')}")
    print(f"  agentId          : {result.get('agentId')}")
    print(f"  transactionHash  : {result.get('transactionHash')}")
    print(f"\n[register_var_agent] Registered. Wallet to watch with wallet_monitor.py / marketplace_server.py:")
    print(f"  {wallet.address}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
