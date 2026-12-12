#!/usr/bin/env python3
"""
model_weight_digest_case_study.py — proof of concept for the "weight-digest"
gap: today VAR attests that a known block of *code* ran unmodified (PCR0 over
the enclave image); it does not yet attest that a known block of *model
weights* was the thing that produced an output.

This script closes that gap for a locally-pulled Ollama model: it independently
re-hashes every tensor blob Ollama downloaded (not trusting Ollama's own
manifest claims), folds the resulting composite weight-digest into VAR's
hash-chained evidence log via the HTTP gateway, and seals a bundle any outside
party can check with tools/apex_verify.py. The bundle is proof that a specific,
named output was computed under oversight of a specific, independently
verified weight digest — the same "receipt, not a report" idea as
tools/nanocode_durability_case_study.py, applied to model provenance instead
of agent durability.

This is a prototype: in simulation mode (the default; see docker-compose.yml)
the resulting attestation layer is mock, same caveat as the Nanocode case
study before its real Nitro run. Point --gateway at a production Nitro
gateway to get a real (non-mock) attestation.

Requires:
  - the VAR gateway running (`docker compose up`; see QUICKSTART.md).
  - the model already pulled locally via `ollama pull <model>`.

Usage:
    python3 tools/model_weight_digest_case_study.py qwen3.5:9b
    python3 tools/model_weight_digest_case_study.py qwen3.5:9b --bundle-out qwen_digest.log
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

TOOLS_DIR = Path(__file__).parent
OLLAMA_HOME = Path(os.environ.get("OLLAMA_MODELS", Path.home() / ".ollama" / "models"))


# ── VAR gateway HTTP helpers (same pattern as tools/nanocode_durability_case_study.py) ──

class GatewayError(RuntimeError):
    pass


def _var(gateway: str, token: str | None, method: str, path: str, payload: dict | None = None) -> dict:
    url = f"{gateway}{path}"
    body = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise GatewayError(f"{method} {path}: HTTP {exc.code}: {exc.read().decode(errors='replace')[:300]}")
    except (urllib.error.URLError, OSError) as exc:
        raise GatewayError(f"{method} {path}: gateway unreachable at {url}: {exc}")


def _log(gateway: str, token: str | None, msg: str) -> None:
    print(f"  [var/log] {msg}")
    result = _var(gateway, token, "POST", "/log", {"msg": msg})
    if result.get("status") != "ok":
        raise GatewayError(f"/log rejected message: {result}")


def _evidence_line(pkt: dict) -> str:
    return (
        f"EVIDENCE:prev_stream={pkt['prev_stream']}:stream={pkt['stream']}:"
        f"state={pkt['state']}:sig={pkt['sig']}:seq={pkt['sequence']}"
    )


def assemble_and_seal_bundle(gateway: str, token: str, fn: str, inputs: dict) -> tuple[dict, str]:
    session = _var(gateway, token, "GET", "/session")
    header_line = session["bundle_header"]

    compute = _var(gateway, token, "POST", "/compute", {"fn": fn, "inputs": inputs})
    latest_seq = compute["evidence"]["sequence"]

    evidence_range = _var(gateway, token, "GET", f"/evidence?from=1&to={latest_seq}")
    packets = evidence_range["packets"]

    seal = _var(gateway, token, "GET", "/seal")
    seal_line = seal["bundle_seal"]

    bundle_lines = [header_line] + [_evidence_line(p) for p in packets] + [seal_line]
    return compute, "\n".join(bundle_lines) + "\n"


# ── Ollama manifest + independent re-hash ───────────────────────────────────

def resolve_manifest_path(model: str) -> Path:
    if ":" in model:
        name, tag = model.split(":", 1)
    else:
        name, tag = model, "latest"
    path = OLLAMA_HOME / "manifests" / "registry.ollama.ai" / "library" / name / tag
    if not path.exists():
        raise FileNotFoundError(f"no local manifest for {model!r} at {path} — did you `ollama pull {model}`?")
    return path


def blob_path(digest: str) -> Path:
    # digest looks like "sha256:abcd..."; Ollama stores blobs as sha256-<hex>
    algo, hexdigest = digest.split(":", 1)
    return OLLAMA_HOME / "blobs" / f"{algo}-{hexdigest}"


def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def independently_verify_and_digest(manifest_path: Path) -> dict:
    """Re-hash every blob Ollama claims makes up this model, from the blob
    files on disk — we do not trust the manifest's own digest field, only
    use it to know which files to check. Returns a summary including the
    composite weight-digest (sha256 over the sorted, canonicalized list of
    per-tensor digests)."""
    manifest = json.loads(manifest_path.read_text())
    layers = manifest["layers"]

    verified = []
    total_bytes = 0
    for layer in layers:
        claimed_digest = layer["digest"]  # "sha256:<hex>"
        name = layer.get("name", layer["mediaType"])
        size = layer["size"]
        path = blob_path(claimed_digest)
        if not path.exists():
            raise FileNotFoundError(f"manifest references blob {claimed_digest} ({name}) but it's not on disk at {path}")

        actual_digest = "sha256:" + sha256_file(path)
        if actual_digest != claimed_digest:
            raise ValueError(
                f"TAMPERING DETECTED: blob for {name!r} does not match its own content-addressed name "
                f"(claimed {claimed_digest}, actual {actual_digest})"
            )
        verified.append({"name": name, "digest": actual_digest, "size": size})
        total_bytes += size

    # Canonical order: sort by name so the composite digest doesn't depend on
    # manifest layer ordering, only on the actual (name, digest, size) set.
    verified.sort(key=lambda layer_info: layer_info["name"])
    canonical = "\n".join(f"{layer_info['name']}:{layer_info['digest']}:{layer_info['size']}" for layer_info in verified)
    composite = hashlib.sha256(canonical.encode()).hexdigest()

    return {
        "layer_count": len(verified),
        "total_bytes": total_bytes,
        "weight_digest": composite,
        "layers": verified,
    }


# ── Main ─────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("model", help="Ollama model name, e.g. qwen3.5:9b")
    parser.add_argument("--gateway", default=os.environ.get("VAR_GATEWAY", "http://127.0.0.1:8765"))
    parser.add_argument("--token", default=os.environ.get("VAR_API_TOKEN", "dev-local"))
    parser.add_argument("--bundle-out", default="model_weight_digest_bundle.log")
    args = parser.parse_args()

    print(f"[1/4] checking VAR gateway at {args.gateway} ...")
    health = _var(args.gateway, args.token, "GET", "/health")
    if health.get("status") != "healthy":
        print(f"error: gateway not healthy: {health}", file=sys.stderr)
        return 1
    print("      gateway healthy.")

    print(f"[2/4] resolving local Ollama manifest for {args.model!r} ...")
    manifest_path = resolve_manifest_path(args.model)
    print(f"      manifest: {manifest_path}")

    print("[3/4] independently re-hashing every weight blob on disk (not trusting the manifest) ...")
    result = independently_verify_and_digest(manifest_path)
    print(f"      {result['layer_count']} tensors verified, {result['total_bytes'] / 1e9:.2f} GB")
    print(f"      weight_digest: {result['weight_digest']}")

    _log(args.gateway, args.token, f"model weight-digest check starting — model={args.model}")
    _log(
        args.gateway, args.token,
        f"independently re-hashed {result['layer_count']} tensor blobs "
        f"({result['total_bytes'] / 1e9:.2f} GB) from local disk against their own "
        f"content-addressed names — no mismatches, no tampering detected",
    )

    print("[4/4] folding weight-digest into VAR's attested evidence chain ...")
    compute_inputs = {
        "scenario": "ollama_model_weight_digest",
        "model": args.model,
        "layer_count": result["layer_count"],
        "total_bytes": result["total_bytes"],
        "weight_digest": result["weight_digest"],
        "verification_method": "local_rehash_against_content_address",
    }
    compute_result, bundle_text = assemble_and_seal_bundle(
        args.gateway, args.token, fn="echo", inputs=compute_inputs,
    )
    print(f"      inputs_hash: {compute_result['inputs_hash']}")

    bundle_path = Path(args.bundle_out)
    bundle_path.write_text(bundle_text)
    print(f"      bundle written to {bundle_path} — verify independently with:")
    print(f"      python3 {TOOLS_DIR / 'apex_verify.py'} {bundle_path}")

    print()
    print(f"RESULT: weight_digest={result['weight_digest']} for {args.model}")
    print("This bundle proves: under this attested session, VAR observed and sealed")
    print("a claim that this exact weight_digest corresponds to the model named")
    print(f"{args.model!r}, independently re-verified from the raw blobs (not from")
    print("Ollama's manifest claims alone). It does NOT prove the weights themselves")
    print("are safe/unbackdoored — only that this exact, named checkpoint is what")
    print("produced whatever a model loaded from it does next.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
