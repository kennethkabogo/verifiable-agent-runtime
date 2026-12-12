#!/usr/bin/env python3
"""
test_weight_digest_tamper_detection.py — proves the re-verification step in
tools/model_weight_digest_case_study.py actually rejects a corrupted blob,
not just passes on the happy path.

Builds a scratch mirror of a real, locally-pulled Ollama model's manifest and
blob store: the untouched blobs are symlinked (no multi-GB copy), and exactly
one blob is physically copied and has a single byte flipped. Confirms
independently_verify_and_digest() raises on the tampered mirror, and that the
real, untouched model still verifies cleanly from its real location.

Does not modify anything under ~/.ollama — all tampering happens on copies in
a temporary directory that's removed on exit.

Usage:
    python3 tools/test_weight_digest_tamper_detection.py qwen3.5:9b
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import model_weight_digest_case_study as digest_tool  # noqa: E402


def build_tampered_mirror(model: str, scratch: Path) -> tuple[Path, Path]:
    real_manifest = digest_tool.resolve_manifest_path(model)
    manifest = json.loads(real_manifest.read_text())

    mirror_home = scratch / "ollama_home_tampered"
    name, tag = (model.split(":", 1) if ":" in model else (model, "latest"))
    manifest_dir = mirror_home / "manifests" / "registry.ollama.ai" / "library" / name
    blobs_dir = mirror_home / "blobs"
    manifest_dir.mkdir(parents=True)
    blobs_dir.mkdir(parents=True)

    manifest_dest = manifest_dir / tag
    manifest_dest.write_text(real_manifest.read_text())

    layers = manifest["layers"]
    tamper_target = min(layers, key=lambda layer: layer["size"])
    target_name = tamper_target.get("name", tamper_target["mediaType"])
    print(f"      tampering with layer {target_name!r} "
          f"({tamper_target['size']} bytes) — flipping its first byte")

    for layer in layers:
        algo, hexdigest = layer["digest"].split(":", 1)
        dest = blobs_dir / f"{algo}-{hexdigest}"
        real_path = digest_tool.blob_path(layer["digest"])
        if layer is tamper_target:
            shutil.copyfile(real_path, dest)
            with open(dest, "r+b") as f:
                first_byte = f.read(1)
                f.seek(0)
                f.write(bytes([first_byte[0] ^ 0xFF]))
        else:
            dest.symlink_to(real_path)

    return manifest_dest, mirror_home


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("model", help="Ollama model name, e.g. qwen3.5:9b")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="weight-digest-tamper-test-") as tmp:
        scratch = Path(tmp)

        print("[1/2] real, untampered model should verify cleanly ...")
        real_manifest = digest_tool.resolve_manifest_path(args.model)
        clean_result = digest_tool.independently_verify_and_digest(real_manifest)
        print(f"      OK — weight_digest={clean_result['weight_digest']}")

        print("[2/2] mirror with one flipped byte should be REJECTED ...")
        tampered_manifest, mirror_home = build_tampered_mirror(args.model, scratch)
        try:
            digest_tool.independently_verify_and_digest(tampered_manifest, ollama_home=mirror_home)
        except ValueError as exc:
            if "TAMPERING DETECTED" not in str(exc):
                raise
            print(f"      correctly rejected: {exc}")
            print()
            print("RESULT: PASS -- tamper detection works")
            return 0

        print("      ERROR: tampered blob was NOT detected!", file=sys.stderr)
        print()
        print("RESULT: FAIL -- tamper detection did not catch a corrupted blob", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
