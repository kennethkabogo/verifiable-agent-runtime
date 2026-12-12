#!/usr/bin/env python3
"""
check_pcr_authorization_freshness.py — the authorization-freshness variable:
does a clean apex_verify.py PASS mean the attesting enclave is one you
*currently* trust, or only that its own self-reported PCR0 matches its own
self-reported COSE attestation?

tools/apex_verify.py's Step 2 (src/.../apex_verify.py:589, _verify_nitro_cose)
checks that the segment header's hdr.pcr0/1/2 match what's cryptographically
embedded in the AWS-signed attestation document -- i.e. it confirms the
bundle isn't lying about its own PCR values. It never reads
infra/authorized-pcr-values.json (confirmed: that file is referenced nowhere
in tools/apex_verify.py, grep it yourself). So a bundle genuinely, correctly
attested by a real Nitro enclave running OLD, deprecated, or even
known-insecure code -- as long as nothing about the bundle itself is
internally inconsistent -- verifies as a clean PASS, with no signal that the
PCR0 it carries is stale relative to what's currently authorized.

This script is the check apex_verify.py does not do: it extracts a bundle's
PCR0 and looks it up against the append-only authorization log, reporting
whether it's the current entry, a superseded one (and what superseded it,
and why), or not authorized at all.

Usage:
    python3 tools/check_pcr_authorization_freshness.py <bundle_file>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).parent
REPO_ROOT = TOOLS_DIR.parent

sys.path.insert(0, str(TOOLS_DIR))
import apex_verify  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bundle_file")
    parser.add_argument(
        "--authorized-pcr-values",
        default=str(REPO_ROOT / "infra" / "authorized-pcr-values.json"),
    )
    args = parser.parse_args()

    lines = Path(args.bundle_file).read_text().splitlines()
    bundle = apex_verify.load_bundle(lines)
    pcr0 = bundle.segments[0].header.pcr0.hex()
    pcr1 = bundle.segments[0].header.pcr1.hex()
    pcr2 = bundle.segments[0].header.pcr2.hex()

    print(f"bundle's attested PCR0: {pcr0}")

    authlog = json.loads(Path(args.authorized_pcr_values).read_text())
    images = authlog["authorized_images"]

    matches = [img for img in images if img["pcr0"] == pcr0]

    print()
    if not matches:
        print("RESULT: NOT AUTHORIZED")
        print("  This PCR0 does not appear anywhere in the authorization log at all.")
        print("  apex_verify.py would still report a clean PASS for this bundle if its")
        print("  internal chain and signatures check out -- it has no concept of an")
        print("  authorization log to consult.")
        return 2

    match = matches[0]
    is_current = match is images[-1]
    idx = images.index(match)
    superseded_by = images[idx + 1:] if not is_current else []

    if is_current:
        print(f"RESULT: CURRENT — authorized {match['authorized_at']} as {match['git_tag']}")
        print("  This is the most recently authorized enclave build. No freshness issue.")
        return 0

    print(f"RESULT: SUPERSEDED — this PCR0 was authorized {match['authorized_at']} as "
          f"{match['git_tag']!r}, but is no longer the current entry.")
    print(f"  Superseded by: {', '.join(img['git_tag'] for img in superseded_by)}")
    print()
    print("  What superseded it, and why (from the authorization log's own description):")
    for img in superseded_by:
        sentences = [s.strip() for s in img["description"].split(". ") if s.strip()]
        reason = next((s for s in sentences if s != "Supersedes the previous entry"), sentences[0])
        print(f"    {img['git_tag']} ({img['authorized_at']}): {reason}.")
    print()
    print("  apex_verify.py would still report a clean PASS for a bundle carrying this")
    print("  PCR0, with no indication it's stale relative to what's currently trusted.")
    print("  A verifier that doesn't separately cross-check this log would have no way")
    print("  to know the difference between this and the current, fully-fixed build.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
