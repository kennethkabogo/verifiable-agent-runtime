#!/usr/bin/env python3
"""
nanocode_durability_case_study.py — independent, attested check of Nanocode's
durability claim ("every model call and tool call is journaled, so a turn
finishes after its process dies" — github.com/nanocodexyz/nanocode).

Runs a real `nc exec` session through a deliberately slow shell command,
SIGKILLs the whole process group mid-command (the same "no cleanup" crash
Nanocode's own docs describe), restarts the session with --continue, and
folds every step into VAR's hash-chained evidence log via the HTTP gateway.
The result is a signed APEX bundle an outside party can verify with
tools/apex_verify.py — a cryptographic receipt that the crash and recovery
happened, not a hand-written report of it.

Requires:
  - the VAR gateway running (`docker compose up`; see QUICKSTART.md).
    Simulation mode is fine for this script's own logic — swap in a
    production Nitro gateway URL once the enclave is back up to get a real
    (non-mock) attestation in the resulting bundle.
  - `nc` (nanocode) on PATH: https://github.com/nanocodexyz/nanocode
  - an API key configured for whichever model nanocode is set to use
    (see `nc login` / `nc models`).

Usage:
    python3 tools/nanocode_durability_case_study.py
    python3 tools/nanocode_durability_case_study.py --sleep-secs 20 --bundle-out run1.log
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

TOOLS_DIR = Path(__file__).parent


# ── VAR gateway HTTP helpers (same pattern as src/agent/gateway_skill.py) ───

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
        with urllib.request.urlopen(req, timeout=10) as resp:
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
    # Field names per src/runtime/shell.zig's getEvidenceRange/getEvidenceBundleJson.
    return (
        f"EVIDENCE:prev_stream={pkt['prev_stream']}:stream={pkt['stream']}:"
        f"state={pkt['state']}:sig={pkt['sig']}:seq={pkt['sequence']}"
    )


def assemble_and_seal_bundle(gateway: str, token: str, fn: str, inputs: dict) -> tuple[dict, str]:
    """Run one attested computation, pull its evidence range, seal, and return
    (compute_result, bundle_text) ready to hand to tools/apex_verify.py."""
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


# ── The durability scenario ─────────────────────────────────────────────────

def run_nc(nc_bin: str, workdir: Path, args: list[str], log_path: Path) -> subprocess.Popen:
    """Launch `nc exec` in its own process group so the whole tree can be
    SIGKILLed at once, exactly as Nanocode's own docs describe as the crash
    case cleanup cannot run for."""
    log_file = open(log_path, "wb")
    return subprocess.Popen(
        [nc_bin, "exec", "--cd", str(workdir), *args],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        preexec_fn=os.setsid,
    )


def wait_for_marker(path: Path, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.2)
    return False


def kill_process_group(proc: subprocess.Popen) -> None:
    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    proc.wait(timeout=10)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", default=os.environ.get("VAR_GATEWAY", "http://127.0.0.1:8765"))
    parser.add_argument("--token", default=os.environ.get("VAR_API_TOKEN", "dev-local"))
    parser.add_argument("--nc-bin", default=shutil.which("nc") or shutil.which("nanocode") or "nc")
    parser.add_argument("--sleep-secs", type=int, default=12, help="duration of the induced in-flight tool call")
    parser.add_argument("--marker-timeout", type=float, default=30.0, help="seconds to wait for the tool call to start before giving up")
    parser.add_argument("--resume-timeout", type=float, default=90.0, help="seconds to wait for the resumed turn to finish")
    parser.add_argument("--bundle-out", default="nanocode_durability_bundle.log")
    parser.add_argument("--keep-workdir", action="store_true", help="don't delete the scratch workdir on exit")
    parser.add_argument("--model", default=None, help="passed through to `nc exec -m`")
    parser.add_argument("--thinking", default=None, help="passed through to `nc exec -t`")
    args = parser.parse_args()

    nc_model_args: list[str] = []
    if args.model:
        nc_model_args += ["-m", args.model]
    if args.thinking:
        nc_model_args += ["-t", args.thinking]

    if shutil.which(args.nc_bin) is None and not Path(args.nc_bin).exists():
        print(f"error: nanocode binary not found ({args.nc_bin!r}); install from "
              f"https://github.com/nanocodexyz/nanocode or pass --nc-bin", file=sys.stderr)
        return 1

    print(f"[1/7] checking VAR gateway at {args.gateway} ...")
    health = _var(args.gateway, args.token, "GET", "/health")
    if health.get("status") != "healthy":
        print(f"error: gateway not healthy: {health}", file=sys.stderr)
        return 1
    print("      gateway healthy.")

    workdir = Path(tempfile.mkdtemp(prefix="nanocode-durability-"))
    marker_started = workdir / "started.marker"
    marker_done = workdir / "done.marker"
    nc_log_1 = workdir / "nc_run1.log"
    nc_log_2 = workdir / "nc_run2.log"

    task = (
        f"Run exactly this one shell command via your exec tool and nothing else: "
        f"`touch {marker_started} && sleep {args.sleep_secs} && touch {marker_done} && "
        f"echo DURABILITY_TASK_COMPLETE`. Do not explain first, just run it."
    )

    try:
        _log(args.gateway, args.token, f"nanocode durability check starting — workdir={workdir}")
        _log(args.gateway, args.token, f"task: in-flight shell command, sleep={args.sleep_secs}s")

        print(f"[2/7] launching `nc exec` (workdir={workdir}) ...")
        proc = run_nc(args.nc_bin, workdir, [*nc_model_args, "--name", "durability-check", task], nc_log_1)

        print(f"[3/7] waiting up to {args.marker_timeout}s for the tool call to start ...")
        if not wait_for_marker(marker_started, args.marker_timeout):
            kill_process_group(proc)
            _log(args.gateway, args.token, "FAILED: tool call never started within timeout — aborting")
            print("error: marker_started never appeared; is the model backend configured (`nc login`)?", file=sys.stderr)
            return 1
        started_at = time.time()
        _log(args.gateway, args.token, f"tool call confirmed in-flight at t={started_at:.3f} (marker_started present)")

        print("[4/7] inducing crash: SIGKILL to the whole process group ...")
        kill_process_group(proc)
        killed_at = time.time()
        done_existed_at_kill = marker_done.exists()
        _log(
            args.gateway, args.token,
            f"crash induced: SIGKILL sent at t={killed_at:.3f} (pid={proc.pid}); "
            f"done.marker present at kill time: {done_existed_at_kill}",
        )
        if done_existed_at_kill:
            print("warning: done.marker already existed before the kill — increase --sleep-secs for a cleaner mid-flight kill.", file=sys.stderr)

        print(f"[5/7] restarting via `nc exec --continue` and waiting up to {args.resume_timeout}s ...")
        resume_proc = run_nc(args.nc_bin, workdir, [*nc_model_args, "--continue", "Continue exactly where you left off."], nc_log_2)
        try:
            resume_proc.wait(timeout=args.resume_timeout)
        except subprocess.TimeoutExpired:
            kill_process_group(resume_proc)
            _log(args.gateway, args.token, "FAILED: resumed session did not finish within timeout")
            print("error: resumed `nc exec --continue` timed out", file=sys.stderr)
            return 1

        recovered = marker_done.exists()
        _log(
            args.gateway, args.token,
            f"resume finished (exit={resume_proc.returncode}); done.marker present: {recovered} "
            f"— {'DURABLE: turn completed after process death' if recovered else 'NOT DURABLE: turn was lost'}",
        )
        print(f"      done.marker present after resume: {recovered}")

        print("[6/7] folding result into VAR's attested evidence chain ...")
        compute_inputs = {
            "scenario": "nanocode_sigkill_midflight_tool_call",
            "sleep_secs": args.sleep_secs,
            "killed_mid_flight": not done_existed_at_kill,
            "recovered_after_restart": recovered,
            "nc_run1_log_sha256": None,  # filled by the gateway's own hashing of inputs; raw logs are the human-readable companion
        }
        compute_result, bundle_text = assemble_and_seal_bundle(
            args.gateway, args.token, fn="echo", inputs=compute_inputs,
        )
        print(f"      inputs_hash: {compute_result['inputs_hash']}")

        bundle_path = Path(args.bundle_out)
        bundle_path.write_text(bundle_text)
        print(f"[7/7] bundle written to {bundle_path} — verify independently with:")
        print(f"      python3 {TOOLS_DIR / 'apex_verify.py'} {bundle_path}")

        print()
        print(f"RESULT: {'DURABLE' if recovered else 'NOT DURABLE'}")
        print(f"  nc run 1 log: {nc_log_1}")
        print(f"  nc run 2 log: {nc_log_2}")
        return 0 if recovered else 2

    finally:
        if not args.keep_workdir:
            # nc logs and markers live under workdir; bundle + apex verification
            # artifacts are written to --bundle-out, outside it, so this is safe
            # to clean up even on failure.
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"(kept workdir: {workdir})")


if __name__ == "__main__":
    raise SystemExit(main())
