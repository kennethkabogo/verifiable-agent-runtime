#!/usr/bin/env python3
"""
gateway_proxy: production-grade TCP↔vsock forwarder for the VAR gateway.

Same plumbing as vsock_bridge.py (the dev/operator tool), but meant to run
unattended under systemd rather than by hand over an SSH tunnel:
  - no VAR_BRIDGE_DEV acknowledgment gate
  - connection accept/close events logged (journald via stdout)
  - bounded concurrent connections so an unattended process can't be driven
    into unbounded thread growth
  - idle timeout on both directions of each connection, so a client that
    connects and sends nothing (or stops reading mid-response) can't hold a
    connection slot indefinitely
  - clean SIGTERM/SIGINT shutdown

This does not implement its own authentication. Binds 127.0.0.1 only — it is
not a public listener. A reverse proxy terminating TLS (separate piece of
work) sits in front of it for external traffic, and request authentication
is enforced inside the enclave by VAR-gateway's own Authorization: Bearer
check (see src/runtime/http.zig) — the proxy only forwards bytes.

Usage:
    python3 gateway_proxy.py [--tcp-port 8765] [--vsock-cid 16] [--vsock-port 8765] [--max-conns 64]
"""
import argparse
import signal
import socket
import sys
import threading
import time

_active = 0
_active_lock = threading.Lock()
_shutdown = threading.Event()


def _log(msg: str) -> None:
    print(f"[gateway-proxy] {msg}", flush=True)


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except socket.timeout:
        _log("idle timeout, closing connection")
    except OSError:
        pass
    finally:
        try:
            src.shutdown(socket.SHUT_RD)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(client: socket.socket, addr, vsock_cid: int, vsock_port: int, idle_timeout: float) -> None:
    global _active
    start = time.monotonic()
    enclave = None
    try:
        # Bounds every blocking recv/sendall on both sockets, in both pipe
        # directions, to idle_timeout. A client that connects and sends
        # nothing (or stops reading mid-response) no longer holds a slot
        # forever -- each stalled direction times out and tears the whole
        # connection down instead.
        client.settimeout(idle_timeout)
        enclave = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        enclave.settimeout(idle_timeout)
        enclave.connect((vsock_cid, vsock_port))
        t = threading.Thread(target=_pipe, args=(enclave, client), daemon=True)
        t.start()
        _pipe(client, enclave)
    except Exception as exc:
        _log(f"vsock connect/forward CID={vsock_cid} port={vsock_port} failed: {exc}")
    finally:
        if enclave is not None:
            enclave.close()
        client.close()
        with _active_lock:
            _active -= 1
        _log(f"closed {addr[0]}:{addr[1]} after {time.monotonic() - start:.1f}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Production TCP→vsock proxy for the VAR gateway")
    parser.add_argument("--tcp-port", type=int, default=8765, metavar="PORT")
    parser.add_argument("--vsock-cid", type=int, default=16, metavar="CID")
    parser.add_argument("--vsock-port", type=int, default=8765, metavar="PORT")
    parser.add_argument("--max-conns", type=int, default=64, metavar="N")
    parser.add_argument(
        "--idle-timeout", type=float, default=60.0, metavar="SECONDS",
        help="close a connection if neither side sends data for this long",
    )
    args = parser.parse_args()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", args.tcp_port))
    server.listen(16)
    server.settimeout(1.0)

    def _stop(signum, _frame):
        _log(f"received signal {signum}, shutting down")
        _shutdown.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    _log(
        f"TCP 127.0.0.1:{args.tcp_port} → vsock CID={args.vsock_cid} "
        f"port={args.vsock_port} (max {args.max_conns} concurrent)"
    )

    global _active
    while not _shutdown.is_set():
        try:
            client, addr = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        with _active_lock:
            if _active >= args.max_conns:
                _log(f"rejecting {addr[0]}:{addr[1]}: at max-conns={args.max_conns}")
                client.close()
                continue
            _active += 1

        _log(f"accepted {addr[0]}:{addr[1]} (active={_active})")
        threading.Thread(
            target=_handle,
            args=(client, addr, args.vsock_cid, args.vsock_port, args.idle_timeout),
            daemon=True,
        ).start()

    server.close()
    _log("stopped")


if __name__ == "__main__":
    main()
