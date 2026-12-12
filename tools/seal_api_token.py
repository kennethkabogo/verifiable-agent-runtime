#!/usr/bin/env python3
"""
seal_api_token.py — Provision VAR_API_TOKEN for fetch-at-boot delivery.

One-time (or per-rotation) operator step that replaces baking VAR_API_TOKEN
into the EIF (Dockerfile.nitro's old --build-arg path). Produces the exact
sealed-blob wire format sealed_state.zig's sealBytes()/unsealBytes() expect:

    [sealed_dek_len : 4 bytes]   u32 LE
    [sealed_dek     : N bytes]   kms:Encrypt(KeyId, Plaintext=dek).CiphertextBlob
    [nonce          : 12 bytes]  AES-GCM nonce
    [tag            : 16 bytes]  AES-GCM authentication tag
    [ciphertext     : M bytes]   AES-256-GCM ciphertext of (signature || token)

Why the signature: kms:Encrypt on this key is granted to the EC2 instance
role too (it needs it for hibernate/resume sealing — see
var-kms-proxy.service), and kms:Decrypt is gated only on PCR0 attestation,
not on who produced the ciphertext. Without a signature, anything with that
same kms:Encrypt grant — i.e. the host itself — could mint its own sealed
blob with a token of its choosing and the enclave would accept it as
legitimate, defeating the point of authenticating callers at all. Signing
the token with an offline Ed25519 key, whose public half (and only the
public half) is baked into the EIF as VAR_API_TOKEN_SIGN_PUBKEY, means only
whoever holds the private key — never the host, never this script's
caller unless they also hold it — can produce a token the enclave will
accept. See fetchProxyApiToken's verification step in src/http_main.zig.

No NSM/attestation is needed for the KMS step: it's a plain kms:Encrypt
call, which the key policy's root-delegation statement authorizes for any
IAM principal with kms:Encrypt (see infra/kms-key-policy.json and
var-kms-proxy.service's header comment). Only kms:Decrypt, which the
enclave performs at boot via the Nitro recipient flow, is gated by the
PCR0 attestation condition.

The sealed blob is uploaded straight to SSM Parameter Store (SecureString)
via boto3, never touching a shell argv or a file on disk, so it can't leak
via `ps` or shell history. The host-side proxy then fetches that parameter
once, at install/rotation time, into a local file (see `make install-proxy`
and --api-token-ciphertext-file in proxy.py).

The signing *private* key must never be generated on, uploaded to, or
read from the host or this repo. Generate it with --genkey on a machine you
trust, keep the resulting file offline (e.g. a password manager), and bake
only the printed public key hex into Dockerfile.nitro's
VAR_API_TOKEN_SIGN_PUBKEY. It only needs to exist wherever you run --seal.

Requires: pip install cryptography (for --genkey); pip install boto3 cryptography (for --seal)

Usage:
  # One-time: generate the signing keypair (run this yourself, not via an
  # agent or CI — the private key must never appear in a transcript or log).
  python3 tools/seal_api_token.py --genkey ~/var-token-signing-key.bin
  # => prints the public key hex; bake that into Dockerfile.nitro.

  # Seal (and re-seal on every rotation) a token from an existing SSM
  # parameter (e.g. the one baked-in builds used):
  python3 tools/seal_api_token.py --seal \\
      --key-id arn:aws:kms:us-east-1:606670635504:key/308f77f2-2556-4f66-a7d5-39c6c40508d2 \\
      --signing-key-file ~/var-token-signing-key.bin \\
      --token-ssm-param /var/gateway/api-token \\
      --out-ssm-param /var/gateway/api-token-sealed

  # Token from stdin (avoids argv entirely):
  echo -n "$TOKEN" | python3 tools/seal_api_token.py --seal --signing-key-file ... --key-id ... --out-ssm-param ...
"""

import argparse
import base64
import os
import stat
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# boto3 is only needed for --seal (KMS/SSM calls), not --genkey, so it's
# imported lazily at each use site below rather than at module load — this
# keeps `--genkey` runnable with just `pip install cryptography`.

SIGNATURE_LEN = 64


def _read_token(args) -> bytes:
    if args.token_ssm_param:
        import boto3
        ssm = boto3.client("ssm", region_name=args.region)
        resp = ssm.get_parameter(Name=args.token_ssm_param, WithDecryption=True)
        return resp["Parameter"]["Value"].encode()
    if not sys.stdin.isatty():
        data = sys.stdin.buffer.read().rstrip(b"\n")
        if data:
            return data
    raise SystemExit(
        "no token provided — pass --token-ssm-param or pipe the raw token via stdin"
    )


def _load_signing_key(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        seed = f.read()
    if len(seed) != 32:
        raise SystemExit(f"{path}: expected a 32-byte raw Ed25519 seed, got {len(seed)} bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def seal_bytes(kms, key_id: str, plaintext: bytes) -> bytes:
    """Mirror sealed_state.zig's sealBytes(): AES-256-GCM with a KMS-wrapped DEK."""
    dek = os.urandom(32)
    nonce = os.urandom(12)

    aesgcm = AESGCM(dek)
    sealed = aesgcm.encrypt(nonce, plaintext, None)  # ciphertext || 16-byte tag
    ciphertext, tag = sealed[:-16], sealed[-16:]

    sealed_dek = kms.encrypt(KeyId=key_id, Plaintext=dek)["CiphertextBlob"]

    blob = (
        struct.pack("<I", len(sealed_dek))
        + sealed_dek
        + nonce
        + tag
        + ciphertext
    )
    return blob


def _genkey(path: str) -> None:
    if os.path.exists(path):
        raise SystemExit(f"{path} already exists — refusing to overwrite a signing key")
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes_raw()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(seed)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)

    pub_hex = private_key.public_key().public_bytes_raw().hex()
    print(f"signing private key written to {path} (mode 600) — keep this offline, never commit it")
    print(f"public key (bake this into Dockerfile.nitro as VAR_API_TOKEN_SIGN_PUBKEY):\n{pub_hex}")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--genkey", metavar="PATH",
        help="generate a new Ed25519 signing keypair, write the private seed to PATH, "
             "and print the public key hex to bake into Dockerfile.nitro; does nothing else",
    )
    parser.add_argument("--seal", action="store_true", help="seal a token (the normal mode)")
    parser.add_argument(
        "--key-id",
        help="KMS key ID or ARN to seal under (must match VAR_KMS_KEY_ARN)",
    )
    parser.add_argument(
        "--signing-key-file", metavar="PATH",
        help="path to the raw 32-byte Ed25519 private seed from --genkey; "
             "never put this on the host or in SSM",
    )
    parser.add_argument(
        "--token-ssm-param", metavar="NAME",
        help="SSM parameter (SecureString) holding the plaintext token; "
             "if omitted, the token is read from stdin",
    )
    parser.add_argument(
        "--out-ssm-param", metavar="NAME",
        help="SSM parameter to write the sealed blob to (base64, SecureString). "
             "If omitted, the blob is base64-printed to stdout instead.",
    )
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION"))
    args = parser.parse_args()

    if args.genkey:
        _genkey(args.genkey)
        return

    if not args.seal:
        raise SystemExit("pass --genkey PATH or --seal (with --key-id and --signing-key-file)")
    if not args.key_id or not args.signing_key_file:
        raise SystemExit("--seal requires --key-id and --signing-key-file")

    signing_key = _load_signing_key(args.signing_key_file)
    token = _read_token(args)
    signature = signing_key.sign(token)
    payload = signature + token  # matches fetchProxyApiToken's verify-then-split in http_main.zig

    import boto3

    kms = boto3.client("kms", region_name=args.region)
    blob = seal_bytes(kms, args.key_id, payload)
    b64_blob = base64.b64encode(blob).decode()

    if args.out_ssm_param:
        ssm = boto3.client("ssm", region_name=args.region)
        ssm.put_parameter(
            Name=args.out_ssm_param,
            Value=b64_blob,
            Type="SecureString",
            Overwrite=True,
        )
        print(f"sealed, signed token ({len(blob)} bytes) written to SSM: {args.out_ssm_param}")
    else:
        print(b64_blob)


if __name__ == "__main__":
    main()
