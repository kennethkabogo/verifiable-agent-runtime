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
    [ciphertext     : M bytes]   AES-256-GCM ciphertext of the raw token bytes

No NSM/attestation is needed here: this step is a plain kms:Encrypt call,
which the key policy's root-delegation statement authorizes for any IAM
principal with kms:Encrypt (see infra/kms-key-policy.json and
var-kms-proxy.service's header comment). Only the later kms:Decrypt, which
the enclave performs at boot via the Nitro recipient flow, is gated by the
PCR0 attestation condition — this script never needs to run on or near the
enclave.

The result is uploaded straight to SSM Parameter Store (SecureString) via
boto3, never touching a shell argv or a file on disk, so it can't leak via
`ps` or shell history. The host-side proxy then fetches that parameter once,
at install/rotation time, into a local file (see `make install-proxy` and
--api-token-ciphertext-file in proxy.py).

Requires: pip install boto3 cryptography

Usage:
  # Token from an existing SSM parameter (e.g. the one baked-in builds used):
  python3 tools/seal_api_token.py \\
      --key-id arn:aws:kms:us-east-1:606670635504:key/308f77f2-2556-4f66-a7d5-39c6c40508d2 \\
      --token-ssm-param /var/gateway/api-token \\
      --out-ssm-param /var/gateway/api-token-sealed

  # Token from stdin (avoids argv entirely):
  echo -n "$TOKEN" | python3 tools/seal_api_token.py --key-id ... --out-ssm-param ...
"""

import argparse
import base64
import os
import struct
import sys

import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _read_token(args) -> bytes:
    if args.token_ssm_param:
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


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--key-id", required=True,
        help="KMS key ID or ARN to seal under (must match VAR_KMS_KEY_ARN)",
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

    plaintext = _read_token(args)
    kms = boto3.client("kms", region_name=args.region)
    blob = seal_bytes(kms, args.key_id, plaintext)
    b64_blob = base64.b64encode(blob).decode()

    if args.out_ssm_param:
        ssm = boto3.client("ssm", region_name=args.region)
        ssm.put_parameter(
            Name=args.out_ssm_param,
            Value=b64_blob,
            Type="SecureString",
            Overwrite=True,
        )
        print(f"sealed token ({len(blob)} bytes) written to SSM: {args.out_ssm_param}")
    else:
        print(b64_blob)


if __name__ == "__main__":
    main()
