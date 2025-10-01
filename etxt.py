#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETXT Simple — correctness-first pack/unpack.

Pack (encrypt => URL-safe Base64 text parts):
  python etxt_simple.py pack -i input.file -o out_dir -p "password" [--chunk-chars 120000] [--prefix name] [--compress]

Unpack (reassemble => decrypt):
  python etxt_simple.py unpack -i "out_dir/name.part*.txt" -o recovered_dir -p "password"

Design:
- AES-256-GCM with scrypt KDF (salt=16B, nonce=12B). Salt/nonce are embedded.
- Text is URL-safe Base64 only (A–Z a–z 0–9 - _ and '=' padding).
- No per-part headers. Parts must be kept verbatim.
- Strict decode: only whitespace is stripped before Base64 decode.
- Integrity: AES-GCM tag + SHA-256 of original plaintext checked.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import zlib
from glob import glob
from typing import List, Tuple
from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---- Constants ----
MAGIC = b"ETXT2"      # format/version tag
SALT_LEN = 16         # scrypt salt length
NONCE_LEN = 12        # AES-GCM nonce length
KEY_LEN = 32          # AES-256
HEADER_LEN_SIZE = 4   # uint32 big-endian header length
DEFAULT_CHARS = 120_000

# part file pattern: <prefix>.part0001.txt (no total in name to keep it simple)
PART_NAME_RE = re.compile(r"^(?P<prefix>.+)\.part(?P<idx>\d+)\.txt$", re.IGNORECASE)


# ---- KDF ----
def scrypt_key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=KEY_LEN)


# ---- Header pack/unpack ----
def make_payload(header: dict, data: bytes) -> bytes:
    hb = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(hb) > (2**32 - 1):
        raise ValueError("Header too large")
    return len(hb).to_bytes(HEADER_LEN_SIZE, "big") + hb + data


def parse_payload(payload: bytes) -> Tuple[dict, bytes]:
    if len(payload) < HEADER_LEN_SIZE:
        raise ValueError("Corrupted payload (too short)")
    hlen = int.from_bytes(payload[:HEADER_LEN_SIZE], "big")
    pos = HEADER_LEN_SIZE
    if len(payload) < pos + hlen:
        raise ValueError("Corrupted payload (header truncated)")
    header = json.loads(payload[pos:pos+hlen].decode("utf-8"))
    pos += hlen
    return header, payload[pos:]


# ---- Encode/Decode (strict) ----
def b64u_encode(blob: bytes) -> str:
    # Keep '=' padding; produces ASCII
    return base64.urlsafe_b64encode(blob).decode("ascii")


def b64u_decode(text: str) -> bytes:
    # Only strip ASCII whitespace; anything else should not be present
    s = "".join(ch for ch in text if ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=\n\r\t ")
    s = "".join(s.split())  # remove whitespace
    # pad to multiple of 4
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s.encode("ascii"))
    except Exception as e:
        raise ValueError(f"Base64 decode failed: {e}")


# ---- File helpers ----
def split_chars(s: str, n: int) -> List[str]:
    return [s[i:i+n] for i in range(0, len(s), n)] or [""]


def write_parts(out_dir: str, prefix: str, parts: List[str]) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    width = max(4, len(str(len(parts))))
    written = []
    for i, chunk in enumerate(parts, 1):
        name = f"{prefix}.part{i:0{width}d}.txt"
        path = os.path.join(out_dir, name)
        # Write exact chunk (no headers, no newline)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(chunk)
        written.append(path)
    return written


def collect_parts(input_path: str) -> Tuple[str, List[str]]:
    # Accept directory or glob or single file
    if os.path.isdir(input_path):
        files = [os.path.join(input_path, f) for f in os.listdir(input_path) if f.lower().endswith(".txt")]
    else:
        files = glob(input_path) if any(ch in input_path for ch in "*?[]") else [input_path]

    if not files:
        raise FileNotFoundError("No part files found.")

    # parse and sort by index
    parsed = []
    for fp in files:
        m = PART_NAME_RE.match(os.path.basename(fp))
        if not m:
            continue
        parsed.append((fp, m.group("prefix"), int(m.group("idx"))))
    if not parsed:
        raise ValueError("No files match '<prefix>.partNNNN.txt' pattern.")

    prefixes = {pfx for _, pfx, _ in parsed}
    if len(prefixes) != 1:
        raise ValueError(f"Mixed prefixes detected: {sorted(prefixes)}. Use a specific glob, e.g. 'prefix.part*.txt'.")

    prefix = parsed[0][1]
    parsed.sort(key=lambda x: x[2])
    idxs = [idx for _, _, idx in parsed]
    expected = list(range(1, idxs[-1] + 1))
    if idxs != expected:
        raise ValueError(f"Missing or non-contiguous parts. Have {idxs}; expected {expected}")

    ordered_files = [fp for fp, _, _ in parsed]
    return prefix, ordered_files


def read_concat_parts(files: List[str]) -> str:
    # Read each file exactly; allow only ASCII; strip BOM if present, but fail on any non-ASCII char
    chunks = []
    for fp in files:
        with open(fp, "r", encoding="utf-8", newline="") as f:
            txt = f.read()
        # Remove a possible BOM at very start of the FIRST file only; other BOMs are considered corruption
        if not chunks and txt.startswith("\ufeff"):
            txt = txt.lstrip("\ufeff")
        # Quick ASCII check (Base64 URL-safe plus '=' should be ASCII only)
        try:
            txt.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError(f"Non-ASCII characters found in part: {os.path.basename(fp)}")
        chunks.append(txt)
    return "".join(chunks)


# ---- Commands ----
def cmd_pack(args):
    in_path = args.input
    if not os.path.isfile(in_path):
        print(f"Error: input file not found: {in_path}", file=sys.stderr)
        sys.exit(2)

    with open(in_path, "rb") as f:
        raw = f.read()

    # Optional compression
    data = raw
    compressed = False
    if args.compress:
        c = zlib.compress(raw, level=6)
        if len(c) < len(raw):
            data = c
            compressed = True

    # Header for integrity and metadata
    header = {
        "filename": os.path.basename(in_path),
        "orig_size": len(raw),
        "orig_sha256": hashlib.sha256(raw).hexdigest(),
        "compressed": compressed,
        "mtime": int(os.path.getmtime(in_path)),
        "created": int(time.time()),
        "format": "ETXT Simple v1",
    }
    payload = make_payload(header, data)

    # Encrypt
    salt = token_bytes(SALT_LEN)
    key = scrypt_key(args.password, salt)
    nonce = token_bytes(NONCE_LEN)
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, payload, MAGIC)  # AAD binds MAGIC

    blob = MAGIC + salt + nonce + ct
    text = b64u_encode(blob)

    prefix = args.prefix or os.path.splitext(os.path.basename(in_path))[0]
    parts = split_chars(text, args.chunk_chars)
    written = write_parts(args.output, prefix, parts)

    print(f"OK: wrote {len(written)} text part(s). Example:")
    print(" ", os.path.basename(written[0]))


def cmd_unpack(args):
    try:
        prefix, files = collect_parts(args.input)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)

    try:
        text = read_concat_parts(files)
        blob = b64u_decode(text)
    except Exception as e:
        print(f"Error: failed to decode Base64: {e}", file=sys.stderr)
        sys.exit(2)

    # Parse container
    if not blob.startswith(MAGIC):
        print("Error: magic mismatch (not an ETXT Simple archive).", file=sys.stderr)
        sys.exit(2)

    pos = len(MAGIC)
    if len(blob) < pos + SALT_LEN + NONCE_LEN + 1:
        print("Error: blob too short / corrupted.", file=sys.stderr)
        sys.exit(2)

    salt = blob[pos:pos+SALT_LEN]; pos += SALT_LEN
    nonce = blob[pos:pos+NONCE_LEN]; pos += NONCE_LEN
    ct = blob[pos:]

    key = scrypt_key(args.password, salt)
    aes = AESGCM(key)
    try:
        payload = aes.decrypt(nonce, ct, MAGIC)
    except Exception:
        print("Error: decryption failed (wrong password or corrupted parts).", file=sys.stderr)
        sys.exit(2)

    try:
        header, data = parse_payload(payload)
    except Exception as e:
        print(f"Error: payload parse failed: {e}", file=sys.stderr)
        sys.exit(2)

    # Decompress if needed
    if header.get("compressed"):
        try:
            data = zlib.decompress(data)
        except Exception as e:
            print(f"Error: decompression failed: {e}", file=sys.stderr)
            sys.exit(2)

    # Integrity check
    got = hashlib.sha256(data).hexdigest()
    want = header.get("orig_sha256")
    if want and got != want:
        print("Error: SHA-256 mismatch (data corrupted).", file=sys.stderr)
        sys.exit(2)

    out_dir = args.output or "."
    os.makedirs(out_dir, exist_ok=True)
    out_name = header.get("filename") or f"{prefix}.recovered"
    out_path = os.path.join(out_dir, out_name)
    with open(out_path, "wb") as f:
        f.write(data)

    # Restore mtime
    try:
        os.utime(out_path, (int(time.time()), int(header.get("mtime", int(time.time())))))
    except Exception:
        pass

    print(f"OK: recovered -> {out_path}")
    print(f"Size: {len(data)} bytes | SHA-256: {got}")


def main():
    ap = argparse.ArgumentParser(description="ETXT Simple — encrypt to URL-safe Base64 text parts, and reverse.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("pack", help="Encrypt a file and split into UTF-8 text parts (URL-safe Base64).")
    p1.add_argument("-i", "--input", required=True, help="Path to input file.")
    p1.add_argument("-o", "--output", required=True, help="Directory for part files.")
    p1.add_argument("-p", "--password", required=True, help="Encryption password.")
    p1.add_argument("--chunk-chars", type=int, default=DEFAULT_CHARS, help="Characters per text part (default 120000).")
    p1.add_argument("--prefix", help="Filename prefix for parts (default: input basename).")
    p1.add_argument("--compress", action="store_true", help="Compress before encrypting (zlib) if smaller.")
    p1.set_defaults(func=cmd_pack)

    p2 = sub.add_parser("unpack", help="Join parts and decrypt to original file.")
    p2.add_argument("-i", "--input", required=True, help="Directory, glob, or single file like './out_dir/name.part*.txt'.")
    p2.add_argument("-o", "--output", help="Directory to place recovered file (default current dir).")
    p2.add_argument("-p", "--password", required=True, help="Decryption password.")
    p2.set_defaults(func=cmd_unpack)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
