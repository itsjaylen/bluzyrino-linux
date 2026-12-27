#!/usr/bin/env python3
"""
Check for new upstream Bluzyrino Linux releases via:
  1. Bluzyrino's Ed25519-signed update manifest (bluzyrino-updates.../linux/stable.json)
  2. Fallback HEAD check on https://bluzyrino.com/downloads/linux when the worker returns 204

Optionally pass --test-signatures to download the upstream AppImage and dry-run
all structural ELF patch signatures against it.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path


MANIFEST_URL = "https://bluzyrino-updates.blu901-55.workers.dev/linux/stable.json"
DOWNLOAD_URL = "https://bluzyrino.com/downloads/linux"
# Pinned 32-byte Ed25519 public key extracted from Bluzyrino 3.0.1 Updater_staticInit
PINNED_ED25519_PUBKEY_HEX = "ba5c0e4556bf352b5360109451026d08bc1a09641fd0e6c335ff5cca127fca52"
# DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public key (RFC 8410)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

CURRENT_PINNED_VERSION = "3.0.1"
CURRENT_PINNED_APPIMAGE_SHA256 = "3797d643c8d98a839ae9e9f5c67f796d34e0a0bd13eac4a448730791d1208ccf"
CURRENT_PINNED_ETAG = '"eb9f275b7b33612c878002f70392a806"'
CURRENT_PINNED_SIZE = 52901056


def verify_ed25519_manifest(envelope: dict) -> dict:
    payload_bytes = base64.b64decode(envelope["payload"], validate=True)
    sig_bytes = base64.b64decode(envelope["signature"], validate=True)
    if len(sig_bytes) != 64:
        raise ValueError(f"Expected 64-byte Ed25519 signature, got {len(sig_bytes)}")
    if len(payload_bytes) > 65536:
        raise ValueError("Manifest payload exceeds 64 KiB limit")

    pub_der = ED25519_SPKI_PREFIX + bytes.fromhex(PINNED_ED25519_PUBKEY_HEX)
    with tempfile.TemporaryDirectory(prefix="bluzyrino-verify.") as td:
        pub_path = Path(td) / "pub.der"
        msg_path = Path(td) / "payload.bin"
        sig_path = Path(td) / "sig.bin"
        pub_path.write_bytes(pub_der)
        msg_path.write_bytes(payload_bytes)
        sig_path.write_bytes(sig_bytes)

        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Ed25519 verification failed: {proc.stderr.strip()}")

    return json.loads(payload_bytes.decode("utf-8"))


def sha256_hex_to_sri(hex_digest: str) -> str:
    return "sha256-" + base64.b64encode(bytes.fromhex(hex_digest)).decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check upstream Bluzyrino Linux release & verify Ed25519 manifest")
    parser.add_argument("--manifest-url", default=MANIFEST_URL, help="Override signed manifest URL")
    parser.add_argument("--download-url", default=DOWNLOAD_URL, help="Override direct AppImage download URL")
    parser.add_argument(
        "--test-signatures",
        action="store_true",
        help="Download the upstream AppImage and dry-run all structural patch signatures against it",
    )
    args = parser.parse_args()

    version = ""
    sha256_hex = ""
    pkg_url = args.download_url
    up_to_date = False

    req = urllib.request.Request(
        args.manifest_url,
        headers={"Accept": "application/json", "User-Agent": "bluzyrino-linux"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        status = getattr(resp, "status", 200)
        body = resp.read()

    if status == 204 or not body.strip():
        print("[info] Signed update manifest returned HTTP 204 (no staged update); checking direct download headers...")
        hreq = urllib.request.Request(
            args.download_url,
            method="HEAD",
            headers={"User-Agent": "bluzyrino-linux"},
        )
        with urllib.request.urlopen(hreq, timeout=15) as hresp:
            cd = hresp.headers.get("Content-Disposition", "")
            etag = hresp.headers.get("ETag", "")
            clen = int(hresp.headers.get("Content-Length", "0") or 0)
        m = re.search(r"Bluzyrino-([0-9]+\.[0-9]+\.[0-9]+)", cd)
        version = m.group(1) if m else "unknown"
        print(f"Pinned version:   {CURRENT_PINNED_VERSION} (ETag {CURRENT_PINNED_ETAG}, {CURRENT_PINNED_SIZE} bytes)")
        print(f"Upstream version: {version} (ETag {etag}, {clen} bytes)")
        if cd:
            print(f"Disposition:      {cd}")
        up_to_date = version == CURRENT_PINNED_VERSION and etag == CURRENT_PINNED_ETAG and clen == CURRENT_PINNED_SIZE
    else:
        envelope = json.loads(body.decode("utf-8"))
        manifest = verify_ed25519_manifest(envelope)
        version = str(manifest.get("version", "unknown"))
        sha256_hex = str(manifest.get("sha256", "")).lower()
        pkg_url = str(manifest.get("url", args.download_url))
        print("[ok] Ed25519 signature verified against pinned Bluzyrino public key")
        print(f"Pinned version:   {CURRENT_PINNED_VERSION} ({CURRENT_PINNED_APPIMAGE_SHA256[:16]}...)")
        print(f"Upstream version: {version} ({sha256_hex[:16]}...)")
        if sha256_hex and len(sha256_hex) == 64:
            print(f"Nix SRI hash:     {sha256_hex_to_sri(sha256_hex)}")
        print(f"Package URL:      {pkg_url}")
        up_to_date = version == CURRENT_PINNED_VERSION and sha256_hex == CURRENT_PINNED_APPIMAGE_SHA256

    print("Status:           UP TO DATE" if up_to_date else "Status:           UPDATE AVAILABLE")

    if args.test_signatures:
        if not pkg_url.startswith("https://"):
            raise RuntimeError(f"Refusing non-HTTPS package URL: {pkg_url}")
        repo_root = Path(__file__).resolve().parent.parent
        patcher = repo_root / "patcher" / "patch-bluzyrino.py"
        with tempfile.TemporaryDirectory(prefix="bluzyrino-sigtest.") as td:
            appimage = Path(td) / "Bluzyrino.AppImage"
            print(f"[download] Fetching {pkg_url} ...")
            dreq = urllib.request.Request(pkg_url, headers={"User-Agent": "bluzyrino-linux"})
            with urllib.request.urlopen(dreq, timeout=60) as resp:
                blob = resp.read()
            actual_sha = hashlib.sha256(blob).hexdigest()
            print(f"[info] AppImage SHA-256: {actual_sha}")
            print(f"[info] Nix SRI hash:     {sha256_hex_to_sri(actual_sha)}")
            if sha256_hex and actual_sha != sha256_hex:
                raise RuntimeError(f"Downloaded SHA-256 {actual_sha} != signed manifest {sha256_hex}")
            appimage.write_bytes(blob)
            os.chmod(appimage, 0o755)
            subprocess.run([str(appimage), "--appimage-extract"], cwd=td, check=True, stdout=subprocess.DEVNULL)
            elf = Path(td) / "squashfs-root" / "usr" / "bin" / "Bluzyrino"
            elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
            print(f"[info] Extracted ELF SHA-256: {elf_sha}")
            subprocess.run(
                [
                    sys.executable,
                    str(patcher),
                    str(elf),
                    "--allow-unpinned",
                    "--dry-run",
                    "--preset",
                    "no-badges",
                    "--disable-feature",
                    "settings-sharing",
                    "--disable-feature",
                    "cyex-logs",
                    "--disable-feature",
                    "kick",
                    "--disable-feature",
                    "seventv-presence",
                    "--disable-feature",
                    "link-resolver",
                    "--disable-feature",
                    "usercard-lookups",
                    "--disable-feature",
                    "pronouns",
                    "--disable-feature",
                    "client-nonce",
                ],
                check=True,
            )
            print("[ok] All structural signatures matched uniquely on upstream release!")

    return 0 if up_to_date else 10


if __name__ == "__main__":
    sys.exit(main())
