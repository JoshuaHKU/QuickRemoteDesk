#!/usr/bin/env python3
"""Sign QRDesk releases for your own QRDeskServer (automatic updates).

A client built with QRD_RELEASE_PUBKEY=<public key> installs only builds whose
manifest is signed with the matching private key. The server merely stores and
serves them (`QRDesk-utils release add manifest.json manifest.sig <file>`), so
the private key never goes near it. Keep the key file offline (a password
manager, an encrypted volume) and back it up: losing it means rebuilding and
reinstalling every client by hand.

  qrd-sign.py keygen <key-file>          new key (0600 file, refuses to overwrite)
  qrd-sign.py pubkey <key-file>          public key, base64 (for QRD_RELEASE_PUBKEY)
  qrd-sign.py sign <key-file> <package> --platform macos-arm64|windows-x64|linux-x64
        --version 1.0.0 --build 38 [--channel stable|test] [--min-from 0]
        [--notes-zh ..] [--notes-en ..] [--out DIR] [--no-macos-requirement]
  qrd-sign.py verify <pubkey-b64> <manifest.json> <manifest.sig> [<package>]

Manifest and signature format: docs/architecture.md section 6.1. The signature
is Ed25519 over b"QRD1U\\n" + hex(sha256(manifest.json bytes)), base64.

Rules the client enforces, so check before you publish:
  * --channel defaults to stable: every client on the stable channel installs
    the build. Sign with --channel test to try a build on test devices first.
    The channel is printed in capitals after signing (CHANNEL=stable / test);
  * build numbers strictly increase; never reuse one, even a withdrawn one;
  * the manifest carries `issued_at` (unix seconds, the signing time). Clients
    refuse a manifest without it (build 35 and later), one older than 180 days,
    or one more than a day in the future. To renew a release, or to move a test
    build to stable, sign the same package again (--channel stable) and run
    `QRDesk-utils release reissue manifest.json manifest.sig` on the server;
  * macOS: the package is a zip with one QRDesk.app whose CFBundleVersion is the
    build; every release must be signed with the same stable code-signing
    identity (Developer ID or your own code-signing certificate; not ad-hoc and
    not unsigned), or clients refuse it and macOS drops the Screen Recording /
    Accessibility grants on every updated device. This tool must run on a Mac
    to record the app's designated requirement in the manifest; elsewhere it
    refuses unless you pass --no-macos-requirement (clients then skip the
    identity check, which is weaker);
  * Windows: the package is the QRDesk installer (.exe) of that build.

Needs: python3 -m pip install cryptography
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
except ImportError:
    sys.exit("needs the 'cryptography' package: python3 -m pip install cryptography")

PLATFORMS = ("macos-arm64", "windows-x64", "linux-x64")
FILE_RE = re.compile(r"^[A-Za-z0-9._+-]{1,128}$")


def die(msg):
    sys.exit(f"error: {msg}")


def message(manifest_bytes):
    return b"QRD1U\n" + hashlib.sha256(manifest_bytes).hexdigest().encode()


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_key(path):
    try:
        raw = base64.b64decode(pathlib.Path(path).read_text().strip())
        return Ed25519PrivateKey.from_private_bytes(raw)
    except Exception as e:
        die(f"cannot read the key file {path}: {e}")


def pub_b64(sk):
    return base64.b64encode(sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def cmd_keygen(a):
    p = pathlib.Path(a.key)
    if p.exists():
        die(f"{p} exists; a new key means rebuilding every client")
    sk = Ed25519PrivateKey.generate()
    raw = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(raw).decode() + "\n")
    print(f"private key -> {p} (keep it offline, back it up)")
    print(f"public key  {pub_b64(sk)}")


def cmd_pubkey(a):
    print(pub_b64(load_key(a.key)))


def check_deb(pkg, version, build):
    """The client refuses a .deb whose package name or version differ from the manifest."""
    if pkg.suffix != ".deb":
        die("a linux package must be a .deb")
    if not shutil.which("dpkg-deb"):
        print("WARNING: no dpkg-deb here, the package name and version were not checked", file=sys.stderr)
        return
    for field, want in (("Package", "qrdesk"), ("Version", f"{version}+{build}")):
        got = subprocess.run(["dpkg-deb", "-f", str(pkg), field], capture_output=True, text=True).stdout.strip()
        if got != want:
            die(f"{field} in {pkg.name} is {got!r}, not {want!r}")


def macos_requirement(pkg, version, build, allow_missing):
    """CFBundleVersion check and designated requirement; needs a Mac."""
    if platform.system() != "Darwin" or not shutil.which("ditto"):
        if not allow_missing:
            die("a macOS package must be signed on a Mac (codesign, ditto) so the manifest "
                "carries macos_requirement; pass --no-macos-requirement to sign without it "
                "(clients then skip the code-signing identity check)")
        print("WARNING: not on a Mac -- the app inside the zip was not checked and the "
              "manifest has no macos_requirement, so clients skip the identity check",
              file=sys.stderr)
        return None
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["ditto", "-x", "-k", str(pkg), d], check=True)
        apps = list(pathlib.Path(d).glob("*.app"))
        if len(apps) != 1:
            die("the zip must contain exactly one .app at its top level")
        plist = apps[0] / "Contents" / "Info.plist"

        def pl(key):
            return subprocess.run(["/usr/libexec/PlistBuddy", "-c", f"Print :{key}", str(plist)],
                                  capture_output=True, text=True).stdout.strip()
        if pl("CFBundleVersion") != str(build):
            die(f"CFBundleVersion is {pl('CFBundleVersion')!r}, not the build {build}")
        if pl("CFBundleShortVersionString") != version:
            die(f"CFBundleShortVersionString is {pl('CFBundleShortVersionString')!r}, not {version}")
        # A manifest without macos_requirement makes clients skip the identity
        # check, and an unsigned or broken app loses its privacy permissions on
        # every update: refuse instead of signing it.
        r = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(apps[0])],
                           capture_output=True, text=True)
        if r.returncode != 0:
            die(f"codesign --verify failed: {(r.stderr or r.stdout).strip()}")
        r = subprocess.run(["codesign", "-dr", "-", str(apps[0])], capture_output=True, text=True)
        got = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("designated =>")]
        if not got:
            die("could not read the app's designated requirement (codesign -dr -)")
        return got[0].split("=>", 1)[1].strip()


def cmd_sign(a):
    sk = load_key(a.key)
    p = pathlib.Path(a.package)
    if not p.is_file():
        die(f"{p} not found")
    if not FILE_RE.match(p.name):
        die("package file name must be plain (letters, digits, . _ + -); "
            "never sign an installer renamed with host=/key=")
    if a.platform not in PLATFORMS:
        die(f"platform must be one of {PLATFORMS}")
    if not re.match(r"^\d+\.\d+\.\d+$", a.version) or a.build <= 0:
        die("bad --version or --build")
    m = {
        "product": "QRDesk",
        "platform": a.platform,
        "version": a.version,
        "build": a.build,
        "channel": a.channel,
        "min_from_build": a.min_from,
        "file": p.name,
        "size": p.stat().st_size,
        "sha256": sha256_file(p),
        "notes_zh": a.notes_zh,
        "notes_en": a.notes_en,
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # Clients from build 35 refuse a manifest without it, older than 180 days
        # or more than a day ahead; the server refuses it too (release add/reissue).
        "issued_at": int(time.time()),
    }
    if a.platform.startswith("macos"):
        req = macos_requirement(p, a.version, a.build, a.no_macos_requirement)
        if req:
            m["macos_requirement"] = req
    if a.platform.startswith("linux"):
        check_deb(p, a.version, a.build)
    raw = json.dumps(m, ensure_ascii=False, indent=2).encode() + b"\n"
    sig = base64.b64encode(sk.sign(message(raw))).decode()
    out = pathlib.Path(a.out or p.parent / f"release-{a.platform}-{a.build}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_bytes(raw)
    (out / "manifest.sig").write_text(sig + "\n")
    print(f"signed {p.name}: {a.platform} {a.version} build {a.build} [{a.channel}]")
    print(f"  sha256 {m['sha256']}\n  -> {out}/manifest.json, {out}/manifest.sig")
    print(f"  on the server: QRDesk-utils release add manifest.json manifest.sig {p.name}")
    print(f"\n*** CHANNEL={a.channel.upper()} ***" + (
        "  every client on the stable channel will install this build"
        " (use --channel test to try it first)" if a.channel == "stable" else ""))


def cmd_verify(a):
    raw = pathlib.Path(a.manifest).read_bytes()
    sig = base64.b64decode(pathlib.Path(a.sig).read_text().strip())
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(a.pubkey)).verify(sig, message(raw))
    except Exception:
        die("signature INVALID")
    m = json.loads(raw)
    if a.package:
        if sha256_file(a.package) != m["sha256"] or os.path.getsize(a.package) != m["size"]:
            die("package does not match the manifest")
    print(f"OK: {m['platform']} {m['version']} build {m['build']} [{m['channel']}]"
          f" issued_at {m.get('issued_at', '-')}")
    if "issued_at" not in m:
        print("WARNING: no issued_at -- clients from build 35 refuse this manifest",
              file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    k = sp.add_parser("keygen"); k.add_argument("key"); k.set_defaults(f=cmd_keygen)
    k = sp.add_parser("pubkey"); k.add_argument("key"); k.set_defaults(f=cmd_pubkey)
    s = sp.add_parser("sign")
    s.add_argument("key")
    s.add_argument("package")
    s.add_argument("--platform", required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--build", type=int, required=True)
    s.add_argument("--channel", default="stable", choices=["stable", "test"],
                   help="update channel (default stable: all stable clients install it)")
    s.add_argument("--min-from", type=int, default=0)
    s.add_argument("--notes-zh", default="")
    s.add_argument("--notes-en", default="")
    s.add_argument("--out")
    s.add_argument("--no-macos-requirement", action="store_true",
                   help="allow signing a macOS package off a Mac (no identity check)")
    s.set_defaults(f=cmd_sign)
    v = sp.add_parser("verify")
    v.add_argument("pubkey"); v.add_argument("manifest"); v.add_argument("sig")
    v.add_argument("package", nargs="?")
    v.set_defaults(f=cmd_verify)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
