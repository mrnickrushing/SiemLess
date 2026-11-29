"""
Content pack command line.

    python -m app.cli.packs test  [PACK_DIR ...]     # default: every pack in backend/packs
    python -m app.cli.packs keygen                    # prints a new Ed25519 key pair
    python -m app.cli.packs sign  PACK_DIR --key-env PACK_SIGNING_KEY   # writes PACK_DIR/pack.sig
    python -m app.cli.packs verify PACK_DIR --public-key BASE64
    python -m app.cli.packs build PACK_DIR -o pack.tar.gz   # archive for upload

Offline: no server, database or network. Exit status 1 if any pack fails.
"""
from __future__ import annotations

import argparse
import asyncio
import io
import os
import secrets
import sys
import tarfile
from pathlib import Path

os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("ADMIN_PASSWORD", "offline-cli-" + secrets.token_hex(8))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("SYSLOG_ENABLED", "false")

from app.services.packs.core import (BUILTIN_DIR, PackError, SIG_FILE, files_from_dir, generate_keypair,  # noqa: E402
                                     load_pack, run_pack_tests, sign, verify)


def _dirs(args) -> list[Path]:
    if args.packs:
        return [Path(p) for p in args.packs]
    return sorted(d for d in BUILTIN_DIR.iterdir() if (d / "pack.yml").is_file())


def cmd_test(args) -> int:
    failed = 0
    total = passed = 0
    for d in _dirs(args):
        try:
            pack = load_pack(files_from_dir(d))
        except PackError as exc:
            print(f"FAIL  {d.name}: {exc}")
            failed += 1
            continue
        report = asyncio.run(run_pack_tests(pack))
        for r in report.results:
            total += 1
            passed += r.passed
            print(f"{'PASS' if r.passed else 'FAIL'}  {pack.id:24s} {r.rule:44s} {r.name}"
                  + (f"  ({r.error})" if r.error else ""))
        for r in report.playbook_results:
            total += 1
            passed += r.passed
            print(f"{'PASS' if r.passed else 'FAIL'}  {pack.id:24s} {r.playbook:44s} {r.name}")
            for p in r.problems:
                print(f"        - {p}")
        for p in report.problems:
            print(f"FAIL  {pack.id}: {p}")
        failed += not report.ok
        print(f"{'ok  ' if report.ok else 'FAIL'}  {pack.id} {pack.manifest.version}: {len(pack.parsers)} parsers, "
              f"{len(pack.rules)} rules, {len(pack.playbooks)} playbooks")
    print(f"\n{passed}/{total} pack cases passed, {failed} pack(s) failing")
    return 1 if failed else 0


def cmd_keygen(_args) -> int:
    sk, pk = generate_keypair()
    print(f"private (keep secret, e.g. PACK_SIGNING_KEY): {sk}")
    print(f"public  (add to PACK_TRUSTED_KEYS):            {pk}")
    return 0


def cmd_sign(args) -> int:
    key = os.environ.get(args.key_env)
    if not key:
        print(f"set {args.key_env} to the base64 private key", file=sys.stderr)
        return 2
    d = Path(args.pack)
    files = files_from_dir(d)
    load_pack(files)
    (d / SIG_FILE).write_text(sign(files, key))
    print(f"signed {d} -> {d / SIG_FILE}")
    return 0


def cmd_verify(args) -> int:
    kid = verify(files_from_dir(Path(args.pack)), [args.public_key])
    print(f"valid signature by key {kid}" if kid else "NOT signed by that key")
    return 0 if kid else 1


def cmd_build(args) -> int:
    d = Path(args.pack)
    files = files_from_dir(d)
    pack = load_pack(files)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in sorted(files.items()):
            data = text.encode()
            info = tarfile.TarInfo(f"{pack.id}/{name}")
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            t.addfile(info, io.BytesIO(data))
    out = Path(args.output or f"{pack.id}-{pack.manifest.version}.tar.gz")
    out.write_bytes(buf.getvalue())
    print(f"built {out} ({out.stat().st_size} bytes, {len(files)} files, digest {pack.digest()})")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m app.cli.packs")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("test")
    t.add_argument("packs", nargs="*")
    sub.add_parser("keygen")
    s = sub.add_parser("sign")
    s.add_argument("pack")
    s.add_argument("--key-env", default="PACK_SIGNING_KEY")
    v = sub.add_parser("verify")
    v.add_argument("pack")
    v.add_argument("--public-key", required=True)
    b = sub.add_parser("build")
    b.add_argument("pack")
    b.add_argument("-o", "--output")
    args = ap.parse_args()
    sys.exit({"test": cmd_test, "keygen": cmd_keygen, "sign": cmd_sign, "verify": cmd_verify,
              "build": cmd_build}[args.cmd](args))


if __name__ == "__main__":
    main()
