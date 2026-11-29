"""
Content pack loading, signing and testing.

Layout (a directory, or the same tree in a .tar.gz / .zip)::

    pack.yml                 manifest: id, name, version (semver), description, author, license, siemless, tags
    parsers/*.yml            declarative parsers (app.services.packs.parsers.ParserSpec)
    rules/*.yml              detections (same format as backend/detections/rules)
    tests/*.yml              detection test suites (same format as backend/detections/tests)
    playbooks/*.yml          response playbooks (same format as backend/playbooks)
    playbook-tests/*.yml     playbook test suites
    samples/**               sample logs the tests replay
    README.md
    pack.sig                 Ed25519 signature over every other file (uploaded packs)

Every rule and playbook id must start with ``<pack id>-`` so packs can never
overwrite each other's (or the built-in) content.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.services.packs.parsers import ParserSpec, registry

BUILTIN_DIR = Path(__file__).resolve().parents[3] / "packs"
MAX_ARCHIVE_BYTES = 5 * 1024 * 1024
MAX_FILES = 400
_ALLOWED_SUFFIXES = {".yml", ".yaml", ".json", ".md", ".log", ".txt", ".ndjson", ".sig", ".csv"}
SIG_FILE = "pack.sig"


class PackError(ValueError):
    pass


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,50}$")
    name: str = Field(..., min_length=3, max_length=120)
    version: str = Field(..., pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field("", max_length=2000)
    author: str = Field("", max_length=200)
    license: str = Field("Apache-2.0", max_length=60)
    siemless: str = Field(">=1.1.0", max_length=40)
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


@dataclass
class Pack:
    manifest: Manifest
    files: dict[str, str]
    parsers: list[ParserSpec] = field(default_factory=list)
    rules: list = field(default_factory=list)            # DetectionSpec
    rule_tests: dict[str, dict] = field(default_factory=dict)
    playbooks: list = field(default_factory=list)        # PlaybookSpec
    playbook_tests: dict[str, dict] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.manifest.id

    def digest(self) -> str:
        return content_digest(self.files)

    def summary(self) -> dict:
        return {"id": self.id, "name": self.manifest.name, "version": self.manifest.version,
                "description": self.manifest.description, "author": self.manifest.author,
                "license": self.manifest.license, "tags": self.manifest.tags,
                "references": self.manifest.references,
                "parsers": [p.id for p in self.parsers],
                "rules": [{"id": r.id, "name": r.name, "severity": r.severity,
                           "techniques": list(r.mitre.techniques)} for r in self.rules],
                "playbooks": [{"id": p.id, "name": p.name} for p in self.playbooks],
                "digest": self.digest(), "readme": self.files.get("README.md", "")}


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

def _check_path(name: str) -> str:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise PackError(f"unsafe path in pack: {name}")
    if p.suffix.lower() not in _ALLOWED_SUFFIXES:
        raise PackError(f"file type not allowed in a pack: {name}")
    return str(p)


def files_from_dir(path: Path) -> dict[str, str]:
    files = {}
    for f in sorted(path.rglob("*")):
        if f.is_file() and not any(part.startswith(".") for part in f.relative_to(path).parts):
            files[_check_path(str(f.relative_to(path)))] = f.read_text(encoding="utf-8")
    return files


def files_from_archive(data: bytes) -> dict[str, str]:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise PackError("pack archive is larger than 5 MB")
    files: dict[str, str] = {}
    total = 0

    def add(name: str, blob: bytes):
        nonlocal total
        total += len(blob)
        if total > 4 * MAX_ARCHIVE_BYTES:
            raise PackError("pack expands to more than 20 MB")
        files[_check_path(name)] = blob.decode("utf-8")

    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if not info.is_dir():
                    add(info.filename, z.read(info))
    else:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
                for m in t.getmembers():
                    if m.issym() or m.islnk():
                        raise PackError(f"links are not allowed in a pack: {m.name}")
                    if m.isfile():
                        add(m.name, t.extractfile(m).read())
        except tarfile.TarError as exc:
            raise PackError(f"not a .tar.gz or .zip pack: {exc}") from None
    if len(files) > MAX_FILES:
        raise PackError("pack has too many files")
    # archives built from a directory often have one top-level folder
    tops = {f.split("/", 1)[0] for f in files}
    if len(tops) == 1 and "pack.yml" not in files and f"{next(iter(tops))}/pack.yml" in files:
        prefix = next(iter(tops)) + "/"
        files = {f[len(prefix):]: v for f, v in files.items()}
    return files


def _yaml_docs(files: dict[str, str], folder: str) -> list[tuple[str, dict]]:
    out = []
    for name in sorted(files):
        if name.startswith(folder + "/") and name.endswith((".yml", ".yaml")):
            try:
                doc = yaml.safe_load(files[name])
            except yaml.YAMLError as exc:
                raise PackError(f"{name}: invalid YAML: {exc}") from None
            if not isinstance(doc, dict):
                raise PackError(f"{name}: expected a mapping")
            out.append((name, doc))
    return out


def load_pack(files: dict[str, str]) -> Pack:
    from app.services.detection.library import DetectionSpec
    from app.services.soar.library import PlaybookSpec

    if "pack.yml" not in files:
        raise PackError("pack.yml is missing")
    try:
        manifest = Manifest.model_validate(yaml.safe_load(files["pack.yml"]) or {})
    except (ValidationError, yaml.YAMLError) as exc:
        raise PackError(f"pack.yml: {exc}") from None
    pack = Pack(manifest=manifest, files=files)
    prefix = manifest.id + "-"
    try:
        for name, doc in _yaml_docs(files, "parsers"):
            spec = ParserSpec.model_validate(doc)
            if not spec.id.startswith(prefix):
                raise PackError(f"{name}: parser id must start with {prefix!r}")
            pack.parsers.append(spec)
        for name, doc in _yaml_docs(files, "rules"):
            spec = DetectionSpec.model_validate(doc)
            if not spec.id.startswith(prefix):
                raise PackError(f"{name}: rule id must start with {prefix!r}")
            pack.rules.append(spec)
        for name, doc in _yaml_docs(files, "tests"):
            pack.rule_tests[str(doc.get("rule"))] = {**doc, "_file": name}
        for name, doc in _yaml_docs(files, "playbooks"):
            spec = PlaybookSpec.model_validate(doc)
            if not spec.id.startswith(prefix):
                raise PackError(f"{name}: playbook id must start with {prefix!r}")
            pack.playbooks.append(spec)
        for name, doc in _yaml_docs(files, "playbook-tests"):
            pack.playbook_tests[str(doc.get("playbook"))] = {**doc, "_file": name}
    except ValidationError as exc:
        raise PackError(str(exc)) from None
    return pack


def builtin_packs() -> list[Pack]:
    if not BUILTIN_DIR.is_dir():
        return []
    return [load_pack(files_from_dir(d)) for d in sorted(BUILTIN_DIR.iterdir()) if (d / "pack.yml").is_file()]


# ---------------------------------------------------------------------------
# signing (Ed25519 over a canonical digest of every file except pack.sig)
# ---------------------------------------------------------------------------

def content_digest(files: dict[str, str]) -> str:
    entries = [[name, hashlib.sha256(files[name].encode()).hexdigest()]
               for name in sorted(files) if name != SIG_FILE]
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def key_id(public_key_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()[:16]


def generate_keypair() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.generate()
    raw_sk = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())
    raw_pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw_sk).decode(), base64.b64encode(raw_pk).decode()


def sign(files: dict[str, str], private_key_b64: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    pk = base64.b64encode(sk.public_key().public_bytes(serialization.Encoding.Raw,
                                                       serialization.PublicFormat.Raw)).decode()
    sig = sk.sign(content_digest(files).encode())
    return json.dumps({"key_id": key_id(pk), "algorithm": "ed25519", "digest": content_digest(files),
                       "signature": base64.b64encode(sig).decode()}, indent=2) + "\n"


def verify(files: dict[str, str], trusted_keys: list[str]) -> Optional[str]:
    """Return the signing key id if pack.sig is a valid signature by a trusted key, else None."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if SIG_FILE not in files:
        return None
    try:
        sig = json.loads(files[SIG_FILE])
        signature = base64.b64decode(sig["signature"])
    except (ValueError, KeyError, TypeError):
        return None
    digest = content_digest(files).encode()
    for pk in trusted_keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(pk)).verify(signature, digest)
            return key_id(pk)
        except (InvalidSignature, ValueError):
            continue
    return None


# ---------------------------------------------------------------------------
# testing
# ---------------------------------------------------------------------------

@dataclass
class PackTestReport:
    pack: str
    results: list = field(default_factory=list)       # detection CaseResults
    playbook_results: list = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (not self.problems and all(r.passed for r in self.results)
                and all(r.passed for r in self.playbook_results))

    def as_dict(self) -> dict:
        return {"pack": self.pack, "ok": self.ok, "problems": self.problems,
                "detection_cases": [{"rule": r.rule, "case": r.name, "passed": r.passed, "alerts": r.alerts,
                                     "error": r.error} for r in self.results],
                "playbook_cases": [{"playbook": r.playbook, "case": r.name, "passed": r.passed,
                                    "problems": r.problems} for r in self.playbook_results]}


@contextmanager
def _pack_context(pack: Pack, samples_root: Path):
    from app.services.detection.harness import SAMPLE_ROOT
    from app.services.soar.harness import EXTRA_RULES

    previous = {pid: list(ps) for pid, ps in registry._by_pack.items()}
    registry.set_pack(pack.id, pack.parsers)
    token = SAMPLE_ROOT.set(samples_root)
    rules_token = EXTRA_RULES.set({r.id: r for r in pack.rules})
    try:
        yield
    finally:
        EXTRA_RULES.reset(rules_token)
        SAMPLE_ROOT.reset(token)
        with registry._lock:
            registry._by_pack = previous
            registry._rebuild()


async def run_pack_tests(pack: Pack) -> PackTestReport:
    """Every rule needs a suite with a should-fire and a should-stay-quiet case; every playbook a
    suite with two cases; samples are the pack's own. Runs with the pack's parsers active."""
    import tempfile

    from app.services.detection.harness import run_suite
    from app.services.soar import harness as pb_harness
    from app.services.soar.library import lint_steps

    report = PackTestReport(pack.id)
    rule_ids = {r.id for r in pack.rules}
    for uid in sorted(set(pack.rule_tests) - rule_ids):
        report.problems.append(f"test suite {pack.rule_tests[uid]['_file']} references unknown rule {uid!r}")
    with tempfile.TemporaryDirectory(prefix=f"pack-{pack.id}-") as tmp:
        root = Path(tmp)
        for name, text in pack.files.items():
            if name.startswith("samples/"):
                dest = root / name[len("samples/"):]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text, encoding="utf-8")
        with _pack_context(pack, root):
            for spec in pack.rules:
                suite = pack.rule_tests.get(spec.id)
                if suite is None:
                    report.problems.append(f"rule {spec.id!r} has no test suite")
                    continue
                expects = {c.get("expect", "alert" if c.get("expect_alerts") else "no_alert")
                           for c in suite.get("cases") or []}
                if not {"alert", "no_alert"} <= expects:
                    report.problems.append(f"rule {spec.id!r} needs a should-fire and a should-stay-quiet case")
                report.results.extend(run_suite(spec, suite))
            from app.services.detection.library import load_library
            known_rules = {r.id for r in load_library()} | rule_ids
            for spec in pack.playbooks:
                for issue in lint_steps(spec.steps, require_phase=True, known_rules=known_rules,
                                        trigger_rules=list(spec.trigger.rules or [])):
                    report.problems.append(f"playbook {spec.id}: {issue}")
                suite = pack.playbook_tests.get(spec.id)
                if suite is None or len(suite.get("cases") or []) < 2:
                    report.problems.append(f"playbook {spec.id!r} needs a test suite with at least two cases")
                    continue
                for case in suite["cases"]:
                    report.playbook_results.append(await pb_harness.run_case(spec, case))
    return report


def name_ok(text: str) -> bool:
    return bool(re.match(r"^[a-z0-9][a-z0-9-]{2,50}$", text or ""))
