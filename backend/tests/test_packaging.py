"""The container images must ship every directory the app loads at runtime.

The playbook library once shipped without ``backend/playbooks`` in the image:
the app booted, synced zero playbooks and nothing failed. This test makes a
missing runtime directory a CI failure instead.
"""
import re
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
# Directories (relative to backend/) the running app reads from disk.
RUNTIME_DIRS = ("app", "alembic", "detections", "playbooks", "packs", "demo")

DOCKERFILES = {
    REPO / "Dockerfile": "backend/",       # all-in-one image (frontend + backend)
    BACKEND / "Dockerfile": "",            # backend-only image
}


def _copied_sources(dockerfile: Path) -> set[str]:
    sources = set()
    for line in dockerfile.read_text().splitlines():
        m = re.match(r"^\s*COPY\s+(?!--from)(?:--\S+\s+)*(\S+)\s+\S+\s*$", line)
        if m:
            sources.add(m.group(1).rstrip("/"))
    return sources


@pytest.mark.parametrize("dockerfile", list(DOCKERFILES), ids=lambda p: str(p.relative_to(REPO)))
def test_image_copies_every_runtime_directory(dockerfile):
    prefix = DOCKERFILES[dockerfile]
    copied = _copied_sources(dockerfile)
    missing = [d for d in RUNTIME_DIRS if f"{prefix}{d}" not in copied]
    assert not missing, f"{dockerfile.name} does not COPY {missing}"


def test_runtime_directories_exist():
    for d in RUNTIME_DIRS:
        assert (BACKEND / d).is_dir(), d
