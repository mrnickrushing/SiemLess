"""
Build the AI copilot's documentation knowledge base.

    python scripts/build_ai_kb.py            # from backend/

Chunks the repository's Markdown docs by heading into
app/services/ai/knowledge_base.json, which ships inside the backend image
(the docs themselves do not). Re-run after editing docs; `--check` exits 1
when the committed file is stale (useful in CI or a pre-commit hook).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
OUT = BACKEND / "app" / "services" / "ai" / "knowledge_base.json"

SOURCES = [
    "README.md",
    "backend/detections/README.md",
    "mcp-server/README.md",
    "deploy/README.md",
]
MAX_CHARS = 1800


def slug(text: str) -> str:
    s = re.sub(r"[^\w\s-]", "", text.lower()).strip()
    return re.sub(r"[\s]+", "-", s)


def doc_files() -> list[Path]:
    files = [REPO / s for s in SOURCES if (REPO / s).exists()]
    files += sorted((REPO / "docs").glob("*.md"))
    return files


def chunk(path: Path) -> list[dict]:
    rel = path.relative_to(REPO).as_posix()
    text = path.read_text(encoding="utf-8")
    title = next((ln[2:].strip() for ln in text.splitlines() if ln.startswith("# ")), rel)
    chunks: list[dict] = []
    heading, buf, in_code = title, [], False

    def flush() -> None:
        body = "\n".join(buf).strip()
        if not body:
            return
        # Split oversized sections on paragraph boundaries
        parts, cur = [], ""
        for para in re.split(r"\n\s*\n", body):
            if cur and len(cur) + len(para) > MAX_CHARS:
                parts.append(cur)
                cur = para
            else:
                cur = f"{cur}\n\n{para}" if cur else para
        if cur:
            parts.append(cur)
        for i, part in enumerate(parts):
            chunks.append({
                "id": f"{rel}#{slug(heading)}" + (f"-{i + 1}" if len(parts) > 1 else ""),
                "doc": rel,
                "doc_title": title,
                "heading": heading,
                "anchor": slug(heading),
                "text": part[: MAX_CHARS * 2],
            })

    for line in text.splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if not in_code and re.match(r"^#{1,3} ", line):
            flush()
            heading, buf = line.lstrip("#").strip(), []
            continue
        buf.append(line)
    flush()
    return chunks


def build() -> dict:
    chunks: list[dict] = []
    for f in doc_files():
        chunks.extend(chunk(f))
    return {"sources": [f.relative_to(REPO).as_posix() for f in doc_files()], "chunks": chunks}


def main() -> int:
    data = build()
    rendered = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != rendered:
            print(f"{OUT} is stale: run python scripts/build_ai_kb.py", file=sys.stderr)
            return 1
        print("knowledge base is up to date")
        return 0
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO)}: {len(data['chunks'])} chunks from {len(data['sources'])} docs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
