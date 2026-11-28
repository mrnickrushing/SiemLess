"""
Documentation knowledge base and guided walkthroughs for the copilot.

The docs are chunked by heading at build time (scripts/build_ai_kb.py) into
knowledge_base.json; this module loads that file and the walkthroughs YAML
and serves BM25 keyword search over both. No external vector database: the
corpus is a few hundred chunks, and keyword search with citations is easy to
reason about and works offline.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_HERE = Path(__file__).resolve().parent
KB_PATH = _HERE / "knowledge_base.json"
WALKTHROUGHS_PATH = _HERE / "walkthroughs.yml"
REPO_URL = "https://github.com/mrnickrushing/SiemLess/blob/main/"

_STOP = set(
    "a an and are as at be by can do does for from how i in is it me my of on or "
    "show tell that the this to use using what when where which with you your".split()
)
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]*")


def tokenize(text: str) -> list[str]:
    out = []
    for tok in _TOKEN_RE.findall(text.lower()):
        tok = tok.strip(".-_")
        if not tok or tok in _STOP:
            continue
        out.append(tok)
        # also index the parts of dotted / dashed terms (parsed_fields.eventName)
        if any(c in tok for c in ".-_"):
            out.extend(p for p in re.split(r"[.\-_]", tok) if p and p not in _STOP)
    return out


@dataclass
class Doc:
    id: str
    kind: str            # doc | walkthrough
    title: str
    text: str
    meta: dict


class BM25:
    def __init__(self, docs: list[Doc], k1: float = 1.4, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.tf = [Counter(tokenize(f"{d.title} {d.title} {d.text}")) for d in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = (sum(self.len) / len(self.len)) if self.len else 0.0
        df: Counter = Counter()
        for c in self.tf:
            df.update(c.keys())
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int = 5, kind: str | None = None) -> list[tuple[float, Doc]]:
        terms = tokenize(query)
        scored = []
        for i, d in enumerate(self.docs):
            if kind and d.kind != kind:
                continue
            tf, dl, s = self.tf[i], self.len[i], 0.0
            for t in terms:
                f = tf.get(t)
                if not f:
                    continue
                s += self.idf.get(t, 0.0) * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / (self.avg or 1)))
            if s > 0:
                scored.append((s, d))
        scored.sort(key=lambda x: -x[0])
        return scored[:k]


@lru_cache(maxsize=1)
def load_walkthroughs() -> list[dict]:
    data = yaml.safe_load(WALKTHROUGHS_PATH.read_text(encoding="utf-8")) or []
    for w in data:
        w.setdefault("keywords", [])
        for i, step in enumerate(w.get("steps") or []):
            step["n"] = i + 1
    return data


def get_walkthrough(walkthrough_id: str) -> dict | None:
    return next((w for w in load_walkthroughs() if w["id"] == walkthrough_id), None)


@lru_cache(maxsize=1)
def _index() -> BM25:
    docs: list[Doc] = []
    if KB_PATH.exists():
        kb = json.loads(KB_PATH.read_text(encoding="utf-8"))
        for c in kb.get("chunks", []):
            docs.append(Doc(c["id"], "doc", f"{c['doc_title']} — {c['heading']}", c["text"], c))
    for w in load_walkthroughs():
        steps = " ".join(f"{s.get('title', '')} {s.get('body', '')}" for s in w.get("steps", []))
        text = f"{w.get('summary', '')} {' '.join(w['keywords'])} {' '.join(w['keywords'])} {steps}"
        docs.append(Doc(f"walkthrough:{w['id']}", "walkthrough", w["title"], text, {"id": w["id"]}))
    return BM25(docs)


def citation(doc: Doc) -> dict:
    if doc.kind == "walkthrough":
        return {"type": "walkthrough", "id": doc.meta["id"], "title": doc.title}
    m = doc.meta
    return {
        "type": "doc", "id": doc.id, "title": f"{m['doc']} › {m['heading']}",
        "doc": m["doc"], "heading": m["heading"],
        "url": f"{REPO_URL}{m['doc']}#{m['anchor']}",
    }


def search_docs(query: str, k: int = 5) -> list[dict[str, Any]]:
    out = []
    for score, d in _index().search(query, k=k):
        item = citation(d)
        item["score"] = round(score, 2)
        if d.kind == "doc":
            item["excerpt"] = d.text[:1200]
        else:
            w = get_walkthrough(d.meta["id"]) or {}
            item["summary"] = w.get("summary")
        out.append(item)
    return out


def suggest_walkthroughs(query: str, k: int = 3) -> list[dict]:
    hits = _index().search(query, k=k, kind="walkthrough")
    out = []
    for _, d in hits:
        w = get_walkthrough(d.meta["id"])
        if w:
            out.append({"id": w["id"], "title": w["title"], "summary": w.get("summary")})
    return out


def kb_stats() -> dict:
    idx = _index()
    return {
        "doc_chunks": sum(1 for d in idx.docs if d.kind == "doc"),
        "walkthroughs": sum(1 for d in idx.docs if d.kind == "walkthrough"),
    }
