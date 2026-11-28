"""
Build the compact ATT&CK Enterprise catalog used by the coverage view.

    curl -sSfLO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
    python scripts/build_attack_catalog.py enterprise-attack.json

Writes app/services/attack/enterprise_attack.json (tactics in matrix order,
non-deprecated techniques and sub-techniques). Re-run when MITRE publishes a
new ATT&CK release.
"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "app" / "services" / "attack" / "enterprise_attack.json"


def ext_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def main(src: str) -> None:
    bundle = json.loads(Path(src).read_text(encoding="utf-8"))
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")  # noqa: E731

    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix" and live(o))
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = by_id[ref]
        tid, url = ext_id(t)
        tactics.append({"id": tid, "name": t["name"], "shortname": t["x_mitre_shortname"], "url": url})

    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
    techniques = []
    for o in objs:
        if o["type"] != "attack-pattern" or not live(o):
            continue
        tid, url = ext_id(o)
        if not tid:
            continue
        techniques.append({
            "id": tid,
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "parent": tid.split(".")[0] if "." in tid else None,
            "platforms": o.get("x_mitre_platforms", []),
            "url": url,
        })
    techniques.sort(key=lambda t: t["id"])

    # Revoked technique IDs → their replacement, so rules and Sigma tags
    # written against older ATT&CK releases still land on the right cell.
    revoked = {}
    for rel in objs:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "revoked-by":
            src, dst = by_id.get(rel["source_ref"]), by_id.get(rel["target_ref"])
            if src and dst and src.get("type") == "attack-pattern":
                old, _ = ext_id(src)
                new, _ = ext_id(dst)
                if old and new and old != new:
                    revoked[old] = new
    OUT.write_text(json.dumps({
        "attribution": "MITRE ATT&CK® Enterprise — © The MITRE Corporation. Reproduced under the ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).",
        "attack_version": version,
        "tactics": tactics,
        "techniques": techniques,
        "revoked": dict(sorted(revoked.items())),
    }, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {OUT} — ATT&CK v{version}: {len(tactics)} tactics, {len(techniques)} techniques, {len(revoked)} revoked ids")


if __name__ == "__main__":
    main(sys.argv[1])
