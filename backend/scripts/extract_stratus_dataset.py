"""
Extract Stratus Red Team detonations from the Invictus IR CloudTrail dataset
into small per-technique fixtures for the attack-validation suite.

    git clone --depth 1 https://github.com/invictus-ir/aws_dataset /tmp/aws_dataset
    python scripts/extract_stratus_dataset.py /tmp/aws_dataset/CloudTrail

Stratus Red Team tags every API call it makes with a user agent of the form
``stratus-red-team_<detonation-uuid>`` (calls made by its Terraform warm-up
also contain the UUID, but inside a Terraform user agent and are skipped).
The dataset does not label which UUID is which technique, so the mapping
below was inferred from the API calls each detonation makes, checked
against the Stratus Red Team technique documentation. Mappings marked
``inferred: true`` in the manifest are the ones where two techniques make
similar calls.

Records are copied verbatim, except that very long certificate bodies are
truncated to keep the fixtures small.
"""
import glob
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "detections" / "samples" / "attacks" / "stratus"

# detonation UUID suffix -> Stratus technique (attack) or benign label (revert/cleanup)
ATTACKS = {
    "b6fe1f57": "aws.credential-access.ec2-get-password-data",
    "229e8063": "aws.credential-access.ec2-steal-instance-credentials",
    "18eb578a": "aws.credential-access.secretsmanager-retrieve-secrets",
    "15cee6ec": "aws.credential-access.ssm-retrieve-securestring-parameters",
    "09e66dea": "aws.defense-evasion.cloudtrail-delete",
    "67510a46": "aws.defense-evasion.cloudtrail-event-selectors",
    "4ec9": "aws.defense-evasion.cloudtrail-lifecycle-rule",  # suffix of 4990da05-...-96a764ec9
    "52a50f25": "aws.defense-evasion.cloudtrail-stop",
    "47a1c12b": "aws.defense-evasion.cloudtrail-stop",
    "4762c413": "aws.defense-evasion.cloudtrail-stop",
    "ebcc259c": "aws.defense-evasion.organizations-leave",
    "8ec09f59": "aws.defense-evasion.vpc-remove-flow-logs",
    "b1f14019": "aws.discovery.ec2-download-user-data",
    "92c3ef20": "aws.discovery.ec2-enumerate-from-instance",
    "0058bc44": "aws.execution.ec2-launch-unusual-instances",
    "b15b4174": "aws.execution.ec2-launch-unusual-instances",
    "dfff60b7": "aws.exfiltration.ec2-security-group-open-port-22-ingress",
    "23cb2d4b": "aws.exfiltration.ec2-share-ami",
    "4cb11547": "aws.exfiltration.ec2-share-ebs-snapshot",
    "dcbf4cb4": "aws.exfiltration.rds-share-snapshot",
    "6e937": "aws.exfiltration.s3-backdoor-bucket-policy",  # suffix of 0362e208-...-195518d6e937
    "7ffc2a4a": "aws.initial-access.console-login-without-mfa",
    "e8964fb0": "aws.persistence.iam-backdoor-role",
    "0986ed4b": "aws.persistence.iam-backdoor-user",
    "539b163c": "aws.persistence.iam-create-admin-user",
    "9febb5fb": "aws.persistence.iam-create-user-login-profile",
    "a54f41e1": "aws.persistence.lambda-backdoor-function",
    "b2bc9150": "aws.persistence.lambda-overwrite-code",
    "835109a3": "aws.persistence.rolesanywhere-create-trust-anchor",
}
BENIGN = {
    "28b7c629": "revert-cloudtrail-event-selectors",
    "8c57f3cb": "revert-cloudtrail-start-logging",
    "da0c2cd9": "revert-cloudtrail-start-logging",
    "5293ea44": "revert-cloudtrail-start-logging",
    "2df93964": "revert-security-group-ingress",
    "3f1e3a81": "revert-ami-share",
    "8f6407f3": "revert-ebs-snapshot-share",
    "49cc5c27": "revert-rds-snapshot-share",
    "6aab0f86": "revert-iam-role-trust-policy",
    "b3840220": "revert-lambda-permission",
    "a8af00b8": "revert-rolesanywhere-trust-anchor",
    "a2bda2fe": "revert-iam-user-and-keys",
    "19ca8517": "revert-iam-user-and-keys",
    "dda2b580": "revert-iam-login-profile",
}
UA_RE = re.compile(r"stratus-red-team_([0-9a-f-]{36})")


def label_for(record: dict) -> tuple[str, str] | None:
    ua = record.get("userAgent") or ""
    if "Terraform" in ua:
        return None
    m = UA_RE.search(ua)
    if not m:
        return None
    uuid = m.group(1)
    for suffix, name in ATTACKS.items():
        if uuid.endswith(suffix):
            return "attack", name
    for suffix, name in BENIGN.items():
        if uuid.endswith(suffix):
            return "benign", name
    return None


_KEY_ID = re.compile(r"\b(AKIA|ASIA)([A-Z0-9]{16})\b")


def _placeholder_key_id(m: "re.Match") -> str:
    """Swap real access key IDs for stable AWS-documentation-style placeholders.

    Key IDs aren't credentials on their own, but secret scanners (Trivy,
    gitleaks) rightly flag them; the same real ID always maps to the same
    placeholder, so correlation across records is preserved.
    """
    if m.group(0).endswith("EXAMPLE"):
        return m.group(0)
    digest = hashlib.sha256(m.group(0).encode()).hexdigest().upper()
    return f"{m.group(1)}{digest[:9]}EXAMPLE"


def trim(record: dict) -> dict:
    text = _KEY_ID.sub(_placeholder_key_id, json.dumps(record))
    text = re.sub(r"(-----BEGIN CERTIFICATE-----)[^\"]{200,}?(-----END CERTIFICATE-----)",
                  r"\1\\n...truncated...\\n\2", text)
    return json.loads(text)


def main(src: str) -> None:
    records = []
    for path in sorted(glob.glob(str(Path(src) / "*.json"))):
        records += json.load(open(path, encoding="utf-8"))["Records"]
    buckets: dict[tuple[str, str], list] = defaultdict(list)
    for r in records:
        lab = label_for(r)
        if lab:
            buckets[lab].append(trim(r))
    # The human analyst's own MFA console login during the exercise: a real benign sign-in
    for r in records:
        if r.get("eventName") == "ConsoleLogin" and "Firefox" in (r.get("userAgent") or ""):
            buckets[("benign", "human-console-login-with-mfa")].append(r)
    # Infrastructure-as-code setup that looks similar to attacks: HTTPS opened to the
    # internet, bucket policies granting an AWS *service* (CloudTrail) access.
    for r in records:
        if "Terraform" in (r.get("userAgent") or "") and r.get("eventName") in (
                "AuthorizeSecurityGroupIngress", "PutBucketPolicy"):
            buckets[("benign", "terraform-infrastructure-setup")].append(trim(r))

    for kind in ("attack", "benign"):
        (OUT / ("" if kind == "attack" else "benign")).mkdir(parents=True, exist_ok=True)
    for (kind, name), recs in sorted(buckets.items()):
        recs.sort(key=lambda r: r["eventTime"])
        target = OUT / (f"{name}.json" if kind == "attack" else f"benign/{name}.json")
        target.write_text(json.dumps({"Records": recs}, indent=1) + "\n", encoding="utf-8")
        print(f"{kind:6} {name:60} {len(recs):3} records -> {target.relative_to(OUT.parents[2])}")
    missing = set(ATTACKS.values()) - {n for k, n in buckets if k == "attack"}
    if missing:
        print("WARNING: no records found for", sorted(missing))


if __name__ == "__main__":
    main(sys.argv[1])
