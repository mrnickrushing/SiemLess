"""
AWS response actions (boto3). Credentials come from an ``aws`` integration:
``{"region": ..., "role_arn": ...}`` (recommended: assume a narrowly scoped
incident-response role) or ``access_key_id`` / ``secret_access_key``.

Least-privilege IAM for the response role is documented in docs/playbooks.md.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import Field

from app.services.soar.actions.base import ActionContext, ActionError, ActionParams, action, sdk_plan

QUARANTINE_POLICY_NAME = "SiemLessQuarantineDenyAll"
REVOKE_POLICY_NAME = "SiemLessRevokeOlderSessions"
MFA_POLICY_NAME = "SiemLessDenyWithoutMFA"

DENY_ALL = {"Version": "2012-10-17", "Statement": [
    {"Sid": "SiemLessQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}]}


def _revoke_policy(cutoff_iso: str) -> dict:
    # Same shape as the IAM console's "Revoke active sessions" button.
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "SiemLessRevokeOlderSessions", "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff_iso}},
    }]}


DENY_WITHOUT_MFA = {"Version": "2012-10-17", "Statement": [{
    "Sid": "SiemLessDenyAllExceptMfaSetupIfNoMFA", "Effect": "Deny",
    "NotAction": ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:GetUser",
                  "iam:ListMFADevices", "iam:ListVirtualMFADevices", "iam:ResyncMFADevice",
                  "sts:GetSessionToken", "iam:ChangePassword"],
    "Resource": "*",
    "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
}]}


async def _call(fn, **kwargs):
    try:
        return await asyncio.to_thread(fn, **kwargs)
    except Exception as exc:  # botocore ClientError and friends
        code = getattr(exc, "response", {}).get("Error", {}).get("Code") if hasattr(exc, "response") else None
        raise ActionError(f"{getattr(fn, '__name__', 'aws call')} failed: {code or type(exc).__name__}: {exc}") from None


def _err_code(exc: Exception) -> Optional[str]:
    return getattr(exc, "response", {}).get("Error", {}).get("Code") if hasattr(exc, "response") else None


async def _client(ctx: ActionContext, service: str, p: ActionParams, region: Optional[str] = None):
    cfg = await ctx.integration("aws", p.integration)
    if region:
        cfg["region"] = region
    return await asyncio.to_thread(ctx.boto3_client, service, cfg)


# ---------------------------------------------------------------------------

class AccessKeyParams(ActionParams):
    user_name: str = Field(..., min_length=1, max_length=128)
    access_key_id: str = Field(..., pattern=r"^(AKIA|ASIA)[A-Z0-9]{12,20}$")


@action("aws.deactivate_access_key", title="Deactivate IAM access key", provider="aws", category="containment",
        side_effects="external", risk="high", params=AccessKeyParams, integration_type="aws",
        plan=lambda p: sdk_plan("iam.update_access_key",
                                {"UserName": p.user_name, "AccessKeyId": p.access_key_id, "Status": "Inactive"}))
async def deactivate_access_key(ctx: ActionContext, p: AccessKeyParams) -> dict:
    """Set an IAM user's access key to Inactive (reversible; the key is kept for forensics)."""
    iam = await _client(ctx, "iam", p)
    await _call(iam.update_access_key, UserName=p.user_name, AccessKeyId=p.access_key_id, Status="Inactive")
    return {"user_name": p.user_name, "access_key_id": p.access_key_id, "status": "Inactive",
            "rollback": f"aws iam update-access-key --user-name {p.user_name} --access-key-id {p.access_key_id} --status Active"}


class PrincipalParams(ActionParams):
    principal_type: Literal["user", "role"] = "user"
    name: str = Field(..., min_length=1, max_length=128)


@action("aws.quarantine_principal", title="Quarantine IAM user/role (deny-all policy)", provider="aws",
        category="containment", side_effects="external", risk="high", params=PrincipalParams, integration_type="aws",
        plan=lambda p: sdk_plan(f"iam.put_{p.principal_type}_policy",
                                {f"{p.principal_type.capitalize()}Name": p.name, "PolicyName": QUARANTINE_POLICY_NAME,
                                 "PolicyDocument": DENY_ALL}))
async def quarantine_principal(ctx: ActionContext, p: PrincipalParams) -> dict:
    """Attach an explicit Deny-* inline policy. Deny wins over every Allow, including admin policies."""
    iam = await _client(ctx, "iam", p)
    fn = iam.put_user_policy if p.principal_type == "user" else iam.put_role_policy
    key = "UserName" if p.principal_type == "user" else "RoleName"
    await _call(fn, **{key: p.name, "PolicyName": QUARANTINE_POLICY_NAME, "PolicyDocument": json.dumps(DENY_ALL)})
    delete = "delete-user-policy --user-name" if p.principal_type == "user" else "delete-role-policy --role-name"
    return {"principal": f"{p.principal_type}/{p.name}", "policy": QUARANTINE_POLICY_NAME,
            "rollback": f"aws iam {delete} {p.name} --policy-name {QUARANTINE_POLICY_NAME}"}


class RoleParams(ActionParams):
    role_name: str = Field(..., min_length=1, max_length=128)


@action("aws.revoke_role_sessions", title="Revoke active role sessions", provider="aws", category="containment",
        side_effects="external", risk="high", params=RoleParams, integration_type="aws",
        plan=lambda p: sdk_plan("iam.put_role_policy", {
            "RoleName": p.role_name, "PolicyName": REVOKE_POLICY_NAME,
            "PolicyDocument": _revoke_policy("<now>")}))
async def revoke_role_sessions(ctx: ActionContext, p: RoleParams) -> dict:
    """Deny every credential issued for the role before now (stolen STS sessions stop working)."""
    iam = await _client(ctx, "iam", p)
    cutoff = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    await _call(iam.put_role_policy, RoleName=p.role_name, PolicyName=REVOKE_POLICY_NAME,
                PolicyDocument=json.dumps(_revoke_policy(cutoff)))
    return {"role_name": p.role_name, "revoked_before": cutoff}


class UserParams(ActionParams):
    user_name: str = Field(..., min_length=1, max_length=128)


@action("aws.disable_console_login", title="Disable IAM console password", provider="aws", category="containment",
        side_effects="external", risk="high", params=UserParams, integration_type="aws",
        plan=lambda p: sdk_plan("iam.delete_login_profile", {"UserName": p.user_name}))
async def disable_console_login(ctx: ActionContext, p: UserParams) -> dict:
    """Delete the user's console login profile. Already-absent profiles count as success (idempotent)."""
    iam = await _client(ctx, "iam", p)
    try:
        await asyncio.to_thread(iam.delete_login_profile, UserName=p.user_name)
        return {"user_name": p.user_name, "console_login": "disabled"}
    except Exception as exc:
        if _err_code(exc) == "NoSuchEntity":
            return {"user_name": p.user_name, "console_login": "already disabled"}
        raise ActionError(f"delete_login_profile failed: {_err_code(exc) or exc}") from None


@action("aws.enforce_mfa", title="Deny all actions without MFA", provider="aws", category="containment",
        side_effects="external", risk="medium", params=UserParams, integration_type="aws",
        plan=lambda p: sdk_plan("iam.put_user_policy", {"UserName": p.user_name, "PolicyName": MFA_POLICY_NAME,
                                                        "PolicyDocument": DENY_WITHOUT_MFA}))
async def enforce_mfa(ctx: ActionContext, p: UserParams) -> dict:
    """Attach AWS's DenyAllExceptListedIfNoMFA pattern so the user must enrol and use MFA."""
    iam = await _client(ctx, "iam", p)
    await _call(iam.put_user_policy, UserName=p.user_name, PolicyName=MFA_POLICY_NAME,
                PolicyDocument=json.dumps(DENY_WITHOUT_MFA))
    return {"user_name": p.user_name, "policy": MFA_POLICY_NAME}


class InstanceParams(ActionParams):
    instance_id: str = Field(..., pattern=r"^i-[0-9a-f]{8,17}$")
    region: Optional[str] = None


class SnapshotParams(InstanceParams):
    case_id: Optional[str] = None


@action("aws.snapshot_instance_volumes", title="Snapshot EC2 volumes for forensics", provider="aws",
        category="evidence", side_effects="external", risk="low", params=SnapshotParams, integration_type="aws",
        plan=lambda p: sdk_plan("ec2.describe_instances + ec2.create_snapshot (per EBS volume)",
                                {"InstanceIds": [p.instance_id], "TagSpecifications": "siemless:case, siemless:playbook"}))
async def snapshot_instance_volumes(ctx: ActionContext, p: SnapshotParams) -> dict:
    """Snapshot every EBS volume attached to the instance, tagged with the case/run for chain of custody."""
    ec2 = await _client(ctx, "ec2", p, p.region)
    resp = await _call(ec2.describe_instances, InstanceIds=[p.instance_id])
    reservations = resp.get("Reservations") or []
    if not reservations or not reservations[0].get("Instances"):
        raise ActionError(f"instance {p.instance_id} not found")
    inst = reservations[0]["Instances"][0]
    vols = [m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", []) if m.get("Ebs")]
    tags = [{"Key": "siemless:playbook-run", "Value": ctx.run_id or "manual"},
            {"Key": "siemless:source-instance", "Value": p.instance_id}]
    if p.case_id:
        tags.append({"Key": "siemless:case", "Value": p.case_id})
    snaps = []
    for vol in vols:
        s = await _call(ec2.create_snapshot, VolumeId=vol,
                        Description=f"SiemLess forensic snapshot of {p.instance_id}",
                        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}])
        snaps.append({"volume_id": vol, "snapshot_id": s["SnapshotId"]})
    return {"instance_id": p.instance_id, "snapshots": snaps}


class IsolateParams(InstanceParams):
    quarantine_security_group_id: str = Field(..., pattern=r"^sg-[0-9a-f]{8,17}$")


@action("aws.isolate_instance", title="Isolate EC2 instance (quarantine security group)", provider="aws",
        category="containment", side_effects="external", risk="high", params=IsolateParams, integration_type="aws",
        plan=lambda p: sdk_plan("ec2.modify_instance_attribute",
                                {"InstanceId": p.instance_id, "Groups": [p.quarantine_security_group_id]},
                                "original security groups are recorded in the run output for rollback"))
async def isolate_instance(ctx: ActionContext, p: IsolateParams) -> dict:
    """Replace the instance's security groups with a no-ingress/no-egress quarantine group."""
    ec2 = await _client(ctx, "ec2", p, p.region)
    resp = await _call(ec2.describe_instances, InstanceIds=[p.instance_id])
    try:
        inst = resp["Reservations"][0]["Instances"][0]
    except (KeyError, IndexError):
        raise ActionError(f"instance {p.instance_id} not found") from None
    previous = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    if previous == [p.quarantine_security_group_id]:
        return {"instance_id": p.instance_id, "already_isolated": True, "previous_groups": previous}
    await _call(ec2.modify_instance_attribute, InstanceId=p.instance_id, Groups=[p.quarantine_security_group_id])
    await _call(ec2.create_tags, Resources=[p.instance_id],
                Tags=[{"Key": "siemless:quarantined", "Value": datetime.now(timezone.utc).isoformat()},
                      {"Key": "siemless:previous-sgs", "Value": ",".join(previous)[:255]}])
    return {"instance_id": p.instance_id, "previous_groups": previous,
            "rollback": f"aws ec2 modify-instance-attribute --instance-id {p.instance_id} --groups {' '.join(previous)}"}


class TrailParams(ActionParams):
    trail_name: str = Field(..., min_length=1, max_length=2048)
    region: Optional[str] = None


@action("aws.start_cloudtrail_logging", title="Re-enable CloudTrail logging", provider="aws", category="recovery",
        side_effects="external", risk="low", params=TrailParams, integration_type="aws",
        plan=lambda p: sdk_plan("cloudtrail.start_logging + get_trail_status", {"Name": p.trail_name}))
async def start_cloudtrail_logging(ctx: ActionContext, p: TrailParams) -> dict:
    """StartLogging on the trail, then confirm IsLogging. Safe to auto-run: it only restores visibility."""
    ct = await _client(ctx, "cloudtrail", p, p.region)
    await _call(ct.start_logging, Name=p.trail_name)
    status = await _call(ct.get_trail_status, Name=p.trail_name)
    if not status.get("IsLogging"):
        raise ActionError(f"trail {p.trail_name} still not logging after StartLogging")
    return {"trail": p.trail_name, "is_logging": True}


class BucketParams(ActionParams):
    bucket: str = Field(..., pattern=r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")


@action("aws.block_s3_public_access", title="Block S3 bucket public access", provider="aws", category="containment",
        side_effects="external", risk="medium", params=BucketParams, integration_type="aws",
        plan=lambda p: sdk_plan("s3.put_public_access_block", {
            "Bucket": p.bucket, "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}))
async def block_s3_public_access(ctx: ActionContext, p: BucketParams) -> dict:
    """Turn on all four S3 Block Public Access settings for the bucket (idempotent)."""
    s3 = await _client(ctx, "s3", p)
    await _call(s3.put_public_access_block, Bucket=p.bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return {"bucket": p.bucket, "public_access": "blocked"}


@action("aws.suspend_s3_lifecycle", title="Remove S3 lifecycle rules (stop scheduled deletion)", provider="aws",
        category="containment", side_effects="external", risk="medium", params=BucketParams, integration_type="aws",
        plan=lambda p: sdk_plan("s3.get_bucket_lifecycle_configuration + s3.delete_bucket_lifecycle",
                                {"Bucket": p.bucket}, "the removed rules are saved in the run output for restore"))
async def suspend_s3_lifecycle(ctx: ActionContext, p: BucketParams) -> dict:
    """Ransomware-style expiry rules delete data on a timer; save then remove them."""
    s3 = await _client(ctx, "s3", p)
    try:
        current = await asyncio.to_thread(s3.get_bucket_lifecycle_configuration, Bucket=p.bucket)
    except Exception as exc:
        if _err_code(exc) == "NoSuchLifecycleConfiguration":
            return {"bucket": p.bucket, "removed_rules": [], "note": "no lifecycle configuration"}
        raise ActionError(f"get_bucket_lifecycle_configuration failed: {_err_code(exc) or exc}") from None
    await _call(s3.delete_bucket_lifecycle, Bucket=p.bucket)
    return {"bucket": p.bucket, "removed_rules": current.get("Rules", [])}


_OPEN_CIDRS = ("0.0.0.0/0", "::/0")


def _items(value) -> list:
    """CloudTrail wraps lists as ``{"items": [...]}``; accept that, a bare list, or nothing."""
    if isinstance(value, dict):
        value = value.get("items")
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _port(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _exposes_admin_port(protocol: str, from_port: int, to_port: int, ports: list[int]) -> bool:
    if protocol in ("-1", "all"):
        return True
    if protocol != "tcp":
        return False
    if from_port in (-1, 0) and to_port in (-1, 0, 65535):
        return True
    return any(from_port <= port <= to_port for port in ports)


def exposed_admin_rules(request_parameters: dict, ports: list[int]) -> list[dict]:
    """Every (protocol, ports, CIDR) in an AuthorizeSecurityGroupIngress request that opens an admin port to
    the whole internet — from the flat legacy format and the nested ``ipPermissions.items`` format, IPv4 and
    IPv6. Port ranges are returned exactly as authorized so the revoke matches the rule AWS stored."""
    rp = request_parameters if isinstance(request_parameters, dict) else {}
    perms: list[dict] = []
    if rp.get("cidrIp") or rp.get("cidrIpv6"):
        perms.append({"ipProtocol": rp.get("ipProtocol"), "fromPort": rp.get("fromPort"), "toPort": rp.get("toPort"),
                      "ipRanges": [{"cidrIp": rp["cidrIp"]}] if rp.get("cidrIp") else [],
                      "ipv6Ranges": [{"cidrIpv6": rp["cidrIpv6"]}] if rp.get("cidrIpv6") else []})
    perms.extend(_items(rp.get("ipPermissions")))
    out: list[dict] = []
    for perm in perms:
        protocol = str(perm.get("ipProtocol") or "tcp").lower()
        protocol = "tcp" if protocol == "6" else "-1" if protocol == "all" else protocol
        from_port = _port(perm.get("fromPort"), -1)
        to_port = _port(perm.get("toPort"), from_port)
        if not _exposes_admin_port(protocol, from_port, to_port, ports):
            continue
        cidrs = [r.get("cidrIp") for r in _items(perm.get("ipRanges"))]
        cidrs += [r.get("cidrIpv6") for r in _items(perm.get("ipv6Ranges"))]
        for cidr in cidrs:
            rule = {"protocol": protocol, "from_port": from_port, "to_port": to_port, "cidr": cidr}
            if cidr in _OPEN_CIDRS and rule not in out:
                out.append(rule)
    return out


class ExposedIngressParams(ActionParams):
    request_parameters: Optional[dict] = None
    ports: list[int] = Field(default_factory=lambda: [22, 3389], max_length=20)


@action("aws.exposed_admin_ingress", title="Find internet-exposed admin ports in an ingress request",
        provider="internal", category="enrichment", side_effects="none", risk="low", params=ExposedIngressParams,
        plan=lambda p: {"check": f"which permissions open {p.ports} to 0.0.0.0/0 or ::/0"})
async def exposed_admin_ingress(ctx: ActionContext, p: ExposedIngressParams) -> dict:
    """Pure parser: lists exactly the exposed rules so the playbook revokes those and nothing else."""
    rules = exposed_admin_rules(p.request_parameters or {}, p.ports)
    summary = ", ".join(f"{r['protocol']}/{r['from_port']}-{r['to_port']} from {r['cidr']}" for r in rules)
    return {"rules": rules, "count": len(rules), "summary": summary or "none"}


class SgIngressParams(ActionParams):
    group_id: str = Field(..., pattern=r"^sg-[0-9a-f]{8,17}$")
    protocol: str = Field("tcp", pattern=r"^(tcp|udp|icmp|-1)$")
    from_port: int = Field(..., ge=-1, le=65535)
    to_port: int = Field(..., ge=-1, le=65535)
    cidr: str = Field("0.0.0.0/0", max_length=50, pattern=r"^[0-9a-fA-F.:]+/\d{1,3}$")
    region: Optional[str] = None


def _sg_permission(p: SgIngressParams) -> dict:
    perm: dict = {"IpProtocol": p.protocol, "FromPort": p.from_port, "ToPort": p.to_port}
    if ":" in p.cidr:
        perm["Ipv6Ranges"] = [{"CidrIpv6": p.cidr}]
    else:
        perm["IpRanges"] = [{"CidrIp": p.cidr}]
    return perm


@action("aws.revoke_security_group_ingress", title="Revoke a security-group ingress rule", provider="aws",
        category="containment", side_effects="external", risk="medium", params=SgIngressParams,
        integration_type="aws",
        plan=lambda p: sdk_plan("ec2.revoke_security_group_ingress",
                                {"GroupId": p.group_id, "IpPermissions": [_sg_permission(p)]}))
async def revoke_security_group_ingress(ctx: ActionContext, p: SgIngressParams) -> dict:
    """Close an internet-exposed admin port (SSH/RDP) opened outside change control. IPv4 or IPv6. Idempotent."""
    ec2 = await _client(ctx, "ec2", p, p.region)
    perm = _sg_permission(p)
    try:
        resp = await asyncio.to_thread(ec2.revoke_security_group_ingress, GroupId=p.group_id, IpPermissions=[perm])
    except Exception as exc:
        if _err_code(exc) == "InvalidPermission.NotFound":
            return {"group_id": p.group_id, "revoked": "rule already absent"}
        raise ActionError(f"revoke_security_group_ingress failed: {_err_code(exc) or exc}") from None
    return {"group_id": p.group_id, "revoked": bool(resp.get("Return", True)), "rule": perm,
            "rollback": f"aws ec2 authorize-security-group-ingress --group-id {p.group_id} "
                        f"--ip-permissions '{json.dumps(perm, separators=(',', ':'))}'"}
