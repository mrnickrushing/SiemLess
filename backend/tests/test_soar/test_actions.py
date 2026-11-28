"""
Response actions against mocked provider APIs. These assert the exact
requests each integration sends (method, path, auth header, body) and the
idempotent / fail-closed behaviour, without any network or credentials.
"""
import json

import boto3
import httpx
import pytest
from botocore.stub import Stubber

from app.services.soar.actions import ActionContext, ActionError, get_action, validate_params

INTEGRATIONS = {
    "okta": {"domain": "acme.okta.com", "api_token": "okta-token"},
    "entra_id": {"tenant_id": "tid", "client_id": "cid", "client_secret": "csecret"},
    "kubernetes": {"api_server": "https://k8s.example:6443", "token": "sa-token", "insecure_skip_tls_verify": True},
    "cloudflare": {"api_token": "cf-token", "account_id": "acct1"},
    "pagerduty": {"routing_key": "rk-123"},
    "slack": {"webhook_url": "https://hooks.slack.example/T/B/X"},
    "edr": {"client_id": "cs-id", "client_secret": "cs-secret"},
    "aws": {"region": "us-east-1"},
}


class Api:
    """httpx MockTransport with route table + request log."""

    def __init__(self, routes):
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = f"{request.method} {request.url.path}"
        for pattern, resp in self.routes.items():
            if key == pattern or (pattern.endswith("*") and key.startswith(pattern[:-1])):
                return resp(request) if callable(resp) else resp
        return httpx.Response(404, json={"error": f"no route for {key}"})

    def log(self):
        return [f"{r.method} {r.url.path}" for r in self.requests]


def ctx(api=None, boto=None, alert=None):
    return ActionContext(alert=alert or {"id": "alert-1"}, run_id="run-1", playbook_name="pb",
                         http_transport=httpx.MockTransport(api) if api else None,
                         boto3_factory=boto, integrations=INTEGRATIONS)


async def run(name, params, context):
    spec = get_action(name)
    return await spec.run(context, validate_params(spec, params))


# ---------------------------------------------------------------------------
# Okta
# ---------------------------------------------------------------------------

async def test_okta_suspend_looks_up_user_and_suspends_with_ssws():
    api = Api({"GET /api/v1/users/jane@example.com": httpx.Response(200, json={"id": "00u123"}),
               "POST /api/v1/users/00u123/lifecycle/suspend": httpx.Response(200, json={})})
    out = await run("okta.suspend_user", {"user": "jane@example.com"}, ctx(api))
    assert out["status"] == "SUSPENDED" and out["user_id"] == "00u123"
    assert api.log() == ["GET /api/v1/users/jane@example.com", "POST /api/v1/users/00u123/lifecycle/suspend"]
    assert all(r.headers["authorization"] == "SSWS okta-token" for r in api.requests)
    assert api.requests[0].url.host == "acme.okta.com"


async def test_okta_clear_sessions_revokes_oauth_tokens():
    api = Api({"GET /api/v1/users/*": httpx.Response(200, json={"id": "00u9"}),
               "DELETE /api/v1/users/00u9/sessions": httpx.Response(204)})
    await run("okta.clear_sessions", {"user": "x@example.com"}, ctx(api))
    assert api.requests[1].url.params["oauthTokens"] == "true"


async def test_okta_unknown_user_fails_closed():
    api = Api({"GET /api/v1/users/*": httpx.Response(404, json={})})
    with pytest.raises(ActionError, match="not found"):
        await run("okta.reset_factors", {"user": "ghost@example.com"}, ctx(api))
    assert len(api.requests) == 1  # never reached the mutation


# ---------------------------------------------------------------------------
# Entra ID (Graph)
# ---------------------------------------------------------------------------

async def test_entra_revoke_sessions_uses_client_credentials_then_graph():
    def token(req):
        body = dict(x.split("=") for x in req.content.decode().split("&"))
        assert body["grant_type"] == "client_credentials" and body["client_id"] == "cid"
        return httpx.Response(200, json={"access_token": "graph-token"})

    api = Api({"POST /tid/oauth2/v2.0/token": token,
               "GET /v1.0/users/adele@contoso.example": httpx.Response(200, json={"id": "oid-1"}),
               "POST /v1.0/users/oid-1/revokeSignInSessions": httpx.Response(200, json={"value": True})})
    out = await run("entra.revoke_sessions", {"user": "adele@contoso.example"}, ctx(api))
    assert out["object_id"] == "oid-1"
    assert api.requests[2].headers["authorization"] == "Bearer graph-token"


async def test_entra_confirm_compromised_posts_object_ids():
    api = Api({"POST /tid/oauth2/v2.0/token": httpx.Response(200, json={"access_token": "t"}),
               "GET /v1.0/users/*": httpx.Response(200, json={"id": "oid-7"}),
               "POST /v1.0/identityProtection/riskyUsers/confirmCompromised": httpx.Response(204)})
    await run("entra.confirm_compromised", {"user": "u@contoso.example"}, ctx(api))
    assert json.loads(api.requests[-1].content) == {"userIds": ["oid-7"]}


# ---------------------------------------------------------------------------
# Kubernetes
# ---------------------------------------------------------------------------

async def test_k8s_isolate_labels_pod_and_creates_deny_all_policy():
    api = Api({"PATCH /api/v1/namespaces/default/pods/debug-shell": httpx.Response(200, json={}),
               "POST /apis/networking.k8s.io/v1/namespaces/default/networkpolicies": httpx.Response(201, json={})})
    out = await run("k8s.isolate_pod", {"namespace": "default", "pod": "debug-shell"}, ctx(api))
    assert out["policy"] == "created"
    patch, post = api.requests
    assert patch.headers["content-type"] == "application/merge-patch+json"
    assert patch.headers["authorization"] == "Bearer sa-token"
    np = json.loads(post.content)
    assert np["spec"]["policyTypes"] == ["Ingress", "Egress"] and np["spec"]["ingress"] == []
    assert np["spec"]["podSelector"]["matchLabels"] == {"siemless.io/quarantine": "debug-shell"}


async def test_k8s_isolate_is_idempotent_on_409():
    api = Api({"PATCH /api/v1/*": httpx.Response(200, json={}),
               "POST /apis/networking.k8s.io/*": httpx.Response(409, json={"reason": "AlreadyExists"})})
    out = await run("k8s.isolate_pod", {"namespace": "default", "pod": "p"}, ctx(api))
    assert out["policy"] == "already existed"


async def test_k8s_revoke_binding_saves_object_before_delete():
    path = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/oops-anon-view"
    obj = {"kind": "ClusterRoleBinding", "metadata": {"name": "oops-anon-view", "managedFields": [1]},
           "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}
    api = Api({f"GET {path}": httpx.Response(200, json=obj), f"DELETE {path}": httpx.Response(200, json={})})
    out = await run("k8s.revoke_binding", {"kind": "ClusterRoleBinding", "name": "oops-anon-view"}, ctx(api))
    assert api.log() == [f"GET {path}", f"DELETE {path}"]
    assert out["saved_object"]["subjects"][0]["name"] == "system:unauthenticated"
    assert "managedFields" not in out["saved_object"]["metadata"]


@pytest.mark.parametrize("params", [
    {"namespace": "Default", "pod": "x"},             # uppercase
    {"namespace": "default", "pod": "../../nodes"},   # path traversal
])
def test_k8s_names_are_validated(params):
    with pytest.raises(ActionError):
        validate_params(get_action("k8s.delete_pod"), params)


# ---------------------------------------------------------------------------
# Network / EDR
# ---------------------------------------------------------------------------

async def test_cloudflare_block_creates_rule_once():
    api = Api({"GET /client/v4/accounts/acct1/firewall/access_rules/rules": httpx.Response(200, json={"result": []}),
               "POST /client/v4/accounts/acct1/firewall/access_rules/rules":
                   httpx.Response(200, json={"result": {"id": "rule-1"}})})
    out = await run("cloudflare.block_ip", {"ip": "203.0.113.42"}, ctx(api))
    assert out == {"ip": "203.0.113.42", "rule_id": "rule-1", "status": "blocked",
                   "rollback": "DELETE https://api.cloudflare.com/client/v4/accounts/acct1/firewall/access_rules/rules/rule-1"}
    body = json.loads(api.requests[1].content)
    assert body["mode"] == "block" and body["configuration"] == {"target": "ip", "value": "203.0.113.42"}


async def test_cloudflare_existing_rule_is_reused():
    api = Api({"GET /client/v4/*": httpx.Response(200, json={"result": [{"id": "old"}]})})
    out = await run("cloudflare.block_ip", {"ip": "203.0.113.42"}, ctx(api))
    assert out["status"] == "already blocked" and len(api.requests) == 1


@pytest.mark.parametrize("ip,allow", [("10.1.2.3", []), ("127.0.0.1", []), ("198.51.100.7", ["198.51.100.0/24"]),
                                      ("not-an-ip", [])])
async def test_blocks_refuse_internal_or_allowlisted(ip, allow):
    api = Api({})
    with pytest.raises(ActionError, match="refusing to block"):
        await run("cloudflare.block_ip", {"ip": ip, "allowlist": allow}, ctx(api))
    assert api.requests == []


async def test_crowdstrike_contain_flow():
    api = Api({"POST /oauth2/token": httpx.Response(201, json={"access_token": "cs-token"}),
               "GET /devices/queries/devices/v1": httpx.Response(200, json={"resources": ["dev-1"]}),
               "POST /devices/entities/devices-actions/v2": httpx.Response(202, json={})})
    out = await run("edr.isolate_host", {"hostname": "payroll-db-01"}, ctx(api))
    assert out["device_id"] == "dev-1"
    assert api.requests[1].url.params["filter"] == "hostname:'payroll-db-01'"
    assert api.requests[2].url.params["action_name"] == "contain"
    assert json.loads(api.requests[2].content) == {"ids": ["dev-1"]}


async def test_pagerduty_dedup_key_defaults_to_alert():
    api = Api({"POST /v2/enqueue": httpx.Response(202, json={"status": "success"})})
    out = await run("oncall.page", {"summary": "boom"}, ctx(api, alert={"id": "alert-9"}))
    body = json.loads(api.requests[0].content)
    assert out["dedup_key"] == "siemless-alert-9" == body["dedup_key"]
    assert body["routing_key"] == "rk-123" and body["event_action"] == "trigger"


async def test_slack_block_kit_payload():
    api = Api({"POST /T/B/X": httpx.Response(200, text="ok")})
    await run("notify.slack", {"text": "hello", "fields": {"Blocked": True}, "link": "https://siem/x"},
              ctx(api, alert={"severity": "critical"}))
    body = json.loads(api.requests[0].content)
    assert body["blocks"][0]["type"] == "header" and ":rotating_light:" in body["blocks"][0]["text"]["text"]
    assert body["blocks"][2]["fields"][0]["text"] == "*Blocked*\nTrue"
    assert body["blocks"][3]["elements"][0]["url"] == "https://siem/x"


async def test_missing_integration_is_a_clear_error():
    c = ActionContext(alert={}, integrations={})
    with pytest.raises(ActionError, match="no okta integration"):
        await run("okta.suspend_user", {"user": "a@b.c"}, c)


# ---------------------------------------------------------------------------
# AWS (botocore Stubber — validates every request against the real API model)
# ---------------------------------------------------------------------------

class Boto:
    def __init__(self):
        self.clients, self.stubs = {}, {}

    def client(self, service):
        if service not in self.clients:
            c = boto3.client(service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
            self.clients[service] = c
            self.stubs[service] = Stubber(c)
            self.stubs[service].activate()
        return self.stubs[service]

    def __call__(self, service, cfg):
        self.client(service)
        return self.clients[service]


async def test_aws_deactivate_access_key():
    b = Boto()
    b.client("iam").add_response("update_access_key", {}, {
        "UserName": "backup-svc", "AccessKeyId": "AKIAI44QH8DHBEXAMPLE", "Status": "Inactive"})
    out = await run("aws.deactivate_access_key",
                    {"user_name": "backup-svc", "access_key_id": "AKIAI44QH8DHBEXAMPLE"}, ctx(boto=b))
    assert out["status"] == "Inactive" and "update-access-key" in out["rollback"]
    b.stubs["iam"].assert_no_pending_responses()


async def test_aws_disable_console_login_is_idempotent():
    b = Boto()
    b.client("iam").add_client_error("delete_login_profile", service_error_code="NoSuchEntity",
                                     expected_params={"UserName": "mary"})
    out = await run("aws.disable_console_login", {"user_name": "mary"}, ctx(boto=b))
    assert out["console_login"] == "already disabled"


async def test_aws_quarantine_role_puts_deny_all_inline_policy():
    from botocore.stub import ANY

    b = Boto()
    b.client("iam").add_response("put_role_policy", {}, {
        "RoleName": "DevOpsRole", "PolicyName": "SiemLessQuarantineDenyAll", "PolicyDocument": ANY})
    await run("aws.quarantine_principal", {"principal_type": "role", "name": "DevOpsRole"}, ctx(boto=b))
    b.stubs["iam"].assert_no_pending_responses()


async def test_aws_isolate_instance_records_previous_groups():
    from botocore.stub import ANY

    b = Boto()
    ec2 = b.client("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-0abc12345def67890", "SecurityGroups": [{"GroupId": "sg-0aaaaaaaaaaaaaaaa"},
                                                                  {"GroupId": "sg-0bbbbbbbbbbbbbbbb"}]}]}]},
        {"InstanceIds": ["i-0abc12345def67890"]})
    ec2.add_response("modify_instance_attribute", {},
                     {"InstanceId": "i-0abc12345def67890", "Groups": ["sg-0ccccccccccccccc0"]})
    ec2.add_response("create_tags", {}, {"Resources": ["i-0abc12345def67890"], "Tags": ANY})
    out = await run("aws.isolate_instance", {"instance_id": "i-0abc12345def67890",
                                             "quarantine_security_group_id": "sg-0ccccccccccccccc0"}, ctx(boto=b))
    assert out["previous_groups"] == ["sg-0aaaaaaaaaaaaaaaa", "sg-0bbbbbbbbbbbbbbbb"]
    ec2.assert_no_pending_responses()


async def test_aws_snapshot_every_volume_with_case_tags():
    from botocore.stub import ANY

    b = Boto()
    ec2 = b.client("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [{"InstanceId": "i-0abc12345def67890",
        "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-1"}},
                                {"DeviceName": "/dev/xvdb", "Ebs": {"VolumeId": "vol-2"}}]}]}]},
        {"InstanceIds": ["i-0abc12345def67890"]})
    for vol, snap in (("vol-1", "snap-1"), ("vol-2", "snap-2")):
        ec2.add_response("create_snapshot", {"SnapshotId": snap},
                         {"VolumeId": vol, "Description": ANY, "TagSpecifications": ANY})
    out = await run("aws.snapshot_instance_volumes", {"instance_id": "i-0abc12345def67890", "case_id": "case-1"},
                    ctx(boto=b))
    assert [s["snapshot_id"] for s in out["snapshots"]] == ["snap-1", "snap-2"]


async def test_aws_start_logging_verifies_trail_status():
    b = Boto()
    ct = b.client("cloudtrail")
    ct.add_response("start_logging", {}, {"Name": "org-trail"})
    ct.add_response("get_trail_status", {"IsLogging": False}, {"Name": "org-trail"})
    with pytest.raises(ActionError, match="still not logging"):
        await run("aws.start_cloudtrail_logging", {"trail_name": "org-trail"}, ctx(boto=b))


async def test_aws_revoke_sg_ingress_absent_rule_is_success():
    b = Boto()
    b.client("ec2").add_client_error("revoke_security_group_ingress",
                                     service_error_code="InvalidPermission.NotFound")
    out = await run("aws.revoke_security_group_ingress",
                    {"group_id": "sg-04cfb7a4712d75b00", "from_port": 22, "to_port": 22}, ctx(boto=b))
    assert out["revoked"] == "rule already absent"


def test_exposed_admin_rules_reads_flat_nested_and_ipv6_formats():
    from app.services.soar.actions.aws import exposed_admin_rules

    flat = {"groupId": "sg-1", "ipPermissions": {}, "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
            "cidrIp": "0.0.0.0/0"}
    assert exposed_admin_rules(flat, [22, 3389]) == [
        {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}]
    nested = {"ipPermissions": {"items": [
        {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}},
        {"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
         "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}},
        {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}},
        {"ipProtocol": "-1", "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}},
    ]}}
    assert exposed_admin_rules(nested, [22, 3389]) == [
        {"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr": "0.0.0.0/0"},
        {"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr": "::/0"},
        {"protocol": "-1", "from_port": -1, "to_port": -1, "cidr": "0.0.0.0/0"},
    ]
    assert exposed_admin_rules({}, [22]) == []


async def test_aws_revoke_sg_ingress_ipv6_uses_ipv6_ranges():
    b = Boto()
    b.client("ec2").add_response(
        "revoke_security_group_ingress", {"Return": True},
        {"GroupId": "sg-04cfb7a4712d75b00", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]})
    out = await run("aws.revoke_security_group_ingress",
                    {"group_id": "sg-04cfb7a4712d75b00", "from_port": 22, "to_port": 22, "cidr": "::/0"},
                    ctx(boto=b))
    assert out["revoked"] is True
    assert "Ipv6Ranges" in out["rollback"]
