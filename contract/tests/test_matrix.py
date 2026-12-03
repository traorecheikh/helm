"""Every operation of agent-rs/openapi.json: who may call it (public / signed / owner), and that the owner's minimal
request gets a documented status whose body matches the documented schema (checked by Agent.call)."""
import pytest

from helmc import openapi
from helmc.known_gaps import PARAM_GAPS

PUBLIC = {"health", "notify", "pair_claim", "pair_request", "pair_status"}
OWNER_ONLY = {"audit", "db_info", "db_query", "devices", "device_action", "disk_clean", "env_diff", "env_history", "geo_block",
              "lowtrust", "logins", "logwatch_settings", "notes_set", "reboot_cancel", "reboot_schedule", "secret_findings",
              "security_log", "allow", "ban", "originlock", "panic_post", "unban", "updates_install", "updates_settings",
              "vulns_autofix", "vulns_fix_host", "vulns_redeploy", "vulns_run", "watchdog_diff"}
STREAMS = {"events", "container_logs", "deployment_logs"}
EXAMPLES = {"procedure": "project.all", "path": "projects", "container": "pg", "action": "approve", "name": "web", "ip": "5.6.7.8"}

OPS = sorted((op["operationId"], method, template) for method, template, _, op in openapi.OPERATIONS)


def test_the_document_has_every_operation():
    assert len(OPS) == 70
    assert {o[0] for o in OPS} >= PUBLIC | OWNER_ONLY | STREAMS
    assert len({(m, t) for _, m, t in OPS}) == 70


# Per-operation path values that reach the handler (an allowed Dokploy/Coolify procedure for that method).
OVERRIDES = {"dokploy": {"procedure": "application.redeploy"}, "dokploy_put": {"procedure": "application.redeploy"}, "coolify": {"path": "applications"}, "coolify_post": {"path": "deploy"}}


def concrete(template, op_id=None):
    out = template
    for k, v in OVERRIDES.get(op_id, {}).items():
        out = out.replace("{" + k + "}", v)
    for k, v in EXAMPLES.items():
        out = out.replace("{" + k + "}", v)
    return out


class AnyStatus:
    """A documented `default` response: any status is documented (the upstream panel's own answer)."""

    def __contains__(self, status):
        return True


def documented(op_id):
    responses = openapi.by_id(op_id)[2]["responses"]
    if "default" in responses:
        return AnyStatus()
    return {int(s) for s in responses}


def request(agent, method, target, who):
    if method == "GET":
        if any(target.startswith(p) for p in ("/events", "/logs/")) and not target.startswith("/events/history"):
            head, _, _ = agent.stream(target, who=who, timeout=1)
            return head
        return agent.get(target, who=who)
    return agent.call(method, target, who, body={})


@pytest.mark.parametrize("op_id,method,template", OPS, ids=[o[0] for o in OPS])
def test_operation_access(agent, op_id, method, template):
    target = concrete(template, op_id)
    agent.web.dokploy("application.redeploy", body={"ok": True})
    agent.web.dokploy("project.all", body=[])
    if op_id in PUBLIC:
        r = agent.public(method, target, {} if method != "GET" else None)
        assert r.status not in (401, 403) or op_id in ("notify", "pair_claim"), r
        assert r.status in documented(op_id), r
        return
    r = agent.raw(method, target, b"{}" if method != "GET" else b"")
    assert (r.status, r.json) == (401, {"error": "missing signature"}), r
    member = request(agent, method, target, "member")
    if op_id in OWNER_ONLY:
        assert (member.status, member.json) == (403, {"error": "Only the owner phone can do this"}), member
    else:
        assert member.status not in (401, 403), member
    owner = request(agent, method, target, "owner")
    assert owner.status not in (401, 403), owner
    assert owner.status in documented(op_id), owner


def test_operation_ids_are_the_contract_handler_names():
    # The generated clients and the PWA call these names; renaming one is a breaking change.
    names = {o[0] for o in OPS}
    assert names == {
        "audit", "capabilities", "certs", "containers", "container_history", "coolify", "coolify_post", "db_info", "db_query",
        "devices", "device_action", "disk_clean", "disk_preview", "dns", "dokploy_get", "dokploy", "dokploy_put", "env_diff", "env_history",
        "events", "events_history", "geo", "geo_block", "lowtrust", "health", "host", "incidents", "logins", "container_logs",
        "deployment_logs", "logwatch", "logwatch_settings", "mail", "mail_activity", "notes", "notes_set", "notify", "pair_claim",
        "pair_request", "pair_status", "probes", "reboot_cancel", "reboot_schedule", "schedules", "secret_findings", "security",
        "live", "security_log", "shield", "allow", "ban", "ip_detail", "originlock", "panic_get", "panic_post", "unban", "stats",
        "updates", "updates_install", "updates_settings", "uptime", "vulns", "vulns_autofix", "vulns_fix_host", "vulns_redeploy",
        "vulns_run", "watchdog", "watchdog_diff", "web", "web_host"}


def test_query_parameters_are_declared_in_query():
    # GET /events/history?limit, /watchdog/diff?path&a&b and /db/{container}?database are query strings in the Python.
    wrong = []
    for method, template, _, op in openapi.OPERATIONS:
        for p in op.get("parameters", []):
            if p["in"] == "path" and "{" + p["name"] + "}" not in template:
                wrong.append(f"{method} {template}: {p['name']} is declared in path")
    assert not [w for w in wrong if w not in PARAM_GAPS], wrong
