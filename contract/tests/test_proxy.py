"""Proxy crate: /dokploy/{procedure}, /coolify/{path}, /env/history, /env/diff, /schedules."""
import hashlib
import json
import socket

import pytest

from helmc.agent import DOKPLOY_KEY
from helmc.marks import python_bug

APP = {"applicationId": "a1", "name": "web", "appName": "web-x", "env": "DATABASE_URL=postgres://u:p@db/x", "buildArgs": "NPM_TOKEN=abc",
       "buildSecrets": "S=1", "registry": {"registryId": "r1", "username": "me", "password": "hunter2"}, "autoDeploy": True,
       "databasePassword": "", "mounts": [{"mountId": "m1", "content": "ok", "apiKey": "k"}], "previewEnv": None, "replicas": 1}
DESTINATIONS = [{"destinationId": "d1", "name": "s3", "provider": "aws", "bucket": "b", "accessKey": "AKIA", "secretAccessKey": "shh"}]


@pytest.fixture
def dk(make_agent):
    a = make_agent()
    a.web.dokploy("application.one", body=APP)
    a.web.dokploy("postgres.one", body={"postgresId": "p1", "databasePassword": "pw", "databaseRootPassword": "root"})
    a.web.dokploy("mysql.one", body={"mysqlId": "m1", "databasePassword": "pw"})
    a.web.dokploy("destination.all", body=DESTINATIONS)
    a.web.dokploy("notification.all", body=[{"notificationId": "n1", "telegram": {"botToken": "t"}}])
    a.web.dokploy("project.one", status=404, body={"message": "Project not found"})
    for proc in ("application.redeploy", "application.update", "application.saveEnvironment", "mongo.stop", "compose.deploy"):
        a.web.dokploy(proc, method="POST", body={"ok": True})
    return a.start()


def calls(a, procedure):
    return [r for r in a.web.seen(f"/api/{procedure}")]


# ------------------------------------------------------------------ Dokploy reads

def test_member_never_reads_secrets(dk):
    r = dk.get("/dokploy/application.one?applicationId=a1", who="member")
    assert r.status == 200
    body = r.json
    for key in ("env", "buildArgs", "buildSecrets"):
        assert body[key] == "", key
    assert body["registry"] == {"registryId": "r1", "username": "me", "password": ""}
    assert body["mounts"][0] == {"mountId": "m1", "content": "ok", "apiKey": ""}
    assert (body["name"], body["appName"], body["autoDeploy"], body["replicas"], body["previewEnv"]) == ("web", "web-x", True, 1, None)
    assert b"hunter2" not in r.body
    req = calls(dk, "application.one")[-1]
    assert req["query"] == "applicationId=a1" and req["headers"]["x-api-key"] == DOKPLOY_KEY and req["method"] == "GET"


def test_owner_reads_everything_and_caches_per_role(dk):
    dk.get("/dokploy/application.one?applicationId=a1", who="member")
    r = dk.get("/dokploy/application.one?applicationId=a1")
    assert r.json["env"] == APP["env"] and r.json["registry"]["password"] == "hunter2"
    assert dk.get("/dokploy/application.one?applicationId=a1", who="member").json["env"] == ""
    assert len(calls(dk, "application.one")) == 1  # cached 8 s under proxy:<procedure>:<query>


def test_owner_reply_is_the_raw_dokploy_bytes(dk):
    r = dk.get("/dokploy/application.one?applicationId=a1")
    assert r.body == json.dumps(APP).encode()


def test_database_passwords(dk):
    member = dk.get("/dokploy/postgres.one?postgresId=p1", who="member").json
    assert (member["databasePassword"], member["databaseRootPassword"]) == ("", "")
    assert dk.get("/dokploy/postgres.one?postgresId=p1").json["databasePassword"] == "pw"
    assert dk.get("/dokploy/mysql.one?mysqlId=m1", who="member").json["databasePassword"] == ""


def test_storage_keys_are_never_sent(dk):
    for who in ("owner", "member"):
        r = dk.get("/dokploy/destination.all", who=who)
        assert r.json == [{"destinationId": "d1", "name": "s3", "provider": "aws", "bucket": "b", "accessKey": "", "secretAccessKey": ""}]


def test_notification_settings_are_owner_only(dk):
    r = dk.get("/dokploy/notification.all", who="member")
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})
    assert dk.get("/dokploy/notification.all").json[0]["telegram"]["botToken"] == "t"


def test_errors_pass_through_and_are_not_cached(dk):
    r = dk.get("/dokploy/project.one?projectId=x")
    assert (r.status, r.json) == (404, {"message": "Project not found"})
    dk.get("/dokploy/project.one?projectId=x")
    assert len(calls(dk, "project.one")) == 2


def test_raw_errors_are_not_translated(dk):
    r = dk.get("/dokploy/project.one?projectId=x", headers={"Accept-Language": "fr"})
    assert r.json == {"message": "Project not found"}


@pytest.mark.parametrize("method,procedure", [("GET", "user.all"), ("POST", "server.remove"), ("GET", "application.redeploy"),
                                              ("POST", "application.one"), ("GET", ""), ("GET", "application.one/x")])
def test_unknown_procedures_are_refused(dk, method, procedure):
    r = dk.call(method, f"/dokploy/{procedure}", body={} if method == "POST" else None)
    assert (r.status, r.json) == (403, {"error": "This Dokploy action is not allowed from the app"})
    assert dk.web.seen("/api/user") == [] and calls(dk, "server.remove") == []


@pytest.mark.parametrize("procedure,body", [("application.delete", {"applicationId": "a1"}),
                                            ("compose.delete", {"composeId": "c1", "deleteVolumes": False}),
                                            ("postgres.remove", {"postgresId": "p1"}), ("project.remove", {"projectId": "pr1"})])
def test_deletes_are_the_owners_call(dk, procedure, body):
    dk.web.dokploy(procedure, method="POST", body={"ok": True})
    r = dk.post(f"/dokploy/{procedure}", body, who="member")
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})
    assert calls(dk, procedure) == []
    r = dk.post(f"/dokploy/{procedure}", body)
    assert r.status == 200 and len(calls(dk, procedure)) == 1
    r = dk.post(f"/dokploy/{procedure}", {**body, "env": "X=1"})
    assert (r.status, r.json) == (403, {"error": "These fields cannot be changed from the app: env"})


def test_bare_prefix(dk):
    r = dk.get("/dokploy/")
    assert (r.status, r.json) == (403, {"error": "This Dokploy action is not allowed from the app"})


def test_project_all_adds_app_names(make_agent):
    a = make_agent()
    a.web.dokploy("project.all", body=[{"projectId": "p", "name": "Shop", "environments": [
        {"applications": [{"applicationId": "a1", "name": "web"}, {"applicationId": "a2", "name": "named", "appName": "kept"}],
         "compose": [{"composeId": "c1", "name": "stack"}], "postgres": [{"postgresId": "p9"}]}]}])
    a.web.dokploy("application.one", body={"applicationId": "a1", "appName": "web-x"})
    a.web.dokploy("compose.one", status=500, body={"message": "down"})
    a.web.dokploy("postgres.one", body={"appName": "pg-x"})
    a.start()
    r = a.get("/dokploy/project.all", who="member")
    env = r.json[0]["environments"][0]
    assert [s["appName"] for s in env["applications"]] == ["web-x", "kept"]
    assert env["compose"][0]["appName"] is None
    assert env["postgres"][0]["appName"] == "pg-x"


def test_get_containers_adds_app_names(make_agent):
    from helmc.fakes import container
    a = make_agent()
    a.tools.docker(containers=[container("web.1.x", labels={"com.docker.swarm.service.name": "web-x"}),
                               container("db", labels={"com.docker.compose.project": "stack"})])
    a.web.dokploy("docker.getContainers", body=[{"name": "web.1.x"}, {"name": "db"}, {"name": "gone"}])
    a.start()
    r = a.get("/dokploy/docker.getContainers")
    assert r.json == [{"name": "web.1.x", "appName": "web-x"}, {"name": "db", "appName": "stack"}, {"name": "gone", "appName": None}]


# ------------------------------------------------------------------ Dokploy writes

def test_post_goes_through_once_and_is_audited(dk):
    r = dk.post("/dokploy/application.redeploy", {"applicationId": "a1", "title": "x"}, who="member")
    assert (r.status, r.json) == (200, {"ok": True})
    req = calls(dk, "application.redeploy")
    assert len(req) == 1 and req[0]["method"] == "POST" and json.loads(req[0]["body"]) == {"applicationId": "a1", "title": "x"}
    assert dk.audit_rows("dokploy.application.redeploy")[-1]["detail"] == "applicationId=a1"


def test_post_drops_the_read_cache(dk):
    dk.get("/dokploy/application.one?applicationId=a1")
    dk.post("/dokploy/application.redeploy", {"applicationId": "a1"})
    dk.get("/dokploy/application.one?applicationId=a1")
    assert len(calls(dk, "application.one")) == 2


def test_audit_keeps_ids_not_values(dk):
    dk.post("/dokploy/application.saveEnvironment", {"applicationId": "a1", "env": "SECRET=topsecret", "buildArgs": "X", "zId": {"x": 1}, "nId": 7})
    row = dk.audit_rows("dokploy.application.saveEnvironment")[-1]
    assert row["detail"] == "applicationId=a1 nId=7"
    assert "topsecret" not in json.dumps(dk.audit_rows())


def test_field_allowlist(dk):
    r = dk.post("/dokploy/application.update", {"applicationId": "a1", "branch": "main", "env": "X=1", "buildArgs": "y"})
    assert (r.status, r.json) == (403, {"error": "These fields cannot be changed from the app: buildArgs, env"})
    assert calls(dk, "application.update") == []
    r = dk.post("/dokploy/application.update", {"applicationId": "a1", "branch": "main", "replicas": 2})
    assert r.status == 200


@pytest.mark.parametrize("body,error", [([1, 2], "Send a JSON object"), (b"{nope", "Invalid JSON body: key must be a string at line 1 column 2")])
def test_post_body_must_be_an_object(dk, body, error):
    r = dk.post("/dokploy/application.redeploy", body)
    assert (r.status, r.json) == (400, {"error": error})
    assert calls(dk, "application.redeploy") == []


def test_owner_only_procedures(dk):
    r = dk.post("/dokploy/mongo.saveEnvironment", {"mongoId": "x", "env": "A=1"}, who="member")
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})
    assert dk.post("/dokploy/mongo.stop", {"mongoId": "x"}, who="member").status == 200


@python_bug("PUT /dokploy/<procedure> skipped the field allowlist and the audit row (CONTRACT.md 16)")
def test_put_is_checked_like_post(dk):
    r = dk.put("/dokploy/application.update", {"applicationId": "a1", "env": "X=1"}, validate=False)
    assert (r.status, r.json) == (403, {"error": "These fields cannot be changed from the app: env"})


def test_dokploy_not_configured(make_agent):
    a = make_agent(env={"HELM_DOKPLOY_KEY": None})
    a.start()
    r = a.get("/dokploy/project.all")
    assert (r.status, r.json) == (503, {"error": "Dokploy is not configured"})
    r = a.post("/dokploy/application.redeploy", {"applicationId": "a1"})
    assert (r.status, r.json) == (503, {"error": "Dokploy is not configured"})


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_dokploy_unreachable(make_agent):
    a = make_agent(env={"HELM_DOKPLOY_BASE": f"http://127.0.0.1:{closed_port()}/api/"})
    a.start()
    r = a.get("/dokploy/project.all")
    assert (r.status, r.json) == (503, {"error": "Dokploy is not reachable"})
    # A refused connection never reached Dokploy: a POST reports it the same way (nothing can have run).
    r = a.post("/dokploy/application.redeploy", {"applicationId": "a1"})
    assert (r.status, r.json) == (503, {"error": "Dokploy is not reachable"})


# ------------------------------------------------------------------ Coolify

@pytest.fixture
def cf(make_agent):
    a = make_agent(env={"HELM_COOLIFY_TOKEN": "tok"})
    a.web.coolify("applications", body=[{"uuid": "u1", "name": "web", "environment_variables": "x", "manual_webhook_secret": "s"}])
    a.web.coolify("deploy", body={"deployments": [{"deployment_uuid": "d1"}]})
    a.web.coolify("applications/u1/restart", body={"message": "ok"})
    return a.start()


def test_coolify_read_is_redacted_for_members(cf):
    r = cf.get("/coolify/applications", who="member")
    assert r.status == 200
    assert r.json == [{"uuid": "u1", "name": "web", "environment_variables": "x", "manual_webhook_secret": ""}]
    assert cf.get("/coolify/applications").json[0]["manual_webhook_secret"] == "s"
    req = cf.web.seen("/coolify/api/v1/applications")
    assert len(req) == 1 and req[0]["headers"]["authorization"] == "Bearer tok"  # one cached read, redacted per phone


@pytest.mark.parametrize("method,path", [("GET", "deploy?uuid=u1&force=false"), ("POST", "applications/u1/restart"), ("GET", "applications/u1/restart")])
def test_coolify_actions_are_audited(cf, method, path):
    r = cf.call(method, f"/coolify/{path}", who="member", body={"x": 1} if method == "POST" else None)
    assert r.status == 200
    sub, _, query = path.partition("?")
    row = cf.audit_rows(f"coolify.{sub}")[-1]
    assert row["detail"] == query and row["device"] == "Member phone"


@pytest.mark.parametrize("method,path", [("POST", "applications"), ("GET", "projects/p1/envs"), ("GET", "applications/u1/envs"),
                                         ("GET", "teams"), ("GET", ""), ("POST", "deploy/x")])
def test_coolify_refused(cf, method, path):
    r = cf.call(method, f"/coolify/{path}", body={} if method == "POST" else None)
    assert (r.status, r.json) == (403, {"error": "This Coolify action is not allowed from the app"})


def test_coolify_not_configured(agent):
    r = agent.get("/coolify/applications")
    assert (r.status, r.json) == (503, {"error": "Coolify is not configured"})


def test_coolify_unreachable(make_agent):
    a = make_agent(env={"HELM_COOLIFY_TOKEN": "tok", "HELM_COOLIFY_BASE": f"http://127.0.0.1:{closed_port()}/api/v1/"})
    a.start()
    r = a.get("/coolify/servers")
    assert (r.status, r.json) == (503, {"error": "Coolify is not reachable"})


# ------------------------------------------------------------------ env history and diff

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


V1 = "A=1\nSECRET=topsecret1\n# comment\n"
V2 = "A=2\nSECRET=topsecret1\nNEW=x\n"


@pytest.fixture
def envs(make_agent):
    a = make_agent()
    for at, text in ((100, V1), (200, V2)):
        a.sql("INSERT INTO env_versions VALUES(?,?,?,?,?)", "a1", "application", at, sha(text), text)
    return a.start()


def test_env_history(envs):
    r = envs.get("/env/history?kind=application&id=a1")
    assert r.json == [{"at": 200, "sha": sha(V2)[:12], "prevSha": sha(V1)[:12], "changedKeys": ["A", "NEW"]}]
    assert envs.get("/env/history?kind=compose&id=a1").json == []
    assert envs.get("/env/history?kind=application&id=a1", who="member").status == 403


def test_env_diff_masked(envs):
    r = envs.get(f"/env/diff?kind=application&id=a1&a={sha(V1)[:8]}&b={sha(V2)}")
    assert r.json == [{"key": "A", "type": "changed", "old": "••••", "new": "••••"},
                      {"key": "NEW", "type": "added", "old": None, "new": "••••"},
                      {"key": "SECRET", "type": "same", "old": "••••t1", "new": "••••t1"}]
    assert envs.audit_rows("env_reveal") == []


def test_env_diff_revealed_is_audited(envs):
    r = envs.get(f"/env/diff?kind=application&id=a1&a={sha(V2)[:6]}&b={sha(V1)[:6]}&reveal=1")
    assert {d["key"]: (d["type"], d["old"], d["new"]) for d in r.json} == {
        "A": ("changed", "2", "1"), "NEW": ("removed", "x", None), "SECRET": ("same", "topsecret1", "topsecret1")}
    assert envs.audit_rows("env_reveal")[-1]["detail"] == "application:a1"


@pytest.mark.parametrize("q,error", [
    ("kind=service&id=a1&a=abcdef&b=abcdef", "Unknown service kind"),
    ("kind=application&id=a%20b&a=abcdef&b=abcdef", "Bad service id"),
    ("kind=application&id=&a=abcdef&b=abcdef", "Bad service id"),
    ("kind=application&id=a1&a=abc&b=abcdef", "Bad version"),
    ("kind=application&id=a1&a=ABCDEF&b=abcdef", "Bad version"),
    ("kind=application&id=a1&a=abcdef&b=abcdef", "Unknown version"),
])
def test_env_diff_errors(envs, q, error):
    r = envs.get(f"/env/diff?{q}")
    assert (r.status, r.json) == (400, {"error": error})


@pytest.mark.parametrize("q,error", [("kind=x&id=a", "Unknown service kind"), ("kind=compose&id=" + "a" * 129, "Bad service id")])
def test_env_history_errors(envs, q, error):
    r = envs.get(f"/env/history?{q}")
    assert (r.status, r.json) == (400, {"error": error})


# ------------------------------------------------------------------ schedules

def test_schedules(make_agent):
    a = make_agent()
    a.web.dokploy("project.all", body=[{"name": "Shop", "environments": [
        {"applications": [{"applicationId": "a1", "name": "web", "appName": "web-x"}, {"name": "no id"}],
         "compose": [{"composeId": "c1", "name": "stack", "appName": "st"}]}]}])

    def schedules(req):
        if "a1" in req["query"]:
            return 200, [{"scheduleId": "s1", "name": "backup", "cronExpression": "0 3 * * *"}]
        return 500, {"message": "boom"}

    a.web.route("/api/schedule.list", schedules)
    a.start()
    r = a.get("/schedules", who="member")
    assert r.json == [{"scheduleId": "s1", "name": "backup", "cronExpression": "0 3 * * *", "serviceKind": "application", "serviceId": "a1",
                       "serviceName": "web", "projectName": "Shop"}]
    queries = sorted(q["query"] for q in a.web.seen("/api/schedule.list"))
    assert queries == ["id=a1&scheduleType=application", "id=c1&scheduleType=compose"]


def test_schedules_without_dokploy(agent):
    assert agent.get("/schedules").json == []
