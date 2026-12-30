# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""The whole path in Governor: a member or a schedule runs the workload, the
agent's proposals land with the project, its PMC approves, Governor posts. The model is scripted; GitHub is two stubs (the agent's reads, and
Governor's writes), so this also shows the two tokens never cross.
"""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import test_magpie_skill as T  # noqa: E402  (sets up the environment and the stubs)
from test_magpie_skill import db, gh  # noqa: E402,F401  (fixtures)

try:
    from services import github_writer as gw
    import services.proposal_service  # noqa: F401
except ImportError:
    pytest.skip("Governor without proposals", allow_module_level=True)

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app_factory import create_app  # noqa: E402
from config import settings  # noqa: E402
from dependencies import get_db  # noqa: E402
from routes import get_current_user  # noqa: E402
from services import run_registry as rr  # noqa: E402

READ, WRITE = "read-only-token", "github_pat_" + "W" * 40
PMC = {"uid": "asf:pat", "workspaces": [{"workspaceId": "project:demo", "role": "admin"}]}
MEMBER = {"uid": "asf:dana", "workspaces": [{"workspaceId": "project:demo", "role": "member"}]}
ADMIN = {"uid": "asf:root", "is_site_admin": True, "workspaces": []}


class Writes:
    """GitHub as Governor's writer sees it."""
    def __init__(self, reads):
        self.calls, self.reads = [], reads

    def __call__(self, r):
        assert r.headers["authorization"] == f"Bearer {WRITE}" and r.url.host == "api.github.com"
        body = json.loads(r.content) if r.content else None
        if r.method != "GET":
            self.calls.append((r.method, r.url.path, body))
        if "/labels/" in r.url.path and r.method == "GET":
            return httpx.Response(200, json={})
        n = int(r.url.path.split("/")[5])
        item = self.reads.issues[n]
        return httpx.Response(201 if r.method == "POST" else 200, json={**item, "labels": [], "html_url": item["html_url"]})


@pytest.fixture
def site(gh, db, monkeypatch):
    who = {"user": ADMIN}
    saved = db.dbs.setdefault("agents", {})
    saved["a1"] = T.AGENT.model_dump(by_alias=True, mode="json") | {"_id": "a1"}
    db.save("deployments", "magpie_skill", {"_id": "magpie_skill", "agentId": "a1"})
    reg = rr.RunRegistry(db=db)
    monkeypatch.setattr(rr, "get_run_registry", lambda: reg)
    monkeypatch.setattr(settings, "AGENT_EXEC_ALLOWED", "site_admins")
    writes, real = Writes(gh), httpx.Client
    monkeypatch.setattr(gw.httpx, "Client", lambda **k: real(transport=httpx.MockTransport(writes), **k))
    try:   # the dropdown's live list, where Governor has that patch
        from services import github_choices
        monkeypatch.setattr(github_choices, "names", lambda spec: T.every_skill())
    except ImportError:
        pass
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: who["user"]
    with TestClient(app) as c:
        body = json.loads((T.ROOT / "workload.json").read_text())
        body["fixedInputs"]["githubToken"] = READ
        body["fixedInputs"]["postingToken:apache/demo"] = WRITE
        body["projects"] = ["demo"]
        r = c.post("/workloads/admin", json={**body, "addTo": ["demo"]})
        assert r.status_code == 201, r.text
        who["user"] = PMC
        saved = c.put(f"/workloads/{r.json()['id']}/posting-token", json={"project": "demo", "repository": "apache/demo", "token": WRITE})
        assert saved.status_code == 200 and WRITE not in saved.text, saved.text
        yield type("Site", (), {"c": c, "db": db, "reg": reg, "wid": r.json()["id"], "who": who, "writes": writes, "gh": gh})


def scripted(monkeypatch, script):
    import litellm
    from litellm import ModelResponse
    import services.llm_service as L
    seen = []

    async def fake(**k):
        seen.append(json.loads(json.dumps(k["messages"], default=str)))
        turn = script[min(len(seen) - 1, len(script) - 1)]
        calls = [{"id": f"c{len(seen)}_{j}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}} for j, (n, a) in enumerate(turn)]
        return ModelResponse(choices=[{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "", "tool_calls": calls}}])
    monkeypatch.setattr(litellm, "acompletion", fake)
    if hasattr(L, "_stream_and_rebuild"):
        async def stream(req):
            return await fake(**req.kwargs)
        monkeypatch.setattr(L, "_stream_and_rebuild", stream)
    return seen


def run(site, **inputs):
    site.who["user"] = MEMBER
    r = site.c.post(f"/workloads/{site.wid}/run", json={"project": "demo", "inputs": {"skill": "issue-triage", "repo": "apache/demo", **inputs}})
    assert r.status_code == 202, r.text
    for _ in range(400):
        rec = site.reg.get(r.json()["runId"])
        if rec and rec.status != "running":
            return rec
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_run_propose_approve_post(site, monkeypatch):
    seen = scripted(monkeypatch, [T.READ7, [T.submit(
        T.GOOD, {"op": "add_labels", "number": 7, "labels": ["needs-info"], "why": "w", "classification": "BUG"})]])
    rec = run(site, request="issue 7")
    assert rec.status == "success" and rec.result["status"] == "ok", rec.error or rec.result
    assert READ not in json.dumps(rec.result) + json.dumps(seen) and WRITE not in json.dumps(seen)
    assert site.writes.calls == []                                   # the run itself posts nothing

    # Whoever started the run reads what it proposed; the PMC decides.
    mine = site.c.get("/proposals", params={"project": "demo", "run": rec.run_id}).json()
    assert len(mine["open"]) == 2 and not mine["canApprove"]
    ids = [p["id"] for p in sorted(mine["open"], key=lambda p: p["op"])]
    assert site.c.post("/proposals/apply", json={"project": "demo", "ids": ids}).status_code == 404

    site.who["user"] = PMC
    out = site.c.get("/proposals", params={"project": "demo"}).json()
    waiting = sorted(out["open"], key=lambda p: p["op"])
    assert [(p["op"], p["source"], p["group"], p["status"]) for p in waiting] == \
        [("add_labels", "issue-triage", "BUG", "pending"), ("comment", "issue-triage", "BUG", "pending")]
    assert waiting[0]["checks"] == ["apache/demo has no label called 'needs-info'."]   # the agent looked
    assert out["canApprove"] and "Thanks @maintainer" not in rec.result["outputText"]   # drafts aren't repeated in the report

    r = site.c.post("/proposals/apply", json={"project": "demo", "ids": ids}).json()["results"]
    assert [x["status"] for x in r] == ["applied", "applied"], r
    assert [(m, p) for m, p, _ in site.writes.calls] == [("POST", "/repos/apache/demo/issues/7/labels"),
                                                          ("POST", "/repos/apache/demo/issues/7/comments")]
    assert site.writes.calls[1][2]["body"].startswith("Thanks @maintainer") and "approved by pat" in site.writes.calls[1][2]["body"]
    assert all(q.method == "GET" and q.headers["authorization"] == f"Bearer {READ}" for q in site.gh.requests)

    # The same run the next night: nothing new, nothing posted twice.
    run(site, request="issue 7")
    site.who["user"] = PMC
    assert site.c.get("/proposals", params={"project": "demo"}).json()["open"] == []
    assert len(site.writes.calls) == 2


def test_a_scheduled_run_leaves_its_proposals_for_the_pmc(site, monkeypatch):
    sched = pytest.importorskip("services.schedule_service")
    from datetime import datetime, timedelta
    from routes import start_deployment_run
    from services.observability_service import get_observability_service
    scripted(monkeypatch, [T.READ7, [T.submit(T.GOOD)]])
    site.who["user"] = PMC
    r = site.c.post(f"/workloads/{site.wid}/schedules", json={"project": "demo", "cadence": {"every": "day", "time": "06:00"},
                                                              "inputs": {"skill": "issue-triage", "repo": "apache/demo"}})
    assert r.status_code == 201, r.text
    doc = site.db.get(sched.SCHEDULES_DB, r.json()["id"])
    slot = datetime.fromisoformat(doc["last_slot"]) + timedelta(days=1)

    async def fire():
        import asyncio
        out = await sched.tick(site.db, get_observability_service(), start_deployment_run, now=slot)
        assert out == ["started"], site.db.get(sched.SCHEDULES_DB, doc.get("id") or r.json()["id"])
        run_id = site.db.get(sched.SCHEDULES_DB, r.json()["id"])["last_run_id"]
        for _ in range(400):
            rec = site.reg.get(run_id)
            if rec and rec.status not in ("running", "queued"):
                return rec
            await asyncio.sleep(0.05)
    rec = site.c.portal.call(fire)
    assert rec and rec.status == "success" and rec.result["status"] == "ok", rec and (rec.error or rec.result)
    out = site.c.get("/proposals", params={"project": "demo"}).json()
    assert [(p["op"], p["number"], p["status"]) for p in out["open"]] == [("comment", 7, "pending")]
    assert site.writes.calls == []


def test_unsupported_skills_and_other_projects_repositories_stop_early(site, monkeypatch):
    seen = scripted(monkeypatch, [[T.submit()]])
    site.who["user"] = MEMBER
    for inputs, code in (({"skill": "security-issue-sync", "repo": "apache/demo"}, 400),   # not offered
                         ({"skill": "issue-triage", "repo": "apache/tomcat"}, 403)):         # not this project's
        assert site.c.post(f"/workloads/{site.wid}/run", json={"project": "demo", "inputs": inputs}).status_code == code
    assert not seen and site.gh.requests == []
