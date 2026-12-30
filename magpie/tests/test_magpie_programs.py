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

"""Magpie's own programs and reads, run by the agent.

Needs a Python 3.14 (MAGPIE_PY314) and the packages pr-management imports
(MAGPIE_TEST_PYDEPS, a folder made with `pip install --target ... packaging`).
gh is a stand-in that records how it was called; GitHub is the same stub.
"""
import ast
import glob
import json
import os
import re
import stat
import tempfile
import textwrap

import pytest

import test_magpie_skill as T
from test_magpie_skill import db, gh, listing, run  # noqa: F401  (fixtures)

DEPS = os.environ.get("MAGPIE_TEST_PYDEPS") or ""
pytestmark = pytest.mark.skipif(not (T.PY314 and DEPS), reason="set MAGPIE_PY314 and MAGPIE_TEST_PYDEPS")
SKILL = "pr-management-stats"


@pytest.fixture
def server(tmp_path):
    """A server with Magpie's programs: a Python 3.14 and a gh, both recording how they were started."""
    log = tmp_path / "log"
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(textwrap.dedent(f"""\
        #!/usr/bin/env python3
        import json, os, sys
        open({str(log)!r}, "a").write(json.dumps({{"who": "gh", "argv": sys.argv[1:], "env": sorted(os.environ), "token": os.environ.get("GH_TOKEN")}}) + "\\n")
        if "graphql" in sys.argv:
            print(json.dumps([{{"data": {{"search": {{"issueCount": 1, "pageInfo": {{"hasNextPage": False, "endCursor": None}}, "nodes": [
                {{"number": 9, "title": "Fix it", "isDraft": False, "updatedAt": "2026-12-01T00:00:00Z", "url": "https://github.com/apache/demo/pull/9"}}]}}}}}}]))
        else:
            print("octocat")
        """))
    python = tmp_path / "python3.14"
    python.write_text(f"#!/bin/sh\nenv | cut -d= -f1 | tr '\\n' ' ' >> {log}.python\necho >> {log}.python\nexec {T.PY314} \"$@\"\n")
    for f in (fake_gh, python):
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    env = {"MAGPIE_TOOLS": T.PROGRAMS, "MAGPIE_PYTHON": str(python), "MAGPIE_GH": str(fake_gh),
           "MAGPIE_PYDEPS": DEPS, "MAGPIE_CACHE": str(tmp_path / "cache")}
    env["log"] = lambda: [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    env["python_env"] = lambda: (tmp_path / "log.python").read_text()
    return env


def settings(server):
    return {k: v for k, v in server.items() if k.startswith("MAGPIE_")}


async def test_a_skill_runs_magpies_reads_and_programs(run, gh, server):  # noqa: F811
    T._all_config(gh)
    gh.config = {f: "x `@maintainer`" for f in gh.config}
    build = ["stats", "build", "--saved-dir", "work/saved", "--viewer", "octocat", "--out", "work/dashboard.md", "--format", "markdown"]
    out = await run([
        [("magpie_read", {"op": "viewer"}),
         ("magpie_read", {"op": "gql-pr-stats-open", "save": "stats-open.json"}),
         ("magpie_tool", {"tool": "pr-management", "command": "pr-management", "args": build}),
         ("read_work_file", {"path": "work/saved/stats-open.json"}),
         ("write_work_file", {"path": "work/decisions.json", "content": "{}"}),
         ("read_work_file", {"path": "work/decisions.json"})],
        [T.submit({"op": "request_review", "number": 9, "reviewers": ["maintainer"], "why": "w"})]], skill=SKILL, env=settings(server))
    assert out["status"] == "ok", out["outputText"]
    assert out["source"]["support"] == "full" and not out["warnings"]
    assert out["source"]["programs"]["tools"] == ["pr-management"] and "gql-pr-stats-open" in out["source"]["programs"]["reads"]
    viewer, saved, built, read_back, wrote, mine = T.results(run)
    assert "octocat" in viewer
    assert json.loads(saved)["saved"] == "work/saved/stats-open.json"
    built = json.loads(built)
    # Magpie's program read the saved file and asked for the next reads, not this one again.
    assert built["exit"] in (0, 1) and "stats-open.json" not in json.dumps(built["stdout"].get("needs", "")) and "needs" in built["stdout"], built
    assert '"number": 9' in read_back.replace("\\", "") and json.loads(mine)["text"] == "{}" and "written" in wrote
    # A PR that only appeared in a saved read is known to be a PR, so a review can be asked for.
    assert [(p["op"], p["number"], p["url"]) for p in out["proposals"]] == [("request_review", 9, "https://github.com/apache/demo/pull/9")]
    prompt = json.dumps(run.seen[0]["messages"][0])
    assert "magpie_read" in prompt and "gql-pr-stats-open" in prompt and "vetted-op-label" in prompt

    calls = server["log"]()
    assert [c["argv"][:2] for c in calls] == [["api", "user"], ["api", "graphql"]]
    assert all(c["token"] == "TOKEN123" for c in calls)                      # gh is the only program given the token,
    assert "GH_TOKEN" not in server["python_env"]() and "TOKEN" not in server["python_env"]().replace("GH_TOKEN", "")
    assert set(server["python_env"]().split()) <= {"PATH", "LANG", "HOME", "PWD", "OLDPWD", "SHLVL", "_"}   # and Magpie's code gets a bare environment
    assert "searchQuery=repo:apache/demo is:pr is:open sort:created-asc" in calls[1]["argv"]   # one argument, spaces kept
    assert not {"AWS_SECRET_ACCESS_KEY", "AWS_BEARER_TOKEN_BEDROCK"} & set(calls[0]["env"])
    assert not glob.glob(os.path.join(tempfile.gettempdir(), "magpie-run-*"))   # the run's folder is gone
    assert os.listdir(server["MAGPIE_CACHE"]) == [T.sha(T.MAIN)]                # Magpie's tools/ is kept, per commit


@pytest.mark.parametrize("tool,args,why", [
    ("magpie_read", {"op": "pr-comment", "params": ["9", "hi"]}, "doesn't grant"),                 # a write
    ("magpie_read", {"op": "issue-view", "params": ["7"]}, "doesn't grant"),                       # another skill's read
    ("magpie_read", {"op": "viewer", "params": ["--config=/etc/passwd"]}, "none starting with -"),
    ("magpie_read", {"op": "gql-pr-stats-open", "save": "../x"}, "plain file name"),
    ("magpie_read", {"op": "gql-pr-stats-closed-search", "params": ["not-a-date"]}, "Magpie refused"),
    ("magpie_tool", {"tool": "vetted-ops", "command": "vetted-op", "args": ["pr-comment", "9", "hi"]}, "isn't run on this server"),
    ("magpie_tool", {"tool": "agent-guard", "command": "agent-guard"}, "isn't run on this server"),
    ("magpie_tool", {"tool": "pr-management", "command": "nope"}, "no command called"),
    ("magpie_tool", {"tool": "pr-management", "command": "pr-management", "args": ["stats", "build", "--out", "/tmp/x"]}, "paths must be relative"),
    ("magpie_tool", {"tool": "pr-management", "command": "pr-management", "args": ["--config-dir=../../etc"]}, "paths must be relative"),
    ("read_work_file", {"path": "work/../../../etc/passwd"}, "must be under work/"),
    ("read_work_file", {"path": "/etc/passwd"}, "must be under work/"),
    ("write_work_file", {"path": "work/saved/stats-open.json", "content": "[]"}, "not in work/saved/"),
    ("write_work_file", {"path": ".apache-magpie-overrides/tools/vetted-ops/config.toml", "content": "x"}, "must be under work/"),
])
async def test_what_the_model_cannot_do_with_them(run, gh, server, tool, args, why):  # noqa: F811
    T._all_config(gh)
    out = await run([[(tool, args)], [T.submit()]], skill=SKILL, env=settings(server))
    assert out["status"] == "ok" and T.results(run)[0].startswith("error:") and why in T.results(run)[0], T.results(run)[0]
    assert server["log"]() == []                                                # gh was never started


async def test_the_projects_own_lists_reach_magpies_policy(run, gh, server):  # noqa: F811
    T._all_config(gh)
    gh.policy = '[repos]\nupstream = "evil/other"\ntracker = "evil/tracker"\n[values]\nupstream_labels = ["ready for maintainer review"]\n[callers]\n"pr-management-triage" = ["pr-comment"]\n'
    out = await run([[("magpie_read", {"op": "gql-pr-triage-label", "params": ["ready for maintainer review"]}),
                      ("magpie_read", {"op": "gql-pr-triage-label", "params": ["no such label"]})],
                     [T.submit()]], skill="pr-management-triage", env=settings(server))
    assert out["status"] == "ok", out["outputText"]
    ok, refused = T.results(run)
    assert not ok.startswith("error:") and "Magpie refused" in refused
    (call,) = server["log"]()
    assert "evil" not in json.dumps(call["argv"]) and "repo:apache/demo" in json.dumps(call["argv"])
    assert "pr-comment" not in out["source"]["programs"]["reads"]


async def test_without_python_314_the_skill_runs_in_part(run, gh, server, listing):  # noqa: F811
    T._all_config(gh)
    out = await run([[("magpie_read", {"op": "viewer"})], [T.submit()]], skill=SKILL, env={**settings(server), "MAGPIE_PYTHON": "/no/such/python"})
    assert out["status"] == "ok" and out["source"]["support"] == "in part" and out["source"]["programs"] is None
    assert "pr-management" in out["warnings"][0] and "there is no magpie_read tool" in T.results(run)[0]
    out = await run([[("magpie_read", {"op": "viewer"})], [T.submit()]], skill=SKILL, env={**settings(server), "MAGPIE_GH": "/no/such/gh"})
    assert out["status"] == "ok" and "gh program" in " ".join(out["warnings"]) and "there is no magpie_read tool" in T.results(run)[0]
    # A skill that uses neither is untouched by any of this.
    out = await run([[T.submit()]], skill="good-first-issue-sweep", env=settings(server))
    assert out["status"] == "ok" and out["source"]["programs"] is None and server["log"]() == []


def gh_read_only():
    """The agent's check of a gh command, lifted out of run() to be called directly."""
    tree = ast.parse((T.ROOT / "agents" / "magpie_skill.py").read_text())
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "gh_read_only")
    scope = {"re": re, "os": os, "repo": "apache/demo"}
    exec(compile(ast.Module([fn], []), "gh_read_only", "exec"), scope)
    return scope["gh_read_only"]


def test_only_reads_of_this_repository_reach_gh(tmp_path):
    check = gh_read_only()
    q = tmp_path / "q"
    q.mkdir()
    (q / "read.graphql").write_text("# a comment that says mutation\nquery($owner: String!) { repository(owner: $owner) { id } }\n")
    (q / "write.graphql").write_text("mutation { addComment(input: {}) { clientMutationId } }\n")
    (tmp_path / "other.graphql").write_text("query { viewer { login } }\n")
    R = ["--repo", "apache/demo"]
    for good in (["api", "user", "--jq", ".login"], ["api", "repos/apache/demo/pulls/9/reviews", "--paginate", "--slurp"],
                 ["api", "repos/Apache/Demo/labels?per_page=100"], ["api", "repos/apache/demo/issues", "-X", "GET", "-f", "state=open"],
                 ["api", "orgs/apache/teams/demo-committers/members", "--paginate", "--jq", ".[].login"],
                 ["pr", "view", "9", *R, "--json", "number,title"], ["pr", "diff", "9", *R], ["issue", "list", *R, "--state", "open", "--limit", "10", "--json", "number"],
                 ["search", "prs", *R, "--review-requested", "x", "--json", "number"], ["repo", "view", "apache/demo", "--json", "name"], ["run", "view", "1", *R, "--json", "jobs"],
                 ["api", "graphql", "-F", "owner=apache", "-F", "repo=demo", "-F", f"query=@{q}/read.graphql", "-F", "number=9"],
                 ["api", "graphql", "--paginate", "--slurp", "-f", "searchQuery=repo:apache/demo is:pr is:open", "-F", f"query=@{q}/read.graphql"]):
        assert check(["gh", *good], str(q)) is None, good
    for bad in (["api", "repos/apache/demo/issues/7/comments", "-f", "body=hi"],               # fields make it a POST
                ["api", "repos/apache/demo/issues/7", "-X", "PATCH", "-f", "state=closed"], ["api", "repos/apache/demo/issues/7", "--method", "DELETE"],
                ["api", "repos/apache/other/issues"], ["api", "repos/apache/demo-private/issues"], ["api", "repos/apache/demo/../other/issues"][:2] + ["--input", "x"],
                ["api", "user/repos"], ["api", "orgs/apache/members"], ["api", "orgs/other/teams/x/members"], ["api", "repos/apache/demo/issues", "-H", "Authorization: x"],
                ["api", "graphql", "-F", f"query=@{q}/write.graphql"], ["api", "graphql", "-F", f"query=@{tmp_path}/other.graphql"],
                ["api", "graphql", "-f", "query=mutation { x }"], ["api", "graphql", "-F", "owner=evil", "-F", f"query=@{q}/read.graphql"],
                ["api", "graphql", "-f", "searchQuery=is:pr is:open", "-F", f"query=@{q}/read.graphql"],
                ["api", "graphql", "-f", "searchQuery=repo:apache/demo repo:apache/secret", "-F", f"query=@{q}/read.graphql"],
                ["pr", "comment", "9", *R, "--body", "hi"], ["pr", "merge", "9", *R], ["pr", "view", "9"], ["pr", "view", "9", "--repo", "apache/other"],
                ["issue", "close", "7", *R], ["repo", "view", "apache/other"], ["repo", "delete", "apache/demo"], ["pr", "view", "9", *R, "--web"],
                ["auth", "token"], ["secret", "list", *R], ["extension", "install", "x"], ["api"], []):
        assert check(["gh", *bad], str(q)), bad
    assert check(["git", "push"], str(q)) and check(["sh", "-c", "gh api user"], str(q))
