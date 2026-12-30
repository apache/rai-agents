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

"""A stand-in for gofannon and GitHub, for the tests.

Agents run as gofannon runs them: only run() is compiled, in a namespace that
holds nothing but the injected globals, so a module-level helper fails here as
it would there. GitHub is served from real git repositories on disk, through
httpx's mock transport, so diffs, trees and commits are git's own.
"""

import ast
import asyncio
import base64
import json
import os
import pathlib
import re
import subprocess
from urllib.parse import unquote

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
AGENTS = ROOT / "agents"
RealClient = httpx.AsyncClient


def git(d, *a, ok=True):
    r = subprocess.run(["git", "-C", str(d), *a], capture_output=True)
    if ok and r.returncode:
        raise RuntimeError(f"git {a}: {r.stderr.decode()[:300]}")
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def load_env():
    for ln in (AGENTS / "env" / "allowlist_orchestrate.env").read_text().splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            os.environ[k] = v


class Namespace(dict):
    def set(self, k, v):
        assert isinstance(v, str), f"{k}: only strings are stored"
        self[k] = v

    def get(self, k, default=None):
        return dict.get(self, k, default)

    def get_all(self):
        return dict(self)

    def list_keys(self):
        return list(self)

    def delete(self, k):
        self.pop(k, None)


class Store:
    def __init__(self):
        self.ns = {}

    def use_namespace(self, n):
        return self.ns.setdefault(n, Namespace())


class GitHub:
    """repos: {"o/r": {"dir": path, "meta": {...}, "releases": {tag: {...}}, "latest": tag}}"""

    def __init__(self, repos):
        self.repos, self.prs, self.logs = repos, {}, {}
        self.code, self.issues = {}, {}
        self.pushed, self.writes, self.missing = {}, [], []

    def sha(self, r, ref):
        d = self.repos[r]["dir"]
        ref = re.sub(r"^tags/", "refs/tags/", ref)
        out = git(d, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}", ok=False)
        return out.strip() if out else None

    def files(self, r, a, b):
        d, out = self.repos[r]["dir"], []
        base = (git(d, "merge-base", a, b, ok=False) or a).strip()
        for ln in git(d, "diff", "--no-renames", "--numstat", base, b).splitlines():
            add, rem, path = ln.split("\t", 2)
            st = git(d, "diff", "--no-renames", "--name-status", base, b, "--", path)[:1]
            f = {"filename": path, "status": {"A": "added", "D": "removed"}.get(st, "modified"),
                 "changes": 0 if add == "-" else int(add) + int(rem)}
            if add != "-":
                p = git(d, "diff", "--no-renames", base, b, "--", path)
                p = p[p.index("@@"):] if "@@" in p else ""
                if p and len(p) < 300000:
                    f["patch"] = p.rstrip("\n")
            out.append(f)
        return out

    def handle(self, req):
        path, q = unquote(req.url.path), dict(req.url.params)
        acc = req.headers.get("accept", "")
        J = lambda d, s=200: httpx.Response(s, json=d)
        if req.method not in ("GET", "POST") or (req.method == "POST" and path != "/graphql"):
            self.writes.append((req.method, path))
        if path == "/graphql":
            body = json.loads(req.content)
            assert not body["query"].lstrip().startswith("mutation"), "an agent sent a mutation"
            v = body["variables"]
            r = f"{v['owner']}/{v['name']}"
            if "n" in v:
                return J({"data": {"repository": {"pullRequest": self.prs[v["n"]]["node"]}}})
            return J({"data": {"repository": {
                "defaultBranchRef": {"name": "main", "target": {"oid": self.sha(r, "main")}},
                "pullRequests": {"pageInfo": {"hasNextPage": False}, "nodes": [p["node"] for p in self.prs.values()]}}}})
        if path == "/search/code":
            term = re.match(r'"([^"]+)"', q["q"]).group(1).lower()
            items = [{"repository": {"full_name": r}, "path": p} for (r, p), t in self.code.items() if term in t.lower()]
            return J({"total_count": len(items), "incomplete_results": False, "items": items})
        if path == "/search/issues":
            return J({"items": self.issues.get(re.search(r"repo:(\S+)", q["q"]).group(1), [])})
        m = re.match(r"^/repos/([^/]+/[^/]+)(?:/(.*))?$", path)
        r, rest = m.group(1), m.group(2) or ""
        code = {p: t for (rr, p), t in self.code.items() if rr == r}
        if r not in self.repos and not code:
            self.missing.append(path)
            return J({}, 404)
        repo = self.repos.get(r, {})
        if not rest:
            return J({"full_name": r, "default_branch": "main", "archived": False, "license": {"spdx_id": "MIT"},
                      "permissions": {"push": False}, **repo.get("meta", {})})
        if rest.startswith("contents/") and req.method == "PUT":
            self.pushed[(r, rest[9:])] = base64.b64decode(json.loads(req.content)["content"]).decode()
            return J({"content": {"path": rest[9:]}}, 201)
        if code and r not in self.repos:
            t = code.get(rest[9:]) if rest.startswith("contents/") else None
            return httpx.Response(200, text=t) if t is not None else J({}, 404)
        if "dir" not in repo:
            return J({}, 404)
        d = repo["dir"]
        if rest.startswith("contents/"):
            ref = self.sha(r, q.get("ref", "HEAD"))
            p = rest[9:]
            if git(d, "cat-file", "-t", f"{ref}:{p}", ok=False) == "tree\n":
                return J([{"name": n, "path": f"{p}/{n}"} for n in git(d, "ls-tree", "--name-only", f"{ref}:{p}").split()])
            t = git(d, "show", f"{ref}:{p}", ok=False)
            return httpx.Response(200, text=t) if t is not None else J({}, 404)
        if rest.startswith("commits/"):
            s = self.sha(r, rest[8:])
            return J({"sha": s}) if s else J({}, 422)
        if rest.startswith("compare/"):
            a, b = rest[8:].split("...")
            if not self.sha(r, a) or not self.sha(r, b):
                return J({}, 404)
            base = (git(d, "merge-base", a, b, ok=False) or "").strip()
            status = "ahead" if base == a else "behind" if base == b else "diverged"
            return J({"status": status, "files": self.files(r, a, b)[:300]})
        if rest.startswith("git/ref/tags/"):
            t = rest[13:]
            obj = (git(d, "rev-parse", "--verify", "-q", f"refs/tags/{t}", ok=False) or "").strip()
            if not obj:
                return J({}, 404)
            return J({"object": {"sha": obj, "type": git(d, "cat-file", "-t", obj).strip()}})
        if rest.startswith("git/tags/"):
            o = rest[9:]
            body = git(d, "cat-file", "-p", o, ok=False) or ""
            m2 = re.match(r"object (\w+)\ntype (\w+)", body)
            return J({"object": {"sha": m2.group(1), "type": m2.group(2)}}) if m2 else J({}, 404)
        if rest.startswith("git/trees/"):
            s = self.sha(r, rest[10:])
            if not s:
                return J({}, 404)
            rows = []
            for ln in git(d, "ls-tree", "-r", "-l", s).splitlines():
                mm = re.match(r"(\S+) (\w+) (\S+)\s+(\S+)\t(.*)", ln)
                rows.append({"path": mm.group(5), "type": mm.group(2), "mode": mm.group(1), "sha": mm.group(3),
                             "size": int(mm.group(4)) if mm.group(4).isdigit() else 0})
            return J({"tree": rows})
        if rest == "releases/latest":
            t = repo.get("latest")
            return J({"tag_name": t, **repo.get("releases", {}).get(t, {})}) if t else J({}, 404)
        if rest.startswith("releases/tags/"):
            rel = repo.get("releases", {}).get(rest[14:])
            return J({"tag_name": rest[14:], **rel}) if rel is not None else J({}, 404)
        if rest == "tags":
            return J([{"name": t} for t in git(d, "tag").split()])
        m = re.match(r"pulls/(\d+)(/files)?$", rest)
        if m:
            p = self.prs[int(m.group(1))]
            base = git(d, "merge-base", "main", p["sha"]).strip()
            if m.group(2):
                return J(self.files(r, base, p["sha"]))
            if "diff" in acc:
                return httpx.Response(200, text=git(d, "diff", base, p["sha"]))
            return J({"head": {"sha": p.get("moved", p["sha"])}})
        m = re.match(r"actions/jobs/(\d+)/logs$", rest)
        if m and int(m.group(1)) in self.logs:
            return httpx.Response(200, text=self.logs[int(m.group(1))])
        self.missing.append(path)
        return J({}, 404)

    def add_pr(self, n, branch, title="", author="dependabot", checks=None, review="REVIEW_REQUIRED",
               state="BLOCKED", log=None, approved_on=None, repo="apache/infrastructure-actions", **node):
        d = self.repos[repo]["dir"]
        s = git(d, "rev-parse", branch).strip()
        base = git(d, "merge-base", "main", s).strip()
        paths = git(d, "diff", "--name-only", base, s).split()
        checks = {"verify": "SUCCESS", "pytest": "SUCCESS"} if checks is None else checks
        ctx = [{"__typename": "CheckRun", "name": k, "status": "COMPLETED" if v != "IN_PROGRESS" else v,
                "conclusion": v if v != "IN_PROGRESS" else None, "databaseId": n * 10 + i, "detailsUrl": "https://example.test/run"}
               for i, (k, v) in enumerate(checks.items())]
        ctx.append({"__typename": "StatusContext", "context": "approval",
                    "state": "SUCCESS" if review == "APPROVED" else "PENDING", "targetUrl": None})
        reviews = [{"state": "APPROVED", "author": {"login": "maintainer"}, "commit": {"oid": approved_on or s}}] \
            if review == "APPROVED" else []
        self.prs[n] = {"sha": s, "node": {
            "id": f"PR_{n}", "number": n, "title": title, "url": f"https://github.com/{repo}/pull/{n}", "bodyText": "",
            "isDraft": False, "headRefOid": s, "baseRefName": "main", "mergeable": "MERGEABLE", "mergeStateStatus": state,
            "reviewDecision": review, "changedFiles": len(paths), "author": {"login": author},
            "files": {"nodes": [{"path": p} for p in paths]}, "latestOpinionatedReviews": {"nodes": reviews},
            "commits": {"nodes": [{"commit": {"statusCheckRollup": {"contexts": {"pageInfo": {"hasNextPage": False}, "nodes": ctx}}}}]},
            **node}}
        if log and "verify" in checks:
            self.logs[n * 10 + list(checks).index("verify")] = log
        return s


class Runtime:
    """llm(prompt, params) returns the model's text, or raises."""

    def __init__(self, gh, llm):
        self.gh, self.llm, self.store = gh, llm, Store()
        self.prompts, self.calls = [], []
        rt = self

        class Client(RealClient):
            def __init__(self, **kw):
                kw["transport"] = httpx.MockTransport(rt.gh.handle)
                kw.pop("limits", None)
                super().__init__(**kw)
        self.Client = Client

    async def call(self, agent_name, input_dict):
        self.calls.append(agent_name)
        src = (AGENTS / f"{agent_name}.py").read_text()
        tree = ast.parse(src)
        g = {"data_store": self.store, "gofannon_client": self, "call_llm": self._llm, "__name__": "agent"}
        if agent_name == "allowlist_push_github":  # asvs_push_github's code imports httpx at module level
            g["httpx"] = httpx
            g["RemoteMCPClient"] = lambda remote_url: None
        tree.body = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "run"]
        exec(compile(tree, agent_name, "exec"), g)
        return await g["run"](input_dict, {})

    async def _llm(self, provider, model, messages, parameters, timeout, stream=None):
        p = messages[0]["content"]
        self.prompts.append(p)
        out = self.llm(p, parameters)
        return (out if isinstance(out, str) else json.dumps(out)), ""

    def run(self, agent, payload):
        async def fast(_):
            return None
        real, client = asyncio.sleep, httpx.AsyncClient
        asyncio.sleep, httpx.AsyncClient = fast, self.Client
        try:
            return asyncio.run(self.call(agent, payload))
        finally:
            asyncio.sleep, httpx.AsyncClient = real, client

    def ask(self, agent, **payload):
        return json.loads(self.run(agent, {"inputText": json.dumps(payload)})["outputText"])


def clean_llm(prompt, params):
    """A model with nothing to say."""
    if "Return ONLY JSON: {\"concerns\"" in prompt:
        return {"concerns": [], "summary": "Small internal changes."}
    if "Return ONLY JSON: {\"cases\"" in prompt:
        names = re.findall(r'"action": "([^"@]+)@', prompt)
        return {"cases": [{"action": n, "case": "clean", "carried_over": "no"} for n in names],
                "recommendation": "approve", "why": "Nothing stands out.", "check_by_hand": []}
    return {"duplicate_of": None, "title": "Verify the download", "why": "It runs unchecked.", "fix": "Check it.",
            "fix_code": "sha256sum -c tool.sha256"}


def check(name, ok, detail=""):
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    check.fails += not ok


check.fails = 0


def done():
    print("\n" + ("ALL PASS" if not check.fails else f"{check.fails} FAILURE(S)"))
    raise SystemExit(1 if check.fails else 0)
