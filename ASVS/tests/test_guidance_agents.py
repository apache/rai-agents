#!/usr/bin/env python3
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

"""asvs_guidance_digest and asvs_guidance_propose (scans that remember).

The digest: code, not the model, keeps every rule to the records it cites
and the paths they name, lists a single "the finding is wrong" record as a
known false positive rather than a pattern, and writes a new version only
when the rules changed. The propose agent: one proposal per legacy file or
pasted text, its source named, nothing proposed twice.
"""

import asyncio
import json
import os
import pathlib

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
REPO = "example/release-app"


class NS:
    def __init__(self, d):
        self.d = d

    def list_keys(self):
        return list(self.d)

    def get(self, k):
        return self.d.get(k)


class Store:
    def __init__(self, spaces):
        self.spaces = spaces

    def use_namespace(self, n):
        return self.spaces.setdefault(n, NS({}))


class FakeMemory:
    enabled = True
    can_write = True

    def __init__(self, guidance=None, decided=(), have=()):
        self.g = guidance or {"entries": [], "digest": None}
        self.decided = list(decided)
        self.have = list(have)
        self.written = []

    async def guidance(self, repo, scanner=None, min_trust="human"):
        return self.g

    async def search(self, query=None, domain=None, origins=None, disposition=None, **kw):
        if disposition:
            return self.decided
        return [h for h in self.have if not origins or h.get("origin") in origins]

    async def get(self, eid):
        return next(({"body": w["body"]} for w in self.written if w["id"] == eid), None)

    async def write(self, summary, body, origin=None, source=None, **kw):
        eid = f"mem-tooling-w{len(self.written)}"
        self.written.append({"id": eid, "summary": summary, "body": body, "origin": origin,
                             "source": source})
        self.have.append({"id": eid, "summary": summary, "origin": origin, "trust_tier": "raw",
                          "source": source})
        return eid


def agent(name, g):
    exec(compile((AGENTS / name).read_text(), name, "exec"), g)
    return g["run"]


def env():
    for k, v in {"ASVS_MEDIUM_PROVIDER": "x", "ASVS_MEDIUM_MODEL": "m", "ASVS_MEDIUM_MAX_TOKENS": "100",
                 "ASVS_MEDIUM_REASONING": "none", "ASVS_MEDIUM_TEMPERATURE": "none",
                 "ASVS_MEDIUM_TIMEOUT": "10", "ASVS_MEDIUM_CONCURRENCY": "1",
                 "ASVS_DIGEST_MAX_TOKENS": "100", "ASVS_DIGEST_TIMEOUT": "10"}.items():
        os.environ[k] = v


DECIDED = [
    {"id": "mem-f1", "disposition": "fp_context", "title": "OIDC nonce", "why": "weblib's own",
     "evidence": {"finding": {"file": "src/weblib/generics.py"}}},
    {"id": "mem-f2", "disposition": "fp_context", "title": "state cookie", "why": "weblib's own",
     "evidence": {"finding": {"file": "src/weblib/session.py"}}},
    {"id": "mem-f3", "disposition": "fp_wrong", "title": "print() in LDAP", "why": "it logs nothing",
     "evidence": {"finding": {"file": "app/ldap.py"}}},
]

RULES = {"rules": [
    {"section": "context", "rule": "Code under src/weblib/ is audited in its own scans.",
     "why": "It is example/weblib.", "paths": ["src/weblib/", "app/"],
     "cites": ["mem-f1", "mem-f2"]},
    {"section": "patterns", "rule": "LDAP code does not print secrets.", "paths": ["app/ldap.py"],
     "cites": ["mem-f3"]},
    {"section": "design", "rule": "Invented rule.", "cites": ["mem-nothere"]},
]}


def digest(mem, rules=RULES):
    env()

    async def call_llm(**kw):
        return json.dumps(rules), None

    run = agent("asvs_guidance_digest.py", {"memory": mem, "call_llm": call_llm, "data_store": Store({})})
    return json.loads(asyncio.run(run({"inputText": json.dumps({"repo": REPO})}, {}))["outputText"])


def main():
    fails = []
    mem = FakeMemory(decided=DECIDED)
    out = digest(mem)
    if out.get("error"):
        raise SystemExit(f"FAIL: {out['error']}")
    body = mem.written[0]["body"] if mem.written else ""
    if out.get("rules") != 1 or out.get("known_false_positives") != 1 or out.get("dropped") != 1:
        fails.append(f"counts: {out}")
    if "Paths: src/weblib/." not in body or "app/" in body.split("Known false positives")[0].split("Paths:")[1]:
        fails.append(f"a rule kept a path its records don't name:\n{body}")
    if "Invented rule" in body:
        fails.append("a rule citing nothing given was kept")
    if "## Known false-positive patterns" in body or "`app/ldap.py`" not in body:
        fails.append("a single wrong finding became a pattern")
    if mem.written[0]["origin"] != f"guidance:digest:{REPO}" or "Version 1" not in body:
        fails.append("not written as version 1 of the repo's digest")
    again = digest(mem)
    if len(mem.written) != 1 or not again.get("waiting"):
        fails.append(f"the same rules were drafted twice: {again}")
    mem.g = {"entries": [], "digest": {"id": "mem-tooling-w0", "body": body}}
    same = digest(FakeMemory(guidance=mem.g, decided=DECIDED))
    if not same.get("unchanged"):
        fails.append(f"rules equal to the accepted digest were written again: {same}")

    # The propose agent.
    store = Store({"audit_guidance:release-app": NS({
        "auth.md": "# Auth model\n\nPMC members are trusted.", "empty.md": "  "})})
    have = [{"origin": f"guidance:{REPO}", "summary": "x",
             "source": ["mem-p0", "audit_guidance:release-app::old.md"]}]
    pm = FakeMemory(have=have)
    store.spaces["audit_guidance:release-app"].d["old.md"] = "already accepted"
    run = agent("asvs_guidance_propose.py", {"memory": pm, "data_store": store})
    out = json.loads(asyncio.run(run({"inputText": json.dumps({
        "repo": REPO, "namespaces": ["audit_guidance:release-app"],
        "texts": [{"name": "_suggested_audit_guidance.md", "content": "## Pattern\n- x"}]})}, {}))["outputText"])
    srcs = [w["source"] for w in pm.written]
    if srcs != [["audit_guidance:release-app::auth.md"], ["pasted::_suggested_audit_guidance.md"]]:
        fails.append(f"proposals: {srcs}")
    if out.get("skipped") != ["audit_guidance:release-app::old.md"]:
        fails.append(f"a file accepted before was proposed again: {out}")
    if any(w["origin"] != f"proposal:guidance:{REPO}" for w in pm.written):
        fails.append("not written as proposals")
    out2 = json.loads(asyncio.run(run({"inputText": json.dumps({
        "repo": REPO, "namespaces": ["audit_guidance:release-app"]})}, {}))["outputText"])
    if out2.get("written"):
        fails.append(f"a second run proposed again: {out2}")
    for f in fails:
        print("FAIL:", f)
    if fails:
        raise SystemExit(1)
    print("ok: the digest keeps rules to their records; proposals are written once")


if __name__ == "__main__":
    main()
