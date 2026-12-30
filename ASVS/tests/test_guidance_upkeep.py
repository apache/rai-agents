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

"""The orchestrator keeps the guidance up without anyone running agents.

- decisions newer than the accepted digest: asvs_guidance_digest drafts a
  new version; none newer: it isn't called;
- namespaces in ASVS_GUIDANCE_PROPOSE_NAMESPACES go to
  asvs_guidance_propose; other supplementalData namespaces never do;
- ASVS_GUIDANCE_UPKEEP=false, guidanceSource=datastore or a runner who
  can't write memory: neither is called;
- a failing call doesn't stop the scan.
"""

import asyncio
import json
import os
import pathlib
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_orchestrate.py").read_text()
REPO = "example/release-app"


class NS:
    def __init__(self):
        self.d = {}

    def list_keys(self):
        return list(self.d)

    def set_many(self, items):
        self.d.update(items)

    def delete(self, k):
        self.d.pop(k, None)


class Store:
    def __init__(self):
        self.spaces = {}

    def use_namespace(self, n):
        return self.spaces.setdefault(n, NS())


class FakeMemory:
    enabled = True

    def __init__(self, digest_created=None, decided_at=(), can_write=True):
        self.can_write = can_write
        self.digest = {"id": "mem-d", "created": digest_created, "body": "- r"} if digest_created else None
        self.decided = [{"title": "t", "disposition": "fp_wrong", "decided_at": a, "why": "w"}
                        for a in decided_at]

    async def guidance(self, repo, scanner=None, min_trust="human"):
        return {"entries": [], "digest": self.digest}

    async def search(self, *a, **kw):
        return self.decided

    async def used(self, ids, how="loaded"):
        return len(ids)


class Client:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    async def call(self, agent_name, input_dict):
        self.calls.append((agent_name, json.loads(input_dict["inputText"])))
        if self.fail:
            raise RuntimeError("agent not found")
        if agent_name == "asvs_guidance_digest":
            return {"outputText": json.dumps({"written": "mem-d2", "version": 2})}
        return {"outputText": json.dumps({"written": [], "skipped": []})}


def run(mem, client, source=None, upkeep=None, propose=None):
    a = SRC.index("        # ---- Guidance pack (scans that remember)")
    b = SRC.index("        # ---- Output path layout (scans-style)", a)
    code = ("async def go():\n    global supplemental_data, namespaces\n"
            + textwrap.indent(textwrap.dedent(SRC[a:b]), "    ") + "    return None\n")
    for k, v in (("ASVS_GUIDANCE_UPKEEP", upkeep), ("ASVS_GUIDANCE_PROPOSE_NAMESPACES", propose)):
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    sup = "audit_guidance:release-app,audit_guidance:release-app-private"
    os.environ["ASVS_GUIDANCE_UPKEEP_WAIT"] = "true"   # it runs in the background otherwise
    g = {"os": os, "asyncio": asyncio, "_bg_tasks": [], "json": json, "input_dict": {"guidanceSource": source} if source else {},
         "supplemental_data": sup, "namespaces": [f"files:{REPO}"] + sup.split(","),
         "repo_owner_name": REPO, "download_source": REPO, "commit_hash": "99599ab",
         "data_store": Store(), "memory": mem, "gofannon_client": client,
         "_held_out": lambda h: False,
         "_env_on": lambda n: str(os.environ.get(n, "")).strip().lower() in ("1", "true", "yes", "on")}
    exec(compile(code, "upkeep", "exec"), g)
    asyncio.run(g["go"]())
    return [c[0] for c in client.calls], client.calls


def main():
    fails = []
    names, calls = run(FakeMemory("2026-11-10T00:00:00Z", ["2026-11-12T00:00:00Z"]), Client())
    if names != ["asvs_guidance_digest"]:
        fails.append(f"a newer decision should draft the digest, and nothing else: {names}")
    elif calls[0][1] != {"repo": REPO, "audited": [REPO]}:
        fails.append(f"digest input: {calls[0][1]}")
    names, _ = run(FakeMemory("2026-11-10T00:00:00Z", ["2026-11-09T00:00:00Z"]), Client())
    if names:
        fails.append(f"no newer decision, but called {names}")
    names, _ = run(FakeMemory(None, ["2026-11-09T00:00:00Z"]), Client())
    if names != ["asvs_guidance_digest"]:
        fails.append(f"decisions and no digest yet should draft one: {names}")
    names, calls = run(FakeMemory(None, []), Client(), propose="audit_guidance:release-app")
    if names != ["asvs_guidance_propose"] or calls[0][1]["namespaces"] != ["audit_guidance:release-app"]:
        fails.append(f"only the listed namespace is proposed: {calls}")
    for kw, why in ((dict(upkeep="false"), "ASVS_GUIDANCE_UPKEEP=false"),
                    (dict(source="datastore"), "guidanceSource=datastore")):
        names, _ = run(FakeMemory(None, ["2026-11-12T00:00:00Z"]), Client(),
                       propose="audit_guidance:release-app", **kw)
        if names:
            fails.append(f"{why} still called {names}")
    names, _ = run(FakeMemory(None, ["2026-11-12T00:00:00Z"], can_write=False), Client())
    if names:
        fails.append(f"a runner who can't write memory still called {names}")
    try:
        run(FakeMemory(None, ["2026-11-12T00:00:00Z"]), Client(fail=True),
            propose="audit_guidance:release-app")
    except Exception as e:
        fails.append(f"a failing call stopped the scan: {e!r}")
    for f in fails:
        print("FAIL:", f)
    if fails:
        raise SystemExit(1)
    print("ok: the orchestrator drafts the digest and proposes listed guidance on its own")


if __name__ == "__main__":
    main()
