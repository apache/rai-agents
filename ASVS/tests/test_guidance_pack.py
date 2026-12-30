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

"""The orchestrator's guidance pack: memory guidance into the run's
audit_guidance namespaces (scans that remember).

- guidanceSource=both adds audit_guidance:memory:{repo}@{commit}; datastore
  adds nothing; memory drops the data store's audit_guidance namespaces;
- Always use entries go in whole; an accepted digest replaces the other
  entries; without one they go in up to ASVS_GUIDANCE_MAX_CHARS;
- a memory entry imported from a data-store file the run already loads is
  skipped; findings decided before go in as one file;
- what was loaded is recorded with memory.used and in guidance_used.
"""

import asyncio
import os
import pathlib
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_orchestrate.py").read_text()
REPO = "example/release-app"


class NS:
    def __init__(self, d=None):
        self.d = dict(d or {})

    def list_keys(self):
        return list(self.d)

    def set_many(self, items):
        self.d.update(items)

    def delete(self, k):
        self.d.pop(k, None)


class Store:
    def __init__(self, spaces):
        self.spaces = spaces

    def use_namespace(self, n):
        return self.spaces.setdefault(n, NS())


def entry(i, always=False, source=None, chars=100):
    return {"id": f"mem-tooling-g{i}", "type": "policy" if always else "convention", "always": always,
            "title": f"G{i}", "author": "human:asf:someone", "body": "x" * chars, "source": source or []}


class FakeMemory:
    enabled = True

    def __init__(self, entries, digest=None, dismissed=()):
        self.g = {"entries": entries, "digest": digest}
        self.dismissed = list(dismissed)
        self.used_calls = []

    async def guidance(self, repo, scanner=None, min_trust="human"):
        assert repo == REPO and scanner == "asvs"
        return self.g

    async def search(self, *a, **kw):
        return self.dismissed

    async def used(self, ids, how="loaded"):
        self.used_calls.append((list(ids), how))
        return len(ids)


def run(source, mem, supplemental="audit_guidance:release-app", spaces=None, maxc=None):
    a = SRC.index("        # ---- Guidance pack (scans that remember)")
    b = SRC.index("        # ---- Output path layout (scans-style)", a)
    code = ("async def go():\n    global supplemental_data, namespaces\n"
            + textwrap.indent(textwrap.dedent(SRC[a:b]), "    ")
            + "    return supplemental_data, namespaces, guidance_used\n")
    if maxc:
        os.environ["ASVS_GUIDANCE_MAX_CHARS"] = str(maxc)
    else:
        os.environ.pop("ASVS_GUIDANCE_MAX_CHARS", None)
    store = Store(spaces if spaces is not None else
                  {"audit_guidance:release-app": NS({"auth.md": "a"})})
    g = {"os": os, "input_dict": {"guidanceSource": source} if source else {},
         "supplemental_data": supplemental,
         "namespaces": [f"files:{REPO}"] + [n for n in supplemental.split(",") if n],
         "repo_owner_name": REPO, "download_source": REPO, "commit_hash": "99599ab",
         "data_store": store, "memory": mem,
         "_held_out": lambda h: False,
         "_env_on": lambda n: str(os.environ.get(n, "")).strip().lower() in ("1", "true", "yes", "on")}
    exec(compile(code, "pack", "exec"), g)
    return asyncio.run(g["go"]()), store


def main():
    fails = []
    pack = f"audit_guidance:memory:{REPO}@99599ab"
    mem = FakeMemory([entry(1, always=True), entry(2),
                      entry(3, source=["audit_guidance:release-app::auth.md"])],
                     dismissed=[{"title": "PubSub", "disposition": "fp_context", "why": "fixed",
                                 "evidence": {"finding": {"file": "app/pubsub.py"}}},
                                {"title": "Real one", "disposition": "valid"}])
    (sup, nss, used), store = run(None, mem)
    files = store.spaces.get(pack, NS()).d
    if pack not in nss or pack not in sup:
        fails.append(f"both: the pack namespace is not loaded: {nss}")
    if "audit_guidance:release-app" not in nss:
        fails.append("both: the data store's guidance was dropped")
    if set(files) != {"memory-mem-tooling-g1.md", "memory-mem-tooling-g2.md", "memory-dismissed.md"}:
        fails.append(f"both: pack files {sorted(files)}")
    if "PubSub" not in files.get("memory-dismissed.md", "") or "Real one" in files.get("memory-dismissed.md", ""):
        fails.append("the dismissed file lists the wrong findings")
    if mem.used_calls != [(["mem-tooling-g1", "mem-tooling-g2"], "loaded")]:
        fails.append(f"used: {mem.used_calls}")

    (sup, nss, used), _ = run("datastore", FakeMemory([entry(1)]))
    if any(n.startswith("audit_guidance:memory:") for n in nss):
        fails.append("datastore: memory guidance was loaded")

    (sup, nss, used), store = run("memory", FakeMemory([entry(3, source=["audit_guidance:release-app::auth.md"])]))
    if "audit_guidance:release-app" in nss or "audit_guidance:release-app" in sup:
        fails.append("memory: the data store's guidance was still loaded")
    if "memory-mem-tooling-g3.md" not in store.spaces.get(pack, NS()).d:
        fails.append("memory: an imported entry was skipped although the file isn't loaded")

    digest = {"id": "mem-tooling-d1", "body": "- rule"}
    (sup, nss, used), store = run("both", FakeMemory([entry(1, always=True), entry(2)], digest=digest))
    files = store.spaces[pack].d
    if set(files) != {"memory-mem-tooling-g1.md", "memory-digest.md"} or used["digest"] != "mem-tooling-d1":
        fails.append(f"digest: {sorted(files)}")

    (sup, nss, used), store = run("both", FakeMemory([entry(1, always=True, chars=500), entry(2, chars=500),
                                                      entry(4, chars=500)]), maxc=1400)
    if set(store.spaces[pack].d) != {"memory-mem-tooling-g1.md", "memory-mem-tooling-g2.md"}:
        fails.append(f"cap: {sorted(store.spaces[pack].d)}")

    for f in fails:
        print("FAIL:", f)
    if fails:
        raise SystemExit(1)
    print("ok: the pack loads memory guidance by source, digest, cap and dedupe")


if __name__ == "__main__":
    main()
