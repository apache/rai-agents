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

"""The orchestrator records each sub-agent's input, with tokens redacted.

Rerunning one step of a finished run (a bundle, consolidation, the patch
step) needs the exact input the orchestrator gave it. The recording block is
extracted from asvs_orchestrate.py and run with a fake gofannon_client and
data store.
"""

import asyncio
import json
import os
import pathlib
import re
import textwrap

SRC = (pathlib.Path(__file__).resolve().parent.parent / "agents" / "asvs_orchestrate.py").read_text()

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


class NS:
    def __init__(self, store, name):
        self.store, self.name = store, name

    def set(self, k, v):
        self.store.setdefault(self.name, {})[k] = v

    def clear(self):
        self.store.pop(self.name, None)


class DS:
    def __init__(self):
        self.store = {}

    def use_namespace(self, name):
        return NS(self.store, name)


class Client:
    def __init__(self):
        self.calls = []

    async def call(self, agent_name, input_dict):
        self.calls.append(agent_name)
        return {"outputText": f"ran {agent_name}"}


def build(ds=None):
    a = SRC.index("        # ---- Record every sub-agent's input")
    b = SRC.index("            print(f\"  Sub-agent inputs recorded in:", a)
    b = SRC.index("\n", b) + 1
    block = textwrap.dedent(SRC[a:b])
    ds, client = ds or DS(), Client()
    ns = {"re": re, "json": json, "os": os, "data_store": ds, "gofannon_client": client,
          "output_directory": "ASVS/x/webapp-2026-11-07-3234b76", "print": lambda *a, **k: None,
          "source_token": "plainsourcetoken123", "output_token": ""}
    exec(block, ns)
    return ns, ds, client


def main():
    ns, ds, client = build()
    gc = ns["gofannon_client"]
    out = asyncio.run(gc.call(agent_name="asvs_bundle", input_dict={"inputText": json.dumps({
        "namespaces": ["files:example/webapp"], "asvs_sections": ["2.1.1", "2.2.3"],
        "includeFiles": ["www/roster/main.rb"], "githubToken": "ghp_secret"})}))
    asyncio.run(gc.call(agent_name="asvs_consolidate", input_dict={
        "inputText": "repo: example/scan-reports\npat: ghp_secret2\ndirectories: a, b\n"
                     "paths: x/y\ngithub_token: ghp_secret4\ncsrf_token: abc\nmax_tokens: 900\n",
        "patches": "keep"}))
    asyncio.run(gc.call(agent_name="asvs_download_repo", input_dict={
        "inputText": "example/webapp\nplainsourcetoken123\ncommit: 3234b76", "sourceToken": "ghp_secret3"}))
    asyncio.run(gc.call(agent_name="asvs_push_github", input_dict={
        "inputText": "a bare token ghp_" + "A" * 36 + " in prose"}))
    rec = ds.store.get("run-inputs:ASVS/x/webapp-2026-11-07-3234b76", {})
    check("the call still runs and returns", out == {"outputText": "ran asvs_bundle"}
          and client.calls == ["asvs_bundle", "asvs_consolidate", "asvs_download_repo",
                               "asvs_push_github"])
    check("each input is saved, in order, named by agent and first section",
          sorted(rec) == ["0001-asvs_bundle-2.1.1.json", "0002-asvs_consolidate.json",
                          "0003-asvs_download_repo.json", "0004-asvs_push_github.json"], sorted(rec))
    blob = json.dumps(rec)
    check("no token survives", "ghp_secret" not in blob and "ghp_AAAA" not in blob, blob[:300])
    check("a bare token line is scrubbed by value",
          "plainsourcetoken123" not in blob and "commit: 3234b76" in rec["0003-asvs_download_repo.json"])
    b = json.loads(json.loads(rec["0001-asvs_bundle-2.1.1.json"])["input"]["inputText"])
    check("the rest of a JSON input is intact",
          b["asvs_sections"] == ["2.1.1", "2.2.3"] and b["githubToken"] == "<REDACTED>")
    c = json.loads(rec["0002-asvs_consolidate.json"])["input"]["inputText"]
    check("a key: value input keeps its other lines",
          "repo: example/scan-reports" in c and "pat: <REDACTED>" in c and "directories: a, b" in c
          and "github_token: <REDACTED>" in c)
    check("report text like csrf_token: / max_tokens: is left alone",
          "csrf_token: abc" in c and "max_tokens: 900" in c)
    check("path, paths and patches are not mistaken for a PAT",
          "paths: x/y" in c and json.loads(rec["0002-asvs_consolidate.json"])["input"]["patches"] == "keep")

    stale = DS()
    stale.store["run-inputs:ASVS/x/webapp-2026-11-07-3234b76"] = {"0099-old.json": "{}"}
    build(stale)
    check("a new run clears the earlier run's records first",
          "0099-old.json" not in stale.store.get("run-inputs:ASVS/x/webapp-2026-11-07-3234b76", {}))

    os.environ["ASVS_RECORD_INPUTS"] = "false"
    ns, ds, client = build()
    asyncio.run(ns["gofannon_client"].call(agent_name="asvs_audit", input_dict={"inputText": "{}"}))
    check("ASVS_RECORD_INPUTS=false records nothing", ds.store == {} and client.calls == ["asvs_audit"])
    del os.environ["ASVS_RECORD_INPUTS"]

    print("--- rerunAgent / rerunInput ---")
    a = SRC.index("        _rerun_agent = str(input_dict.get(\"rerunAgent\")")
    b = SRC.index("        # =============================================================\n        # Parse inputs", a)
    body = textwrap.dedent(SRC[a:b])
    code = "async def rerun(input_dict):\n" + textwrap.indent(body, "    ") + "    return None\n"

    pa = SRC.index("        def _parse_audit_output(")
    pb = SRC.index("\n        import os\n", pa)
    parse_src = textwrap.dedent(SRC[pa:pb])

    def go(inp, reply=None, ds=None):
        cl = Client()
        if reply is not None:
            async def call(agent_name, input_dict):
                cl.calls.append(agent_name)
                return {"outputText": reply}
            cl.call = call
        ns2 = {"json": json, "gofannon_client": cl, "print": lambda *a, **k: None,
               "data_store": ds or DS()}
        exec(parse_src, ns2)
        exec(code, ns2)
        return asyncio.run(ns2["rerun"](inp)), cl.calls

    rec = {"agent": "asvs_consolidate", "input": {"inputText": "repo: r\npat: ghp_x", "level": "L3"}}
    out, calls = go({"rerunAgent": "asvs_consolidate", "rerunInput": json.dumps(rec)})
    check("a whole run-inputs record reruns that agent alone",
          out == {"outputText": "ran asvs_consolidate"} and calls == ["asvs_consolidate"])
    out, calls = go({"rerunAgent": "asvs_consolidate", "rerunInput": json.dumps(rec["input"])})
    check("so does the bare input object", calls == ["asvs_consolidate"])
    red = {"agent": "asvs_consolidate", "input": {"inputText": "repo: r\npat: <REDACTED>"}}
    out, calls = go({"rerunAgent": "asvs_consolidate", "rerunInput": json.dumps(red)})
    check("a leftover <REDACTED> refuses to run", calls == [] and "put the token back" in out["outputText"])
    out, calls = go({"rerunAgent": "asvs_bundle", "rerunInput": json.dumps(rec)})
    check("a record for another agent refuses", calls == [] and "is a record for" in out["outputText"])
    out, calls = go({"rerunAgent": "asvs_bundle", "rerunInput": "{not json"})
    check("bad JSON refuses", calls == [] and "not JSON" in out["outputText"])
    out, calls = go({"sourceRepo": "apache/x"})
    check("without rerunAgent nothing changes", out is None and calls == [])

    env = json.dumps({"mode": "bundled", "bundle_status": "ok", "per_section": {
        "2.2.1": {"report": "# ASVS 2.2.1\n\nfine"},
        "2.2.2": {"report": "# ASVS 2.2.2\n\nrecovered"},
        "2.2.3": {"report": "## ASVS-2.2.3\n\n> **⚠️ SECTION PARSE FAILED — DO NOT READ AS CLEAN.**"}}})
    binp = {"inputText": json.dumps({"asvs_sections": ["2.2.1", "2.2.2", "2.2.3"]})}
    ds = DS()
    out, calls = go({"rerunAgent": "asvs_bundle", "rerunInput": json.dumps(binp),
                     "rerunStoreNamespaces": "audit-reports:x, audit-reports-filtered:x",
                     "rerunPass": "api_and_data_integrity", "rerunOnlySections": "2.2.2,2.2.3"},
                    reply=env, ds=ds)
    check("a rerun bundle's good section is written to both namespaces",
          ds.store.get("audit-reports:x") == {"api_and_data_integrity/2.2.2.md": "# ASVS 2.2.2\n\nrecovered"}
          and ds.store.get("audit-reports-filtered:x") == ds.store.get("audit-reports:x"), ds.store)
    check("a section that failed again is not written, and says so",
          "NOT stored 2.2.3: parse_failed" in out["outputText"])
    check("rerunOnlySections leaves the others alone", "2.2.1" not in json.dumps(ds.store))
    out, _ = go({"rerunAgent": "asvs_bundle", "rerunInput": json.dumps(binp),
                 "rerunStoreNamespaces": "audit-reports:x"}, reply=env)
    check("storing without rerunPass refuses", "needs rerunPass" in out["outputText"])
    ds = DS()
    ainp = {"inputText": json.dumps({"asvs": "15.3.3"})}
    out, _ = go({"rerunAgent": "asvs_audit", "rerunInput": json.dumps(ainp),
                 "rerunStoreNamespaces": "audit-reports:x", "rerunPass": "obs"},
                reply="Error: All analysis batches failed.", ds=ds)
    check("an asvs_audit error is not written over the old report",
          ds.store == {} and "NOT stored 15.3.3: error" in out["outputText"], out["outputText"][:200])
    out, _ = go({"rerunAgent": "asvs_audit", "rerunInput": json.dumps(ainp),
                 "rerunStoreNamespaces": "audit-reports:x", "rerunPass": "obs"},
                reply="# ASVS 15.3.3\n\nreal report", ds=ds)
    check("a good asvs_audit report is written", ds.store == {"audit-reports:x": {"obs/15.3.3.md": "# ASVS 15.3.3\n\nreal report"}})
    out, _ = go({"rerunAgent": "asvs_audit", "rerunInput": json.dumps({"inputText": "{}"}),
                 "rerunStoreNamespaces": "audit-reports:x", "rerunPass": "obs"}, reply="# x")
    check("an input naming no sections refuses to store", "names no sections" in out["outputText"])

    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
