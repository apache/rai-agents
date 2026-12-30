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

"""The match step: earlier findings, same-run duplicates, and memory writes.

asvs_compare_open_issues_prs is run whole against fakes of the data store,
the model and Governor memory. What must hold (scans that remember):

- a finding a person decided before, matched with high confidence, Low
  severity, no named file changed since: the decision applies. No new
  memory entry; the earlier one is marked seen again;
- the same match on a High finding is only a suggestion, and the finding
  is written;
- two findings of one run that are the same: the later one is the
  duplicate, with a suggestion pointing at the earlier;
- a match to an issue closed as not planned proposes guidance, once;
- every finding written gets its evidence for triage;
- nothing in memory is written without ASVS_MEMORY.
"""

import asyncio
import json
import os
import pathlib
import re

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
REPO = "example/release-app"
SHA = "99599ab"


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

    def __init__(self, priors):
        self.priors = priors
        self.written = []
        self.annotated = {}

    async def search(self, query=None, domain=None, origin=None, origins=None,
                     include_inactive=False, limit=20, **kw):
        hits = [h for h in self.priors + [w["hit"] for w in self.written]
                if not origins or h.get("origin") in origins]
        return [h for h in hits if include_inactive or not h.get("status")][:limit]

    async def write(self, summary, body, type="fact", origin=None, source=None, title=None,
                    model=None, **kw):
        eid = f"mem-tooling-new{len(self.written):05d}"
        self.written.append({"id": eid, "summary": summary, "origin": origin, "type": type,
                             "body": body, "hit": {"id": eid, "summary": summary, "origin": origin}})
        return eid

    async def annotate(self, eid, evidence):
        self.annotated[eid] = evidence

    async def get(self, eid):
        return None


def finding(n, title, sev, file, cwe="CWE-20"):
    return {"global_id": f"FINDING-{n:03d}", "title": title, "severity": sev, "cwe": cwe,
            "affected_files": [{"file": file, "line": 10}], "description": f"{title} in {file}"}


FINDINGS = [
    finding(5, "mfa_enabled flag is a no-op", "Low", "app/models/sql.py"),
    finding(6, "mfa_enabled has no effect on login", "Low", "app/models/sql.py"),
    finding(10, "No reminder before personal access tokens expire", "Low", "app/tokens.py", "CWE-613"),
    finding(35, "PubSub URL scheme not validated", "Low", "app/pubsub.py", "CWE-319"),
    finding(40, "SQL built from strings in the release query", "High", "app/db.py", "CWE-89"),
]

PRIORS = [
    {"id": "mem-tooling-old00035", "title": "PubSub URL scheme not validated",
     "summary": "Low: PubSub URL scheme not validated", "origin": f"asvs:finding:{REPO}",
     "status": "demoted", "disposition": "fp_context",
     "decision": {"kind": "fp_context", "why": "fixed in #1683", "by": "human:asf:someone"},
     "evidence": {"finding": {"global_id": "FINDING-021", "file": "app/pubsub.py", "commit": "8372b3f",
                              "cwe": "CWE-319"}}},
    {"id": "mem-tooling-old00040", "title": "SQL built from strings in the release query",
     "summary": "High: SQL built from strings", "origin": f"asvs:finding:{REPO}",
     "status": "demoted", "disposition": "fp_wrong",
     "decision": {"kind": "fp_wrong", "why": "parameterised", "by": "human:asf:someone"},
     "evidence": {"finding": {"global_id": "FINDING-009", "file": "app/db.py", "commit": "8372b3f",
                              "cwe": "CWE-89"}}},
]


async def fake_llm(provider, model, messages, parameters, timeout, **kw):
    """SAME for finding candidates that share a file; TRACKS for #1657."""
    text = messages[0]["content"]
    me = re.search(r"Files: (\S+)", text).group(1).rstrip(",")
    out = []
    for m in re.finditer(r"^\[(\d+)\] (\w+) (\S+)(.*)$", text, re.M):
        idx, kind, rest = int(m.group(1)), m.group(2), m.group(4)
        block = text[m.start():text.find("\n[", m.end()) if text.find("\n[", m.end()) > 0 else len(text)]
        if kind == "FINDING" and me in block:
            out.append({"index": idx, "relation": "SAME", "confidence": "high", "why": "same place"})
        elif kind == "ISSUE" and "#1657" in m.group(0) and "tokens" in text.lower():
            out.append({"index": idx, "relation": "TRACKS", "confidence": "high", "why": "same request"})
    return json.dumps({"verdicts": out}), None


def run(memory_flag=True, changed_files=()):
    for k, v in {"ASVS_MEDIUM_PROVIDER": "x", "ASVS_MEDIUM_MODEL": "m", "ASVS_MEDIUM_MAX_TOKENS": "100",
                 "ASVS_MEDIUM_REASONING": "none", "ASVS_MEDIUM_TEMPERATURE": "none",
                 "ASVS_MEDIUM_TIMEOUT": "10", "ASVS_MEDIUM_CONCURRENCY": "1",
                 "ASVS_COMPARE_MAX_TOKENS": "100", "ASVS_COMPARE_TIMEOUT": "10"}.items():
        os.environ[k] = v
    os.environ["ASVS_MEMORY"] = "true" if memory_flag else "false"
    store = Store({
        f"issues_prs:{REPO}@{SHA}": NS({
            "issue-1657": json.dumps({"type": "issue", "number": 1657, "state": "closed",
                                      "state_reason": "NOT_PLANNED", "url": "https://x/1657",
                                      "title": "Remind users before personal access tokens expire",
                                      "body": "tokens expire"}),
        }),
        "consolidated_findings:rep": NS({"findings": json.dumps(FINDINGS)}),
        f"security_profile:{REPO}": NS({}),
    })
    mem = FakeMemory([dict(p) for p in PRIORS])
    g = {"data_store": store, "call_llm": fake_llm, "memory": mem}
    src = (AGENTS / "asvs_compare_open_issues_prs.py").read_text()
    exec(compile(src, "compare", "exec"), g)
    # No GitHub here: a stand-in httpx says what changed since the earlier commit.
    import sys
    import types

    class Resp:
        status_code = 200

        def json(self):
            return {"files": [{"filename": f} for f in changed_files]}

    class Client:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, headers=None):
            return Resp()

    real = sys.modules.get("httpx")
    sys.modules["httpx"] = types.SimpleNamespace(AsyncClient=Client)
    try:
        out = asyncio.run(g["run"]({"inputText": json.dumps({
            "repo": REPO, "sha": SHA, "reports_namespace": "rep", "token": "t",
            "audited": REPO})}, {}))
    finally:
        if real is None:
            sys.modules.pop("httpx", None)
        else:
            sys.modules["httpx"] = real
    return json.loads(out["outputText"]), mem


def main():
    failures = []
    out, mem = run()
    if "error" in out:
        raise SystemExit(f"FAIL: the agent returned {out['error']}")
    ann = {a["finding_id"]: a for a in out["annotations"]}

    pd = ann["FINDING-035"]["previously_decided"]
    if not (pd and pd["applied"] and pd["entry"] == "mem-tooling-old00035"):
        failures.append(f"FINDING-035's earlier decision did not apply: {pd}")
    if "mem-tooling-old00035" not in mem.annotated or \
            mem.annotated["mem-tooling-old00035"]["seen_again"][-1]["finding_id"] != "FINDING-035":
        failures.append("the earlier FINDING-035 entry was not marked seen again")
    pd40 = ann["FINDING-040"]["previously_decided"]
    if not pd40 or pd40["applied"] or "High" not in (pd40["why_not"] or ""):
        failures.append(f"a High finding had an earlier decision applied: {pd40}")
    if (ann["FINDING-040"]["evidence"].get("suggested") or {}).get("kind") != "fp_wrong":
        failures.append("FINDING-040 lacks the earlier decision as a suggestion")
    written = {w["summary"]: w for w in mem.written if w["origin"] == f"asvs:finding:{REPO}"}
    if any("PubSub" in s for s in written):
        failures.append("a finding decided before was written again")
    if not any("SQL built" in s for s in written):
        failures.append("FINDING-040 was not written")

    if [r["number"] for r in ann["FINDING-006"]["same_as"]] != ["FINDING-005"] or ann["FINDING-005"]["same_as"]:
        failures.append(f"the later of the pair is not the duplicate: 005={ann['FINDING-005']['same_as']} "
                        f"006={ann['FINDING-006']['same_as']}")
    s6 = ann["FINDING-006"]["evidence"].get("suggested") or {}
    if s6.get("kind") != "duplicate" or s6.get("duplicate_of") != "FINDING-005":
        failures.append(f"FINDING-006's suggestion: {s6}")

    props = [w for w in mem.written if w["origin"] == f"proposal:guidance:{REPO}"]
    if len(props) != 1 or "#1657" not in props[0]["summary"]:
        failures.append(f"declined #1657 should propose guidance once: {[p['summary'] for p in props]}")
    for a in out["annotations"]:
        mid = a.get("memory_id")
        if mid and mid.startswith("mem-tooling-new") and mid not in mem.annotated:
            failures.append(f"{a['finding_id']} was written without evidence")
    if not any("decided before" in l for l in out["report_md"].splitlines()):
        failures.append("the cross-reference has no row for the earlier decision")

    # The named file changed since the decision: suggestion only.
    out3, _ = run(changed_files=["app/pubsub.py"])
    pd3 = {a["finding_id"]: a for a in out3["annotations"]}["FINDING-035"]["previously_decided"]
    if pd3["applied"] or "changed" not in pd3["why_not"]:
        failures.append(f"a decision applied although its file changed: {pd3}")

    _, mem4 = run(memory_flag=False)
    if mem4.written or mem4.annotated:
        failures.append("memory was written without ASVS_MEMORY")

    for f in failures:
        print("FAIL:", f)
    if failures:
        raise SystemExit(1)
    print("ok: earlier decisions, duplicates, proposals and writes behave")


if __name__ == "__main__":
    main()
