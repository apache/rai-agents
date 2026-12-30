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

"""The patch step notes its verdict on each finding in memory, and a dispute
proposes guidance, never a decision. "Files not found" proposes nothing.
"""

import asyncio
import os
import pathlib
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_propose_patches.py").read_text()


class FakeMemory:
    enabled = True
    can_write = True

    def __init__(self):
        self.annotated, self.written = {}, []

    async def search(self, *a, **kw):
        return [{"summary": "apache/x: Already proposed (disputed while patching)"}]

    async def annotate(self, eid, ev):
        self.annotated[eid] = ev

    async def write(self, summary, body, **kw):
        self.written.append({"summary": summary, "body": body, **kw})
        return f"mem-p{len(self.written)}"


def run(flag="true"):
    a = SRC.index("        dispute_proposals = {}\n")
    end = 'from disputes", flush=True)\n'
    b = SRC.index(end, a) + len(end)
    code = "async def go():\n" + textwrap.indent(textwrap.dedent(SRC[a:b]), "    ") \
        + "    return dispute_proposals\n"
    os.environ["ASVS_MEMORY"] = flag
    mem = FakeMemory()
    results = [
        {"finding_id": "FINDING-001", "title": "Disputed one", "status": "false_positive",
         "observed": "listen() reconnects with back-off.", "reason": "it reconnects"},
        {"finding_id": "FINDING-002", "title": "Not found", "status": "unlocated", "reason": "no files"},
        {"finding_id": "FINDING-003", "title": "Fixed", "status": "proposed_accepted", "summary": "Add check",
         "review": {"finding_real": "yes"}},
        {"finding_id": "FINDING-004", "title": "Already proposed", "status": "false_positive",
         "observed": "x"},
    ]
    cmp_by_id = {f"FINDING-00{i}": {"memory_id": f"mem-f{i}", "evidence": {"matches": []}} for i in range(1, 5)}
    g = {"os": os, "results": results, "cmp_by_id": cmp_by_id, "source_id": "apache/x @ abc",
         "AUTHOR": {"model": "m"}, "params": {}, "memory": mem}
    exec(compile(code, "patchmem", "exec"), g)
    return asyncio.run(g["go"]()), mem


def main():
    fails = []
    props, mem = run()
    if set(mem.annotated) != {"mem-f1", "mem-f2", "mem-f3", "mem-f4"}:
        fails.append(f"verdicts noted on {sorted(mem.annotated)}")
    if mem.annotated["mem-f2"]["patch"]["status"] != "unlocated":
        fails.append("the unlocated verdict was not noted")
    if (mem.annotated["mem-f1"].get("suggested") or {}).get("kind") != "fp_wrong":
        fails.append(f"a dispute with no fixed issue should suggest fp_wrong: {mem.annotated['mem-f1']}")
    if "suggested" in mem.annotated["mem-f2"]:
        fails.append("files not found suggested a disposition")
    origins = [w["origin"] for w in mem.written]
    if origins != ["proposal:guidance:apache/x"] or list(props) != ["FINDING-001"]:
        fails.append(f"proposals: {[w['summary'] for w in mem.written]}")
    if "back-off" not in mem.written[0]["body"]:
        fails.append("the proposal does not carry what the patch step observed")
    _, mem2 = run("false")
    if mem2.annotated or mem2.written:
        fails.append("memory written without ASVS_MEMORY")
    for f in fails:
        print("FAIL:", f)
    if fails:
        raise SystemExit(1)
    print("ok: verdicts noted, disputes proposed once, files not found proposes nothing")


if __name__ == "__main__":
    main()
