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

"""ASVS_MEMORY copies what a run learns into Governor memory (ISSUE-033).

The helper is the same block in each agent that copies something: the
security profile, discovery, consolidation and the open-issue comparison.
It is extracted from each, checked to be identical, and run against a fake
`memory` with the shape Governor's AgentMemory has. What must hold:

- unset or false, nothing touches memory (today's behaviour);
- a copy never raises, whatever memory does: it is a copy, and must not
  cost a run;
- a replacing copy (profile, domain map) supersedes the last one, and an
  unchanged body writes nothing;
- an appending copy (findings, declined findings) skips a summary the
  origin already has, so a second run on the same commit adds nothing.
"""

import asyncio
import os
import pathlib
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
COPIERS = ["asvs_security_profile.py", "asvs_discover.py", "asvs_consolidate.py",
           "asvs_compare_open_issues_prs.py"]


def extract(agent):
    src = (AGENTS / agent).read_text()
    a = src.index("        # --- Memory (ISSUE-033) ---")
    end = '                return None\n'
    b = src.index(end, src.index('print(f"[memory] WARN: could not copy', a)) + len(end)
    return src[a:b]


class FakeMemory:
    def __init__(self, enabled=True, fail=False):
        self.enabled = enabled
        self.fail = fail
        self.entries = {}
        self.calls = []

    async def search(self, query=None, domain=None, type=None, trust_tier=None,
                     origin=None, limit=20):
        self.calls.append(("search", origin))
        live = [e for e in self.entries.values()
                if e["origin"] == origin and not e.get("superseded")]
        return [{"id": e["id"], "summary": e["summary"]} for e in reversed(live)][:limit]

    async def get(self, entry_id):
        e = self.entries.get(entry_id)
        return e and {"frontmatter": {"id": entry_id}, "body": e["body"]}

    async def write(self, summary, body, type="fact", domain=None, title=None,
                    source=None, confidence=None, review_by=None, supersedes=None,
                    origin=None, model=None):
        self.calls.append(("write", summary))
        if self.fail:
            raise PermissionError("the person running this agent may not write memory")
        eid = f"mem-scan-{len(self.entries):08d}"
        if supersedes:
            self.entries[supersedes]["superseded"] = True
        self.entries[eid] = {"id": eid, "summary": summary, "body": body, "type": type,
                             "origin": origin, "model": model, "source": source}
        return eid


def load(agent, flag, memory):
    """The helper as the agent defines it, with `memory` as a Governor global."""
    os.environ.pop("ASVS_MEMORY", None)
    if flag is not None:
        os.environ["ASVS_MEMORY"] = flag
    code = "def make():\n" + textwrap.indent(textwrap.dedent(extract(agent)), "    ") \
        + "    return _remember\n"
    g = {"os": os}
    if memory is not None:
        g["memory"] = memory
    exec(code, g)
    return g["make"]()


fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def main():
    blocks = {a: extract(a) for a in COPIERS}
    check("the helper is identical in every agent that copies",
          len(set(blocks.values())) == 1, ", ".join(blocks))

    agent = COPIERS[0]
    run = asyncio.run

    print("--- off ---")
    for flag in (None, "false", "0"):
        mem = FakeMemory()
        rem = load(agent, flag, mem)
        check(f"ASVS_MEMORY={flag!r} leaves memory alone",
              run(rem("asvs:finding:a/b", "s", "b")) is None and mem.calls == [])

    print("--- on, but no memory ---")
    check("an older Governor (no memory global) copies nothing",
          run(load(agent, "true", None)("asvs:finding:a/b", "s", "b")) is None)
    mem = FakeMemory(enabled=False)
    check("memory off copies nothing",
          run(load(agent, "true", mem)("asvs:finding:a/b", "s", "b")) is None
          and mem.calls == [])

    print("--- appending ---")
    mem = FakeMemory()
    rem = load(agent, "true", mem)
    first = run(rem("asvs:finding:a/b", "High in a/b:\n  SQLi", "body", kind="fact",
                    model="qwen3-8b"))
    check("a finding is written", first is not None and len(mem.entries) == 1)
    check("its summary is one line", mem.entries[first]["summary"] == "High in a/b: SQLi")
    check("the model is passed for the author line", mem.entries[first]["model"] == "qwen3-8b")
    check("the same summary again writes nothing",
          run(rem("asvs:finding:a/b", "High in a/b: SQLi", "other body")) is None)
    rem2 = load(agent, "true", mem)
    check("nor does a second run on the same commit",
          run(rem2("asvs:finding:a/b", "High in a/b: SQLi", "body")) is None
          and len(mem.entries) == 1)
    check("another finding is written",
          run(rem2("asvs:finding:a/b", "Low in a/b: XSS", "body")) is not None)

    print("--- replacing ---")
    mem = FakeMemory()
    rem = load(agent, "true", mem)
    one = run(rem("asvs:domain-map:a/b", "map", "v1", kind="method", replace=True))
    same = run(rem("asvs:domain-map:a/b", "map", "v1", kind="method", replace=True))
    check("an unchanged body writes nothing", one is not None and same is None)
    two = run(load(agent, "true", mem)("asvs:domain-map:a/b", "map", "v2",
                                       kind="method", replace=True))
    check("a changed body supersedes the last",
          two is not None and mem.entries[one].get("superseded") is True)

    print("--- failures ---")
    mem = FakeMemory(fail=True)
    rem = load(agent, "true", mem)
    try:
        out = run(rem("asvs:finding:a/b", "s", "b"))
        check("a refused write returns None and does not raise", out is None)
    except Exception as e:  # noqa: BLE001
        check("a refused write returns None and does not raise", False, repr(e))

    os.environ.pop("ASVS_MEMORY", None)
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
