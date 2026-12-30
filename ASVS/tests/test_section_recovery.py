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

"""asvs_bundle recovers sections the consolidated analysis left without a heading.

On the 2026-11-07 webapp run, bundle 2.1.1's consolidated analysis had
no heading for 2.2.2 or 2.2.3. Both were marked SECTION PARSE FAILED, and 2.2.3
ended up with no status anywhere in the consolidated report. Step 5.5 now asks
MEDIUM, with thinking off, to copy what the analysis says about each missing
section under a heading, before the split.

The Step 5.5 block and the heading helpers are extracted from asvs_bundle.py
and run with a fake call_llm.
"""

import asyncio
import os
import pathlib
import re
import textwrap

SRC = (pathlib.Path(__file__).resolve().parent.parent / "agents" / "asvs_bundle.py").read_text()


def build(reply, fail=False):
    a = SRC.index("        _SECTION_HEADING_RE = re.compile(")
    b = SRC.index("        def _split_bundled_output(", a)
    helpers = textwrap.dedent(SRC[a:b])
    c = SRC.index("        # Step 5.5: Recover sections")
    c = SRC.rindex("        # ====", 0, c)
    d = SRC.index("        # =============================================================\n        # Step 6:", c)
    step = SRC[c:d]
    calls = []

    async def call_llm(**kw):
        calls.append(kw)
        if fail:
            raise RuntimeError("gateway 503")
        return reply, None

    class Sem:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    def tier(name, **over):
        params = {"max_tokens": 16000, "reasoning_effort": "medium"}
        for k, v in over.items():
            if v is None:
                params.pop(k, None)
        return {"provider": "llmao", "model": "gemma4-26b", "params": params,
                "timeout": 900, "stream": None}

    code = (helpers + "\nasync def step(consolidated_analysis, asvs_sections, asvs_descriptions, bundle_label):\n"
            + textwrap.indent(textwrap.dedent(step), "    ")
            + "    return consolidated_analysis\n")
    ns = {"re": re, "os": os, "call_llm": call_llm, "tier": tier,
          "analysis_results": [], "medium_semaphore": Sem(), "_stream_kw": lambda t: {}}
    exec(code, ns)
    return ns, calls


ANALYSIS = """## ASVS-2.1.1: Input validation documented

### [MEDIUM] Undocumented input rules
In www/roster/main.rb line 10 ...

## ASVS-2.2.1: Positive validation

### [LOW] Free-text name field
lib/webapp/asf/ldap.rb line 88 ...

The trusted-service-layer requirement (2.2.2) is not met: validate.json.rb
relies on client-side checks only.

## Cross-cutting Architecture Observations

Everything goes through Rack.
"""
DESC = {"2.1.1": "Input validation documented", "2.2.1": "Positive validation",
        "2.2.2": "Validation at a trusted service layer",
        "2.2.3": "Combinations of related items"}

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def run(reply, fail=False, sections=("2.1.1", "2.2.1", "2.2.2", "2.2.3"), text=ANALYSIS):
    ns, calls = build(reply, fail)
    out = asyncio.run(ns["step"](text, list(sections), DESC, "2.1.1"))
    return ns, calls, out


def main():
    reply = ("## ASVS-2.2.2: Validation at a trusted service layer\n\n"
             "### [MEDIUM] Client-side only validation\n"
             "validate.json.rb relies on client-side checks only.\n\n"
             "## ASVS-2.2.3: Combinations of related items\n\n"
             "The analysis does not address this requirement.\n")

    print("--- recovery ---")
    ns, calls, out = run(reply)
    check("one call, with thinking off",
          len(calls) == 1 and "reasoning_effort" not in calls[0]["parameters"])
    check("the prompt names the missing sections and carries the analysis",
          "2.2.2, 2.2.3" in calls[0]["messages"][0]["content"]
          and "Free-text name field" in calls[0]["messages"][0]["content"])
    check("the prompt leaves out the cross-cutting tail",
          "Everything goes through Rack" not in calls[0]["messages"][0]["content"])
    headed = ns["_headed_ids"](out.split("## Cross-cutting")[0], DESC)
    check("2.2.2 now has a heading, before the cross-cutting tail", "2.2.2" in headed, sorted(headed))
    check("it says it was recovered", "> Recovered:" in out)
    check("'does not address' leaves 2.2.3 FAILED", "2.2.3" not in headed)
    check("the original analysis is untouched",
          out.startswith(ANALYSIS.split("## Cross-cutting")[0].rstrip()[:200]))
    check("the tail is still last", out.rstrip().endswith("Everything goes through Rack."))

    print("--- no call when nothing is missing, or when it's off ---")
    full = ANALYSIS.replace("The trusted", "## ASVS-2.2.2: x\n\nThe trusted")
    _, calls, out = run(reply, sections=("2.1.1", "2.2.1", "2.2.2"), text=full)
    check("every section headed: no call", calls == [] and out == full)
    os.environ["ASVS_BUNDLE_RECOVER_SECTIONS"] = "false"
    _, calls, out = run(reply)
    check("ASVS_BUNDLE_RECOVER_SECTIONS=false: no call", calls == [] and out == ANALYSIS)
    del os.environ["ASVS_BUNDLE_RECOVER_SECTIONS"]

    print("--- a failed call changes nothing ---")
    _, calls, out = run(reply, fail=True)
    check("the analysis is returned as it was", out == ANALYSIS)

    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
