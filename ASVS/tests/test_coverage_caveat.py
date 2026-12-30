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

"""The partial-coverage caveat must survive from bundle to published report.

Three stages, each of which dropped it on run 0cf3cf6:

  1. asvs_bundle sets the marker on every section of a bundle that lost a
     HEAVY batch.                                        -- this worked: 35x
  2. asvs_relevance_filter rebuilds the report body from structured findings,
     which threw the marker away.                        -- this lost it
  3. asvs_consolidate checks reports against _FAILURE_PATTERNS, which only
     knows TOTAL failures, so the marker matched nothing. -- this ignored it

Net effect: the marker was set on 203 of 343 sections and the published report
said "Pipeline-failure sections: 0" with no caveat anywhere. The pipeline knew
and the artifact did not say, which is the whole reason that run could not be
shared.

Both helpers are extracted from the agent sources -- not copied.
"""

import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"


def load(fname, start, end, inclusive=True):
    """Exec a slice of the real agent source in an isolated namespace."""
    src = (AGENTS / fname).read_text()
    a = src.index(start)
    b = src.index(end, a)
    if inclusive:
        b += len(end)
    ns = {"re": re, "json": __import__("json"), "os": __import__("os"),
          "reports_namespace_arg": "", "store_namespace": "", "reports": {}}
    exec(compile(textwrap.dedent(src[a:b]), fname, "exec"), ns)
    return ns


# The exact marker asvs_bundle writes (patch-era text, kept in sync by the
# first assertion below).
BUNDLE_MARKER = (
    "> **⚠️ ANALYSIS INCOMPLETE — 1 of 4 analysis batches failed "
    "(likely HEAVY-tier timeout).**\n"
    "> The files in the failed batch(es) were NOT analyzed. A result of \"no "
    "findings\" may reflect un-analyzed code, not verified-clean code. Re-run "
    "before treating as audited.\n\n"
)

CLEAN_REPORT = "# ASVS 1.4.1 Audit Report\n\n**ASVS Status:** Pass\n\nNo findings.\n"
MARKED_REPORT = BUNDLE_MARKER + CLEAN_REPORT


def main():
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}"
              + (f"  [{detail}]" if detail and not ok else ""))

    # ---- the marker asvs_bundle actually writes still says what we match on
    print("=== stage 1: asvs_bundle writes the marker ===")
    bundle_src = (AGENTS / "asvs_bundle.py").read_text()
    audit_src = (AGENTS / "asvs_audit.py").read_text()
    check("asvs_bundle still emits 'ANALYSIS INCOMPLETE'",
          "ANALYSIS INCOMPLETE" in bundle_src)
    check("asvs_audit still emits 'ANALYSIS INCOMPLETE'",
          "ANALYSIS INCOMPLETE" in audit_src)
    check("it is written as a block quote (the banner lift depends on '>')",
          re.search(r'">?\s*\*\*⚠️ ANALYSIS INCOMPLETE', bundle_src)
          is not None or "> **⚠️ ANALYSIS INCOMPLETE" in bundle_src)

    # ---- stage 2: the filter must carry it across the rebuild
    print("\n=== stage 2: asvs_relevance_filter carries it across the rebuild ===")
    ns = load("asvs_relevance_filter.py",
              "        _COVERAGE_MARKER = \"ANALYSIS INCOMPLETE\"",
              "            return block + \"\\n\\n\" if _COVERAGE_MARKER in block else \"\"\n")
    banner = ns["_coverage_banner"]

    b = banner(MARKED_REPORT)
    check("marked report -> banner recovered", "ANALYSIS INCOMPLETE" in b)
    check("banner is the quote block, verbatim",
          b.strip() == BUNDLE_MARKER.strip(), repr(b[:60]))
    check("clean report -> no banner", banner(CLEAN_REPORT) == "")
    check("dict-wrapped report works",
          "ANALYSIS INCOMPLETE" in banner({"report": MARKED_REPORT}))
    check("dict under 'content' works",
          "ANALYSIS INCOMPLETE" in banner({"content": MARKED_REPORT}))
    check("None is safe", banner(None) == "")
    check("empty string is safe", banner("") == "")
    check("a quote block WITHOUT the marker is not lifted",
          banner("> just a note\n\n# Report\n") == "")
    check("prose before the quote is not lifted",
          banner("Preamble.\n\n> **ANALYSIS INCOMPLETE**\n") == "")
    check("the marker deep in the body is not lifted",
          banner("# Report\n" + "x\n" * 900 + "ANALYSIS INCOMPLETE\n") == "")

    # ---- stage 3: consolidate must see it, and NOT as a pipeline failure
    print("\n=== stage 3: asvs_consolidate counts it, separately ===")
    ns2 = load("asvs_consolidate.py",
               "        _FAILURE_PATTERNS = (",
               "        extraction_semaphore = asyncio.Semaphore(",
               inclusive=False)
    partial = ns2["_detect_partial_coverage"]
    failure = ns2["_detect_pipeline_failure"]

    check("marked report -> partial coverage", partial(MARKED_REPORT))
    check("marked report is NOT a pipeline failure (findings must survive)",
          failure(MARKED_REPORT)[0] is False)
    check("clean report -> not partial", partial(CLEAN_REPORT) is False)
    check("a real failure stub is still a pipeline failure",
          failure("**Status:** ERROR\n\nstub")[0] is True)
    check("a real failure stub is not counted as partial",
          partial("**Status:** ERROR\n\nstub") is False)
    check("dict-wrapped works", partial({"report": MARKED_REPORT}))
    check("None is safe", partial(None) is False)

    # ---- the end-to-end path
    print("\n=== end to end: bundle -> filter rebuild -> consolidate ===")
    rebuilt = banner(MARKED_REPORT) + CLEAN_REPORT        # what the filter writes
    check("the caveat is present in what the filter stores",
          "ANALYSIS INCOMPLETE" in rebuilt)
    check("consolidate detects it on the FILTERED report", partial(rebuilt))
    check("and still does not call it a pipeline failure",
          failure(rebuilt)[0] is False)
    old_rebuilt = CLEAN_REPORT                            # what it used to write
    check("the OLD path lost it (regression guard)",
          not partial(old_rebuilt))

    print("\nKey properties:")
    print("  - the caveat survives a rebuild that regenerates the body")
    print("  - only a leading quote block carrying the marker is lifted, so")
    print("    the filter cannot invent or reword a coverage statement")
    print("  - partial coverage is counted apart from pipeline failure, so")
    print("    good findings in a partially-covered section are not discarded")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
