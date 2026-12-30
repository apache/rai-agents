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

"""Every audited section gets a row in the consolidated compliance table.

On the 2026-11-07 webapp run, 15.3.3 (its findings could not be
extracted) and 2.2.3 (its bundle never headed it) had no row in "ASVS
Compliance Summary", and nothing in the report said so. The block that fills
those rows in, and the report-side detection of SECTION PARSE FAILED, are
extracted from asvs_consolidate.py and run here; the banner text is taken
from asvs_bundle.py so the two cannot drift apart.
"""

import pathlib
import re
import textwrap

AG = pathlib.Path(__file__).resolve().parent.parent / "agents"
CONS = (AG / "asvs_consolidate.py").read_text()
BUNDLE = (AG / "asvs_bundle.py").read_text()

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def block(src, start, end):
    a = src.index(start)
    return textwrap.dedent(src[a:src.index(end, a)])


def main():
    rows = block(CONS, "        # EVERY AUDITED SECTION GETS A ROW.", "        all_positive_controls = []")
    ns = {"re": re, "section_filter": [], "failed_reasons": {},
          "parse_failed_sections": [("2.2.3.md", "2.2.3"), ("2.2.2.md", "2.2.2")],
          "reports": {"2.2.1.md": "", "2.2.2.md": "", "2.2.3.md": "", "15.3.3.md": "", "1.1.1.md": ""},
          "extraction_errors": ["15.3.3.md"],
          "all_asvs_statuses": {"2.2.1": {"status": "Pass"}, "2.2.2": {"status": "Partial", "title": "T"},
                                "1.1.1": {"status": "Fail"}}}
    exec(rows, ns)
    st = ns["all_asvs_statuses"]
    check("every report's section has a row", set(st) == {"1.1.1", "2.2.1", "2.2.2", "2.2.3", "15.3.3"}, sorted(st))
    check("an extraction failure says so",
          st["15.3.3"]["status"] == "Not determined" and "extracted" in st["15.3.3"]["reason"])
    check("a parse-failed section is Not determined, keeping its title",
          st["2.2.2"]["status"] == "Not determined" and st["2.2.2"]["title"] == "T")
    check("a parse-failed section with no status gets one", st["2.2.3"]["status"] == "Not determined")
    check("others are untouched", st["2.2.1"] == {"status": "Pass"} and st["1.1.1"] == {"status": "Fail"})

    print("--- consolidate recognises asvs_bundle's banner ---")
    banner = re.search(r'SECTION PARSE FAILED [^*]*CLEAN', BUNDLE).group(0)
    check("bundle writes the banner consolidate looks for",
          banner == "SECTION PARSE FAILED — DO NOT READ AS CLEAN"
          and 'SECTION PARSE FAILED \\u2014 DO NOT READ AS CLEAN' in CONS, banner)
    orch = (AG / "asvs_orchestrate.py").read_text()
    check("so does the orchestrator's audit summary", banner in orch)
    filt = (AG / "asvs_relevance_filter.py").read_text()
    # The filter rebuilds triaged reports from scratch; it must put the
    # marker back, or consolidation reads the triage status as a verdict.
    i = filt.index("SECTION PARSE FAILED \\u2014 DO NOT READ AS CLEAN")
    check("the relevance filter keeps the marker when it rewrites a report",
          "new_md = (" in filt[i:i + 600] and "+ new_md" in filt[i:i + 900])

    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
