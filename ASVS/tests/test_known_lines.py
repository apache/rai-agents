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

"""A finding's matches are written onto the finding.

Before, consolidated.md and issues.md said nothing about matches: the
cross-reference sat beside them and you joined the two by id. Now the patch
step's re-link puts a Known line beside each finding's patch line, a Known
column in _proposed_patches.md, and its own outcome in the cross-reference's
Pipeline column.
"""

import pathlib
import re
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_propose_patches.py").read_text()


def block(start, end):
    a = SRC.index(start)
    return textwrap.dedent(SRC[a:SRC.index(end, a)])


def load(by_id, cmp_by_id, dispute_proposals=None):
    ns = {"re": re, "by_id": by_id, "cmp_by_id": cmp_by_id, "dispute_proposals": dispute_proposals or {},
          "source_id": "example/release-app @ 99599ab",
          "_rel": lambda gid: f"{gid}.patch",
          "_abs": lambda gid: f"https://github.com/o/r/blob/main/d/{gid}.patch"}
    code = (block("        def _one_line(s, n=220):", "        _STATUS_TEXT = {")
            + block("        _STATUS_TEXT = {", "        def _patch_file(r, f):")
            + block("        def _link_text(gid, absolute):", "        # Index\n"))
    exec(compile(code, "relink", "exec"), ns)
    return ns


def main():
    by_id = {
        "FINDING-010": {"finding_id": "FINDING-010", "status": "skipped_not_planned",
                        "reason": "matches issue(s) closed as not planned: #1657"},
        "FINDING-011": {"finding_id": "FINDING-011", "status": "proposed_accepted"},
        "FINDING-012": {"finding_id": "FINDING-012", "status": "proposed_concerns"},
    }
    cmp_by_id = {
        "FINDING-010": {"rejected_by": [{"number": 1657, "repo": "example/release-app",
                                         "title": "Remind users before tokens expire",
                                         "url": "https://github.com/example/release-app/issues/1657"}]},
        "FINDING-011": {"tracked_by": [{"number": 12, "repo": "example/weblib",
                                        "title": "Session fixation", "url": "u"}]},
    }
    ns = load(by_id, cmp_by_id)
    failures = []
    cons = ("#### FINDING-010: No reminder before PATs expire\n\nbody\n\n"
            "#### FINDING-011: Session id kept on login\n\nbody\n\n"
            "#### FINDING-012: Something else\n\nbody\n")
    out = ns["_insert_links"](cons, re.compile(r"^#### (FINDING-\d+)\b"), absolute=False)
    sec = {m.group(1): m.group(2) for m in
           re.finditer(r"#### (FINDING-\d+)[^\n]*\n(.*?)(?=####|\Z)", out, re.S)}
    k10 = next((l for l in sec.get("FINDING-010", "").splitlines() if l.startswith("**Known:**")), "")
    if "#1657" not in k10 or "closed as not planned" not in k10:
        failures.append(f"FINDING-010 has no Known line naming #1657: {k10!r}")
    if "example/release-app#1657" in k10:
        failures.append("an issue in the audited repo is named with its repo")
    k11 = next((l for l in sec.get("FINDING-011", "").splitlines() if l.startswith("**Known:**")), "")
    if "example/weblib#12" not in k11:
        failures.append(f"an issue in another repo is not named with its repo: {k11!r}")
    if "**Known:**" in sec.get("FINDING-012", ""):
        failures.append("FINDING-012 matched nothing but has a Known line")
    if "**Patch:**" not in sec.get("FINDING-010", "") or "Proposed patch:" not in sec.get("FINDING-011", ""):
        failures.append("the patch lines are missing")
    if ns["_insert_links"](out, re.compile(r"^#### (FINDING-\d+)\b"), absolute=False) != out:
        failures.append("re-linking twice adds lines again")

    if "_fill_pipeline" not in ns:
        failures.append("no _fill_pipeline: the cross-reference's Pipeline column is never filled")
    else:
        xref = ("| Finding | Severity | Matched | What it means | Pipeline | Why it matches |\n"
                "|---|---|---|---|---|---|\n"
                "| FINDING-011 | High | [#12](u) a \\| b (open issue) | already reported | — | same |\n")
        row = ns["_fill_pipeline"](xref).splitlines()[2]
        cells = re.split(r"(?<!\\)\|", row)
        if "FINDING-011.patch" not in cells[5] or "accepted" not in cells[5]:
            failures.append(f"the Pipeline cell was not filled from the patch step: {row}")
        if cells[3].strip() != "[#12](u) a \\| b (open issue)":
            failures.append(f"an escaped pipe in a cell broke the row: {row}")
    if "_known_short" in ns and ns["_known_short"]("FINDING-010") != "#1657 closed, not planned":
        failures.append(f"index Known column: {ns['_known_short']('FINDING-010')!r}")

    for f in failures:
        print("FAIL:", f)
    if failures:
        print("\n--- consolidated.md ---\n" + out)
        raise SystemExit(1)
    print("ok: Known lines on findings, Known in the index, Pipeline filled")


if __name__ == "__main__":
    main()
