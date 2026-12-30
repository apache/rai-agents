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

"""Findings an earlier decision applies to move to an appendix, not away.

When the match step applies a person's earlier decision (high-confidence
match, not High or Critical, nothing changed since), the patch step's
re-link moves the finding out of the main list of consolidated.md and
issues.md into "Previously decided", with the decision and the earlier
finding named, and its text kept. A decision that did not apply is a
Known line saying why; guidance waiting in triage is said there too.
"""

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_known_lines import load  # noqa: E402

CONS = """# Report

## 3. Findings

### 3.4 Low

#### FINDING-034: PubSub URL scheme not validated

The listener takes the URL as given.

```python
# a comment that is not a heading
url = cfg.url
```

#### FINDING-035: No reminder before tokens expire

Body 35.

#### FINDING-036: Something new

Body 36.

# 4. Positive Security Controls

- fine
"""

ISSUES = """# Security Issues

## Issue: FINDING-034 - PubSub URL scheme not validated

### Summary
x

## Issue: FINDING-036 - Something new

### Summary
y
"""


def main():
    by_id = {g: {"finding_id": g, "status": s, "reason": "r"} for g, s in (
        ("FINDING-034", "skipped_decided"), ("FINDING-035", "skipped_not_planned"),
        ("FINDING-036", "proposed_accepted"))}
    cmp_by_id = {
        "FINDING-034": {"previously_decided": {
            "applied": True, "number": "FINDING-021", "entry": "mem-tooling-old00035",
            "disposition": "fp_context",
            "decision": {"kind": "fp_context", "why": "fixed in #1683", "by": "human:asf:someone"}}},
        "FINDING-035": {"rejected_by": [{"number": 1657, "title": "Remind users", "url": "u"}],
                        "proposals": ["mem-p1"]},
        "FINDING-036": {"same_as": [{"number": "FINDING-033", "confidence": "high"}],
                        "previously_decided": {
                            "applied": False, "why_not": "decided at an older commit, and the code has changed",
                            "disposition": "fp_wrong", "decision": {"by": "human:asf:someone"}}},
    }
    ns = load(by_id, cmp_by_id)
    fails = []
    if "_move_decided" not in ns:
        print("FAIL: no _move_decided: decided findings stay in the main list")
        raise SystemExit(1)
    cons = ns["_move_decided"](
        ns["_insert_links"](CONS, re.compile(r"^#### (FINDING-\d+)\b"), absolute=False),
        re.compile(r"^#### (FINDING-\d+)\b"), re.compile(r"^#{1,3} "), "Previously decided")
    main_part, _, appendix = cons.partition("## Previously decided")
    if "FINDING-034" in main_part:
        fails.append("FINDING-034 is still in the main list")
    if "FINDING-035" not in main_part or "FINDING-036" not in main_part:
        fails.append("other findings left the main list")
    if "# 4. Positive Security Controls" not in main_part:
        fails.append("the next section went with the moved finding")
    if "The listener takes the URL as given." not in appendix or "url = cfg.url" not in appendix:
        fails.append("the moved finding's text was not kept in the appendix")
    row = next((l for l in appendix.splitlines() if l.startswith("| FINDING-034")), "")
    for want in ("fp context", "asf:someone", "fixed in #1683", "FINDING-021", "mem-tooling-old00035"):
        if want not in row:
            fails.append(f"appendix row lacks {want!r}: {row}")
    iss = ns["_move_decided"](ISSUES, re.compile(r"^## Issue: (FINDING-\d+)\b"), re.compile(r"^#{1,2} "),
                              "Previously decided")
    if "## Issue: FINDING-034" in iss.partition("## Previously decided")[0]:
        fails.append("issues.md kept FINDING-034 in the main list")

    k35 = ns["_known_text"]("FINDING-035")
    if "Proposed guidance is waiting in triage." not in (k35 or ""):
        fails.append(f"FINDING-035's Known line doesn't mention the proposal: {k35}")
    k36 = ns["_known_text"]("FINDING-036") or ""
    if "the same finding as FINDING-033" not in k36 or "code has changed" not in k36:
        fails.append(f"FINDING-036's Known line: {k36}")
    if ns["_move_decided"](CONS, re.compile(r"^#### (FINDING-\d+)\b"), re.compile(r"^#{1,3} "), "x") == CONS:
        fails.append("nothing moved")

    for f in fails:
        print("FAIL:", f)
    if fails:
        raise SystemExit(1)
    print("ok: decided findings move to the appendix with their text; Known lines say the rest")


if __name__ == "__main__":
    main()
