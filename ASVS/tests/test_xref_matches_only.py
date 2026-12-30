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

"""The cross-reference lists matches, not every finding.

The release-app 99599ab cross-reference listed all 65 findings,
and 60 of them ended "candidate for filing" -- or, for a project that takes
reports privately, repeated the private-reporting warning after each one.
Now: one count line for the findings that matched nothing, the warning once
at the top, and one table row per match saying what it means.
"""

import pathlib
import re
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"


def load():
    src = (AGENTS / "asvs_compare_open_issues_prs.py").read_text()
    starts = [i for i in (src.find("    _MEANS = {"), src.find("    def _render_md(")) if i >= 0]
    a = min(starts)
    r = src.index('        return "\\n".join(lines)', src.index("    def _render_md("))
    b = src.index("\n", r) + 1
    ns = {"re": re}
    exec(compile(textwrap.dedent(src[a:b]), "render", "exec"), ns)
    return ns["_render_md"]


def ref(n, title, **kw):
    return {"number": n, "title": title, "url": f"https://github.com/o/r/issues/{n}",
            "why": "same check", "repo": "example/release-app", **kw}


def main():
    render = load()
    findings = [{"id": f"FINDING-{i:03d}", "title": f"t{i}", "severity": "Medium"}
                for i in range(1, 11)]
    ann = [{"finding_id": f["id"], "title": f["title"], "severity": f["severity"],
            "tracked_by": [], "addressed_by": [], "fixed_by": [], "rejected_by": [],
            "related": []} for f in findings]
    ann[0]["rejected_by"] = [ref(1657, "Remind users before PATs expire", state="closed")]
    ann[1]["fixed_by"] = [ref(1683, "PubSub over https", state="closed")]
    ann[2]["addressed_by"] = [ref(143, "Fix upload limit")]
    ann[2]["tracked_by"] = [ref(140, "Upload limit")]
    ann[3]["related"] = [ref(99, "Nearby")]
    md = render("example/release-app", "99599ab", findings, ann,
                n_issues=12, n_prs=3, n_tracked=1, n_addressed=1, n_unaddressed=7,
                n_closed=40, n_fixed=1, n_rejected=1,
                private_policy="Report vulnerabilities privately to security@apache.org.")
    failures = []
    if md.count("PRIVATE vulnerability reporting") != 1:
        failures.append(f"the private-reporting notice appears "
                        f"{md.count('PRIVATE vulnerability reporting')} times, not once")
    for i in range(4, 11):
        if re.search(rf"FINDING-{i:03d}\b", md):
            failures.append(f"FINDING-{i:03d} matched nothing but is listed")
    if "7 matched nothing" not in md:
        failures.append("no count line for the findings that matched nothing")
    rows = [l for l in md.splitlines() if l.startswith("| FINDING-")]
    if len(rows) != 4:
        failures.append(f"{len(rows)} match rows, not 4 (one per match):\n" + "\n".join(rows))
    want = {"#1657": "declined", "#1683": "stale", "#143": "in flight", "#140": "already reported"}
    for num, meaning in want.items():
        if not any(num in r and meaning in r for r in rows):
            failures.append(f"no row says {num} means {meaning!r}")
    if any("#99" in r for r in rows):
        failures.append("a merely related issue was listed as a match")
    if "candidate for filing" in md.lower():
        failures.append("still says 'candidate for filing'")
    for f in failures:
        print("FAIL:", f)
    if failures:
        print("\n--- report ---\n" + md)
        raise SystemExit(1)
    print("ok: matches only, one row each, the notice once")


if __name__ == "__main__":
    main()
