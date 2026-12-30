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

"""How the report words things: repeated notes, PRs it didn't review."""

import json

from scenario import INFRA, World
from fake_runtime import check, done


def render(w, prs):
    out = w.rt.ask("allowlist_render_report", repo=INFRA, run_id="r", date="2026-12-23", prs=prs)
    ns = w.rt.store.ns[out["namespace"]]
    return ns["report.md"], out["digest"]


def main():
    w = World()
    a = {"refs": [], "concerns": [{"path": "requirements.txt", "severity": "low",
                                   "why": "commit-check bumped 2.28.0 to 2.29.0; reviewer should confirm what 2.29.0 changes"}],
         "notes": ["released 11 hour(s) before this run"], "summaries": [{"text": "Bumps commit-check."}],
         "judgement": {"check_by_hand": ["requirements.txt: confirm commit-check 2.29.0 introduces no new transitive deps",
                                         "Read the README rewrite"], "cases": [], "why": ""},
         "holds": [], "propose_approval": True, "verify": {"state": "SUCCESS", "rows": {}}, "kind": "allowlist_bump",
         "model": "m/x"}
    base = {"title": "t", "author": "dependabot", "head_sha": "a" * 40, "id": "PR_1", "approved_by": []}
    rep, dig = render(w, [{**base, "number": 1696, "bucket": "review", "analysis": a},
                          {**base, "number": 1583, "bucket": "merge_now", "analysis": None, "approved_by": ["potiuk"],
                           "title": "pelican: bump certifi"}])
    row = next(ln for ln in rep.splitlines() if "[#1696]" in ln)
    check("a check that repeats a concern is dropped", row.count("2.29.0") == 2 and "transitive" not in row, row)
    check("a different check is kept", "README rewrite" in row, row)
    m = next(ln for ln in rep.splitlines() if "[#1583]" in ln)
    check("a PR it didn't review says so in the report", "potiuk (not reviewed here" in m, m)
    check("... and in the mail", "#1583 pelican: bump certifi (not reviewed here, approved by potiuk)" in dig, dig)
    done()


if __name__ == "__main__":
    main()
