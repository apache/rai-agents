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

"""An allowed action whose own dependency is not allowed, or goes first.

Modelled on 2026-12-14, when carabiner-dev/actions/ampel/verify v1.2.9 expired
under sbt/setup-sbt: the outer entry looked fine and nothing said otherwise.
"""

import json

from scenario import COMPOSITE, ENTRY, INFRA, World, commit, composite
from fake_runtime import check, done

FAR, NEAR, PAST = "2999-01-01", "2998-01-01", "2020-01-01"


def world(inner_entry, outer_expiry=None, uses=None, extra_patterns=""):
    """acme/tool v1 uses mid/one, which uses in/ner."""
    w = World()
    inner = commit(w.up, {"inner/action.yml": ENTRY}, tag="i1")
    mid = commit(w.up, {"mid/action.yml": ENTRY + f"    - uses: in/ner/inner@{inner}  # i1\n"}, tag="m1")
    text = ENTRY + (uses or f"    - uses: mid/one/mid@{mid}  # m1\n")
    outer = commit(w.up, {"action.yml": text}, tag="o1")
    for k in ("mid/one", "in/ner"):
        w.gh.repos[k] = {"dir": w.up}
    exp = f"    expires_at: {outer_expiry}\n" if outer_expiry else ""
    commit(w.infra, {
        "actions.yml": f"acme/tool:\n  {outer}:\n    tag: o1\n{exp}mid/one/mid:\n  {mid}:\n    tag: m1\n"
                       + (f"in/ner/inner:\n  {inner}:\n    tag: i1\n{inner_entry}" if inner_entry is not None else ""),
        "approved_patterns.yml": f"- acme/tool@{outer}\n- mid/one/mid@{mid}\n" + extra_patterns
                                 + (f"- in/ner/inner@{inner}\n" if inner_entry is not None else ""),
        COMPOSITE: composite([("acme/tool", outer, "o1")])})
    w.outer, w.inner = outer, inner
    return w


def ask(w):
    return w.rt.ask("allowlist_check_nested", repo=INFRA, token="t", base_sha="main")


def main():
    r = ask(world(""))
    check("all allowed: no problem", r["problems"] == [] and r["checked"] == 3, r)
    w = world(None)
    w.gh.code = {("apache/a", ".github/workflows/ci.yml"): f"steps:\n  - uses: acme/tool@{w.outer}\n"}
    r = ask(w)
    p = (r["problems"] or [{}])[0]
    check("an inner action two levels down is missing", p.get("status") == "missing" and p["action"] == "in/ner/inner", r)
    check("it is reported through the action projects use", [n["name"] for n in p["needed_by"]] == ["acme/tool"], p)
    check("the projects are named", p["projects"] == ["apache/a"] and p["projects_complete"], p)
    r = ask(world(f"    expires_at: {NEAR}\n"))
    check("it expires while the outer one stays", [(x["status"], x["expires_at"]) for x in r["problems"]] == [("expiring", NEAR)], r)
    r = ask(world(f"    expires_at: {PAST}\n"))
    check("past its date but not yet removed counts as missing", r["problems"] and r["problems"][0]["status"] == "missing", r)
    w = world("    expires_at: 2998-01-01\n", outer_expiry=PAST)
    check("an outer version that has expired doesn't matter",
          all(n["name"] != "acme/tool" for x in ask(w)["problems"] for n in x["needed_by"]))
    r = ask(world("", uses="    - uses: wild/card@v1\n    - uses: actions/cache@v4\n    - uses: ./local\n", extra_patterns="- wild/card@*\n"))
    check("wildcards, trusted owners and local paths are fine", r["problems"] == [], r)
    w = world("")
    commit(w.up, {"action.yml": "name: t\ndescription: |\n  Example:\n      - uses: 'no/one@v3'\n" + ENTRY.split("\n", 1)[1]}, tag="d")
    d = commit(w.up, {}, tag="d")
    commit(w.infra, {"actions.yml": f"acme/tool:\n  {d}:\n    tag: d\n"})
    check("an example in a description is not a use", ask(w)["problems"] == [])
    n = len(w.gh.missing)
    before = dict(w.rt.store.ns["allowlist_nested"])
    ask(w)
    check("sources are fetched once", w.rt.store.ns["allowlist_nested"] == before and before and len(w.gh.missing) >= n)

    print("--- in the report ---")
    w = world(None)
    w.gh.code = {("apache/a", ".github/workflows/ci.yml"): f"steps:\n  - uses: acme/tool@{w.outer}\n"}
    out = w.orchestrate(mode="sweep")
    rep = next(v for k, v in w.gh.pushed.items() if k[1].endswith("report.md"))
    check("the subject leads with it", "] 1 allowed action(s) breaking" in out["email_subject"], out["email_subject"])
    check("the report names the pair and the project", "in/ner/inner@" in rep and "apache/a" in rep, rep)
    check("it does not claim projects fail today", "until that happens a break doesn't show" in rep)
    out = world(f"    expires_at: {NEAR}\n").orchestrate(mode="sweep")
    check("a distant expiry is in the report, not the subject", "breaking" not in out["email_subject"], out["email_subject"])
    done()


if __name__ == "__main__":
    main()
