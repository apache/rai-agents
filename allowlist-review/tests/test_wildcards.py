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

"""A wildcard is planned by how Apache projects use the action today.

The answer that matters most is projects_first: once only commits are listed,
a workflow that uses a tag no longer starts, so calling such an entry "ready"
would break projects.
"""

from scenario import INFRA, World, commit
from fake_runtime import check, done

WF = ".github/workflows/ci.yml"


def world(entries, code):
    w = World()
    commit(w.infra, {"actions.yml": "acme/tool:\n" + f"  {w.v1}:\n    tag: v1\n" + entries})
    w.new = commit(w.up, {"run.sh": "two\n"}, tag="v2.0.0")
    w.gh.repos["acme/tool"]["latest"] = "v2.0.0"
    for k in ("wild/card", "own/one"):
        w.gh.repos[k] = {"dir": w.up, "latest": "v2.0.0"}
    w.gh.code = code
    return w


def plan(w, **kw):
    out = w.rt.ask("allowlist_plan_wildcards", repo=INFRA, token="t", base_sha="main", **kw)
    import json
    return out, {k: json.loads(v) for k, v in w.rt.store.ns.get(f"allowlist_wildcards:{INFRA}", {}).items()}


def main():
    W = "wild/card:\n  '*':\n    keep: true\n"
    _, p = plan(world(W, {}))
    check("nobody uses it: remove", p["wild/card"]["status"] == "remove", p)

    w = world(W, {})
    w.gh.code = {("apache/a", WF): f"steps:\n  - uses: wild/card@{w.v1}  # v1\n  # - uses: wild/card@v9\n",
                 ("apache/b", WF): f"steps:\n  - uses: 'Wild/Card@{w.new}'\n",
                 ("apache/c", WF): "steps:\n  - uses: wild/card-other@v1\n"}
    _, p = plan(w)
    v = p["wild/card"]
    check("every use is a commit: ready", v["status"] == "ready", v)
    ent = next(iter(v["versions"].values()))["entries"]
    check("the newest release has no expiry, so Dependabot watches it", ent[w.new] == {"tag": "v2.0.0"}, ent)
    check("the older commit in use stays 12 weeks", ent[w.v1].get("expires_at") and ent[w.v1]["tag"] == "v1", ent)
    check("a similar name is not a use", v["repos"] == ["apache/a", "apache/b"], v["repos"])

    w = world(W, {("apache/a", WF): "steps:\n  - uses: wild/card@v1\n"})
    _, p = plan(w)
    check("a tag: that project pins first", p["wild/card"]["status"] == "projects_first"
          and p["wild/card"]["unpinned"][0]["ref"] == "v1", p)
    w.gh.code[("apache/a", ".github/workflows/actions.lock")] = \
        f"workflows:\n    '{WF}':\n        - 'wild/card@{w.v1}'\n"
    _, p = plan(w)
    check("a tag locked in actions.lock counts as pinned", p["wild/card"]["status"] == "ready", p["wild/card"])

    w = world("own/*:\n  '*':\n    keep: true\n", {})
    w.gh.code = {("apache/a", WF): f"steps:\n  - uses: own/one@{w.v1}\n"}
    _, p = plan(w)
    check("an owner-wide entry is narrowed to what is used", list(p["own/*"]["versions"]) == ["own/one"], p)

    w = world(W, {("apache/a", WF): "steps:\n  - uses: wild/card@v1\n"})
    w.gh.repos["wild/card"]["meta"] = {"archived": True}
    _, p = plan(w)
    check("an archived action needs a person", p["wild/card"]["status"] == "look", p)

    w = world(W, {})
    real = w.gh.handle

    def short(req):
        r = real(req)
        if req.url.path == "/search/code":
            import httpx
            return httpx.Response(200, json={"total_count": 0, "incomplete_results": True, "items": []})
        return r
    w.gh.handle = short
    _, p = plan(w)
    check("a search that came back short never means unused", p["wild/card"]["status"] == "look", p)

    w = world(W + "own/one:\n  '*':\n    keep: true\n", {})
    out, p = plan(w, batch=1)
    first = set(p)
    out, p = plan(w, batch=1)
    check("the next run takes the next entry", len(first) == 1 and len(p) == 2, (first, set(p)))
    commit(w.infra, {"actions.yml": "acme/tool:\n" + f"  {w.v1}:\n    tag: v1\n" + W})
    out, p = plan(w, batch=1)
    check("a replaced entry's plan is dropped", set(p) == {"wild/card"} and out["counts"]["total"] == 1, set(p))
    done()


if __name__ == "__main__":
    main()
