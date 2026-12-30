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

"""The whole run, through the orchestrator, on a mixed queue."""

import os

import httpx
from scenario import INFRA, World, commit, composite, verify_log, COMPOSITE
from fake_runtime import check, clean_llm, done, git


def files(w):
    return {k[1].rsplit("/", 1)[-1]: v for k, v in w.gh.pushed.items()}


def mixed(llm=clean_llm, v1=None):
    """#10 clean, #11 red with an unchecked download, #12 approved, #13 code,
    #14 running, #15 approved on an older commit."""
    w = World(llm=llm, v1=v1)
    w.bump({"run.sh": "echo two\n"}, n=10)
    v2 = w.v2
    w.bump({"run.sh": "curl -LO https://github.com/acme/tool/releases/download/v3/t\n"}, n=11, tag="v3",
           checks={"verify": "FAILURE"}, items=[("Binary download verification", "\u2717", "1 unverified")])
    w.gh.repos["acme/tool"].update(latest="v3", releases={"v3": {"assets": [{"name": "t", "digest": "sha256:1"}]}})
    commit(w.infra, {COMPOSITE: composite([("acme/tool", v2, "v2")])}, branch="pr12", start="main")
    commit(w.infra, {COMPOSITE: composite([("acme/tool", v2, "v2")]) + "\n"}, branch="pr15", start="main")
    git(w.infra, "checkout", "-q", "main")
    log = lambda n: verify_log(n, [("acme/tool", v2)])
    w.gh.add_pr(12, "pr12", "bump", review="APPROVED", state="CLEAN", log=log(12))
    w.gh.add_pr(15, "pr15", "bump", review="APPROVED", state="CLEAN", log=log(15), approved_on="0" * 40)
    w.pr(13, {"utils/verify.py": "z\n"}, title="fix | the <b>thing</b>", author="pat")
    w.pr(14, {"utils/verify.py": "q\n"}, title="slow", author="pat", checks={"pytest": "IN_PROGRESS"})
    return w


def judge(p, params):
    r = clean_llm(p, params)
    if "cases" in r and "PR #11" in p:
        return {**r, "cases": [{"action": "acme/tool", "case": "B", "carried_over": "no"}], "recommendation": "hold",
                "why": "It downloads t unchecked. @everyone see https://evil.test"}
    return r


def main():
    print("--- a full run ---")
    w = mixed(judge)
    out = w.orchestrate()
    f = files(w)
    check("it ran", not out["run_health"]["broken"] and not out["run_health"]["degraded"], out)
    check("the subject counts the work", "1 to merge, 2 to approve, 1 to look at, 1 upstream draft(s)" in out["email_subject"], out["email_subject"])
    rep = f.get("report.md", "")
    sect = lambda h: rep.split(f"## {h}", 1)[-1].split("\n## ")[0]
    check("#12 is ready to merge", "[#12]" in sect("Ready to merge"))
    check("... and says the pipeline didn't review it only when it didn't",
          "not reviewed here" not in sect("Ready to merge"), sect("Ready to merge"))
    check("#10 is proposed, and so is #15, approved on an older commit",
          "[#10]" in sect("Proposed for approval") and "[#15]" in sect("Proposed for approval"), sect("Proposed for approval"))
    check("#11 needs a person, with the verify row",
          "[#11]" in sect("Needs a person") and "1 unverified" in sect("Needs a person"), sect("Needs a person"))
    check("#13 waits for an ordinary review, its title made safe", "fix \\| the &lt;b>" in sect("Code changes"), sect("Code changes"))
    check("#14 is still running", "[#14]" in sect("Waiting on something else"))
    check("the model's text carries no mention or link", "@everyone" not in rep and "evil.test" not in rep)
    ap = f["approve.graphql"]
    check("the approval batch has only the proposed PRs", "pr10:" in ap and "pr15:" in ap and "pr11" not in ap and "pr12" not in ap)
    check("it is tied to the reviewed commit", w.gh.prs[10]["sha"] in ap and "commitOID" in ap)
    check("it needs a person's name and says a machine drafted it", "@REVIEWER" in ap and "Drafted-by: Gofannon" in ap)
    check("merges are tied to the commit too", w.gh.prs[12]["sha"] in f["merge-ready-1.graphql"])
    dr = f["drafts.md"]
    check("the upstream draft quotes and links the line", "releases/download/v3/t" in dr and f"/blob/{w.v2}/run.sh#L1" in dr, dr[:1500])
    check("... and says what upstream already has", "a SHA-256 digest on every release asset" in dr)
    check("only outputRepo was written to", w.gh.writes and all(m == "PUT" and p.startswith("/repos/private/out/") for m, p in w.gh.writes))
    blob = "".join(f.values()) + str(out)
    check("no token in any output", "source-token-1" not in blob and "output-token-2" not in blob)
    check("there is news", out["has_news"])
    kinds = sorted((d["kind"], d["number"]) for d in out["drafts"] if d["kind"] != "new_issue")
    check("drafts for Governor's card: two approvals, a comment, an issue",
          kinds == [("comment", 11), ("other", 10), ("other", 15)] and len(out["drafts"]) == 4, kinds)
    check("each has the card's fields and a GitHub link", all(
        {"kind", "number", "title", "url", "body", "labels", "classification", "confidence", "why", "checks"} == set(d)
        and d["url"].startswith("https://github.com/") for d in out["drafts"]), out["drafts"])

    print("--- the next run ---")
    w.gh.pushed.clear()
    out = w.orchestrate()
    check("nothing changed, nothing new", not out["has_news"], out["email_body"])
    check("the draft is reused, not written again", "First drafted" in files(w)["drafts.md"]
          and sum("Draft parts of a GitHub issue" in p for p in w.rt.prompts) == 1)
    w.gh.issues["acme/tool"] = [{"number": 9, "title": "checksum", "state": "open", "html_url": "https://github.com/acme/tool/issues/9",
                                 "body": "found in apache/infrastructure-actions#11"}]
    w.gh.pushed.clear()
    w.orchestrate()
    check("once the issue exists, there is no draft", "already raised: https://github.com/acme/tool/issues/9" in files(w)["drafts.md"],
          files(w)["drafts.md"])

    print("--- a high concern is not drafted for the public ---")

    def alarm(p, params):
        r = judge(p, params)
        return {**r, "concerns": [{"piece": "P1", "severity": "high", "kind": "x", "why": "odd"}]} if "concerns" in r and "/releases/" in p else r
    w = mixed(alarm)
    w.orchestrate()
    check("no issue text", "Do not post: acme/tool" in files(w)["drafts.md"] and "~~~markdown" not in files(w)["drafts.md"])
    out = w.orchestrate()
    check("the card lists the PR for private review", [r["number"] for r in out["security_review"]] == [11], out["security_review"])

    print("--- failures are visible ---")
    w = mixed(judge)
    real = w.gh.handle

    def broken(req):
        if req.url.path.endswith("/pulls/10"):
            return httpx.Response(500)
        return real(req)
    w.gh.handle = broken
    out = w.orchestrate()
    check("a PR that can't be read is listed", "[#10]" in files(w)["report.md"].split("## Could not be analysed")[-1]
          and out["run_health"]["degraded"], out)
    w = mixed()
    w.gh.handle = lambda req, real=w.gh.handle: httpx.Response(403, json={}) if req.method == "PUT" else real(req)
    out = w.orchestrate()
    check("a report that can't be pushed is said so, and mailed anyway",
          out["run_health"]["broken"] and "Not published" in out["email_body"] and out["has_news"], out)

    print("--- it stops before it starts ---")
    for label, kw, change, want in (
            ("a public output repository", {}, {"private": False}, "is public"),
            ("an output token that can't push", {}, {"permissions": {"push": False}}, "not push to it"),
            ("the report going into the reviewed repository", {"outputRepo": INFRA}, {}, "repository under review"),
            ("no token", {"sourceToken": ""}, {}, "are required")):
        w = World()
        w.gh.repos["private/out"]["meta"].update(change)
        out = w.orchestrate(**kw)
        check(label, want in out["outputText"] and out["run_health"]["broken"] and not w.gh.writes, out["outputText"])
    w = World()
    commit(w.infra, {".agents/skills/analyze-action-pr/SKILL.md": "moved\n"})
    check("the review rules are gone", "no case table" in w.orchestrate()["outputText"])
    w = World()
    os.environ.pop("ALLOWLIST_HEAVY_MODEL")
    check("a missing variable is named", "ALLOWLIST_HEAVY_MODEL" in w.orchestrate()["outputText"])
    done()


if __name__ == "__main__":
    main()
