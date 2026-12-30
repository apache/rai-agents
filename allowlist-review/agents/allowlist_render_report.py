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

# allowlist_render_report
#
# Turns one run's results into the files a maintainer works from, and the
# short digest that can be mailed. Everything here is rendered from stored
# records; no model is asked to restate anything.
#
# Files (allowlist_reports:{repo}@{run_id}):
#   report.md                  the whole queue, what to act on first
#   approve.graphql            one batch approving the proposed PRs
#   merge-ready-N.graphql      PRs already approved, at most 3 to a file
#   merge-after-approving-N.graphql   the proposed ones, once approved
#   drafts.md                  issue and comment drafts
#   wildcards.md               the plan for replacing '*' entries
#
# The GraphQL files name the exact commit that was reviewed (commitOID,
# expectedHeadOid), so GitHub refuses them if a PR was pushed to since. They
# do nothing until a person puts their own name in and sends them.
#
# Inputs (inputText = JSON object):
#   repo, run_id, date  (required)
#   prs        (required) queue records, each with "analysis" (record, null, or {"error"})
#   drafts     (optional) list
#   wildcards  (optional) allowlist_plan_wildcards output, or {"error"}
#   nested     (optional) allowlist_check_nested output
#   failures   (optional) list of strings
#   report_url (optional) where the report will be
#   mode       (optional) the run's mode, default all
#
# Output (outputText = JSON): {namespace, files, subject, digest, has_news, counts,
#   state, drafts, security_review}. The last two are in the shape that
#   Governor's Drafts card shows on a run's page.
# State: allowlist_state:{repo} / last, used for "new since the last run"
#
# No LLM call.


async def run(input_dict, tools):
    import hashlib
    import json
    import re
    from datetime import date as date_, timedelta

    def _err(msg):
        return {"outputText": json.dumps({"error": msg})}

    try:
        try:
            params = json.loads(input_dict.get("inputText") or "")
        except Exception as e:
            return _err(f"inputText must be a JSON object: {e}")
        repo, run_id, date = params.get("repo"), params.get("run_id"), params.get("date")
        if not repo or not run_id or not date:
            return _err("repo, run_id and date are required")
        prs = sorted(params.get("prs") or [], key=lambda p: p["number"])
        drafts = params.get("drafts") or []
        wild = params.get("wildcards") or {}
        failures = params.get("failures") or []
        nested = params.get("nested") or {}
        soon = (date_.fromisoformat(date) + timedelta(days=30)).isoformat()
        short = repo.split("/")[-1]

        def _t(s, limit=400):
            """Text for markdown. PR titles and upstream file names are other
            people's words: no line breaks, table breaks, HTML or images."""
            s = " ".join(str(s or "").split())
            s = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]", "", s)
            s = s.replace("|", "\\|").replace("<", "&lt;").replace("![", "!\\[").replace("](", "]\\(")
            return s if len(s) <= limit else s[:limit] + " ..."

        def _link(p):
            return f"[#{p['number']}](https://github.com/{repo}/pull/{p['number']})"

        STOP = {"that", "this", "with", "from", "into", "could", "would", "should", "what", "worth", "have",
                "been", "there", "their", "which", "when", "than", "then", "also", "only", "does", "make"}

        def _distinct(items):
            """Drop an item that mostly repeats an earlier one. The model often
            says the same thing as a concern and as a thing to check by hand."""
            kept, seen = [], []
            for x in items:
                # Content words, cut to six letters so "confirm" and
                # "confirming" count as one.
                w = {t[:6] for t in re.findall(r"[a-z0-9]+", x.lower())
                     if len(t) > 3 and t not in STOP}
                if w and any(len(w & v) / min(len(w), len(v)) >= 0.5 for v in seen):
                    continue
                kept.append(x)
                seen.append(w)
            return kept

        def _unreviewed(p):
            """Listed as ready to merge without this pipeline reading it."""
            return p["bucket"] == "merge_now" and not p.get("analysis")

        def _versions(p):
            a = p.get("analysis") or {}
            out = []
            for r in a.get("refs") or []:
                old = (r.get("old") or {})
                new = r.get("tag") or r["sha"][:12]
                was = old.get("tag") or (old.get("sha") or "")[:12]
                out.append(f"`{r['name']}` {was + ' → ' if was else ''}{new}")
            return ", ".join(_t(x) for x in out[:4]) + (f" and {len(out) - 4} more" if len(out) > 4 else "") \
                if out else _t(p["title"], 120)

        # ---------- sort ----------
        sec = {k: [] for k in ("merge", "approve", "look", "code", "waiting", "unread")}
        for p in prs:
            a, b = p.get("analysis"), p["bucket"]
            p["why_list"] = []
            if a and a.get("error"):
                p["why_list"] = [a["error"]]
                sec["unread"].append(p)
            elif b == "merge_now" and (a is None or a.get("propose_approval")):
                sec["merge"].append(p)
            elif b == "review" and a and a.get("propose_approval"):
                sec["approve"].append(p)
            elif b in ("review", "merge_now", "triage"):
                p["why_list"] = (["already approved, but: " + a["holds"][0]] + a["holds"][1:]
                                 if b == "merge_now" and a and a.get("holds") else (a or {}).get("holds") or [p["why"]])
                sec["look"].append(p)
            elif b == "code_review":
                sec["code"].append(p)
            else:
                sec["waiting"].append(p)
        live = [d for d in drafts if d["status"] == "draft"]
        private = [d for d in drafts if d["status"] == "report_privately"]

        # ---------- allowed actions that stop working ----------
        # One block per outer action, since that is what projects use; versions
        # that are broken now are kept apart from ones that will be.
        broken = {}
        gone = {n["sha"] for q in nested.get("problems") or [] if q["status"] == "missing" for n in q["needed_by"]}
        for q in nested.get("problems") or []:
            for n in q["needed_by"]:
                b = broken.setdefault((n["name"], n["sha"] in gone), {"refs": {}, "versions": set(), "projects": set(), "complete": True})
                b["refs"][f"{q['action']}@{q['sha']}"] = q
                b["versions"].add(n["tag"] or n["sha"][:12])
                b["projects"] |= set(q.get("projects") or [])
                b["complete"] = b["complete"] and q.get("projects_complete", False)
        for b in broken.values():
            b["missing"] = any(q["status"] == "missing" for q in b["refs"].values())
            b["date"] = "" if b["missing"] else min(q["expires_at"] for q in b["refs"].values())
        order = sorted(broken, key=lambda k: (broken[k]["date"], k))
        urgent = [k for k in order if broken[k]["missing"] or broken[k]["date"] <= soon]

        def _natural(v):
            return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v)]

        def _broken_line(k):
            b = broken[k]
            vs = sorted(b["versions"], key=_natural)
            s = f"{k[0]} {', '.join(vs) if len(vs) < 4 else vs[0] + ' to ' + vs[-1]}: " + (
                "needs an action that is no longer on the list" if b["missing"] else
                f"needs an action that expires on {b['date']}")
            return s + (f" ({len(b['projects'])}{'' if b['complete'] else ' or more'} project(s))" if b["projects"] else "")

        # ---------- new since last time ----------
        state_ns = data_store.use_namespace(f"allowlist_state:{repo}")
        try:
            last = json.loads(state_ns.get("last") or "{}")
        except Exception:
            last = {}
        wc = wild.get("counts") or {}
        state = {"prs": {str(p["number"]): [k, p["head_sha"], hashlib.sha256(
                     "|".join(p["why_list"]).encode()).hexdigest()[:12]] for k, v in sec.items() for p in v},
                 "drafts": sorted(f"{d['target']}|{d['case']}" for d in live),
                 "broken": sorted(f"{k[0]} {'' if broken[k]['missing'] else broken[k]['date']}" for k in urgent),
                 "wildcards": {k: wc.get(k, 0) for k in ("total", "remove", "ready", "projects_first", "look")}}
        # A run that leaves a part out says nothing new about that part.
        mode = params.get("mode") or "all"
        if mode == "wildcards":
            for k in ("prs", "drafts", "broken"):
                state[k] = last.get(k) or ({} if k == "prs" else [])
        elif mode == "sweep" or not wild:
            state["wildcards"] = last.get("wildcards")
        fresh = {n for n, v in state["prs"].items() if (last.get("prs") or {}).get(n) != v}
        actionable = {str(p["number"]) for k in ("merge", "approve", "look", "unread") for p in sec[k]}
        has_news = bool(fresh & actionable or set(state["drafts"]) - set(last.get("drafts") or []) or private
                        or set(state["broken"]) - set(last.get("broken") or [])
                        or failures or state["wildcards"] != last.get("wildcards"))

        def _new(p):
            return " (new)" if str(p["number"]) in fresh and last else ""

        # ---------- GraphQL batches ----------
        files = {}

        def _note(p):
            a = p["analysis"]
            lines = []
            for r in a["refs"]:
                old = r.get("old") or {}
                was = old.get("tag") or (old.get("sha") or "")[:12]
                s = f"{r['name']} {was} -> {r.get('tag') or ''} ({r['sha'][:12]}): the tag points at the pinned commit"
                if r.get("files_read"):
                    s += f"; {r['files_read']} changed source file(s) read against the approved version, nothing held it"
                lines.append(s + ".")
            if a["verify"]["state"] == "SUCCESS" and a["kind"].startswith("allowlist"):
                lines.append("The verify job passed and covered every version added.")
            if a["kind"] == "lock_bump":
                lines.append("Lock files only; every package still comes from PyPI or npm.")
            lines += [f"What changed: {s['text']}" for s in a["summaries"][:3]]
            text = "\n".join(lines) + (f"\n\n---\nDrafted-by: Gofannon allowlist-review ({a['model'].split('/', 1)[-1]}); "
                                       "reviewed by @REVIEWER before posting")
            return text.encode("ascii", "ignore").decode()

        def _merges(name, group):
            group = [p for p in group if p.get("id")]
            for i in range(0, len(group), 3):
                files[f"{name}-{i // 3 + 1}.graphql"] = "mutation {\n" + "".join(
                    f"  pr{p['number']}: mergePullRequest(input: {{pullRequestId: {json.dumps(p['id'])}, "
                    f"mergeMethod: MERGE, expectedHeadOid: {json.dumps(p['head_sha'])}}}) "
                    f"{{ pullRequest {{ number state }} }}\n" for p in group[i:i + 3]) + "}\n"

        ok = [p for p in sec["approve"] if p.get("id")]
        if ok:
            files["approve.graphql"] = "mutation {\n" + "".join(
                f"  pr{p['number']}: addPullRequestReview(input: {{pullRequestId: {json.dumps(p['id'])}, "
                f"commitOID: {json.dumps(p['head_sha'])}, event: APPROVE, body: {json.dumps(_note(p))}}}) "
                f"{{ pullRequestReview {{ state }} }}\n" for p in ok) + "}\n"
        _merges("merge-ready", sec["merge"])
        _merges("merge-after-approving", sec["approve"])

        # ---------- report.md ----------
        L = [f"# Allow-list review, {date}", "",
             f"Open pull requests in [{repo}](https://github.com/{repo}/pulls): {len(prs)}. "
             "Nothing here has been posted, approved or merged.", ""]
        if failures:
            L += ["**This run is incomplete.**", ""] + [f"- {_t(f)}" for f in failures] + [""]
        if broken:
            L += ["## Allowed actions that stop working", "",
                  "These are allowed, but use another action that isn't, or that expires first. This reads the list in "
                  "the repository. Infra copies it to the organisation's setting, and until that happens a break "
                  "doesn't show.", ""]
            for k in order:
                b = broken[k]
                L += [f"### {_t(_broken_line(k))}", "", "| Uses | On the list until | Needed by |", "|---|---|---|"]
                for key, q in sorted(b["refs"].items()):
                    by = [f"{n['tag'] or n['sha'][:12]} (until {n['expires_at'] or 'replaced'})"
                          for n in q["needed_by"] if (n["name"], n["sha"] in gone) == k]
                    L.append(f"| `{_t(key)}` {_t(q['tag'])} | {q['expires_at'] or '**not on it**'} | {_t(', '.join(by), 600)} |")
                if b["projects"]:
                    L += ["", f"Projects{'' if b['complete'] else ' found (the search may be incomplete)'}: "
                              + _t(", ".join(sorted(b["projects"])), 1500)]
                L.append("")
            L += ["Two ways to fix one: extend the inner action's `expires_at` to cover the outer one, or move the "
                  "projects to a version of the outer action that uses an allowed one.", ""]
        canary = nested.get("canary")
        if canary and canary["conclusion"] not in ("success", "skipped", None):
            L += [f"The repository's own hourly check is failing on main: [last run]({canary['url']}). If nothing above "
                  "explains it, the organisation's setting may be behind the list.", ""]
        if nested.get("unreadable"):
            L += ["Source could not be read for: " + _t(", ".join(nested["unreadable"]), 800), ""]
        if sec["merge"]:
            L += ["## Ready to merge", "", "Green, and approved on the current commit.", "",
                  "| PR | Change | Approved by |", "|---|---|---|"]
            L += [f"| {_link(p)}{_new(p)} | {_versions(p)} | {_t(', '.join(p['approved_by']))}"
                  + (" (not reviewed here: not an allow-list change)" if _unreviewed(p) else "") + " |" for p in sec["merge"]] + [""]
        if sec["approve"]:
            L += ["## Proposed for approval", "",
                  "Every automatic check passed and the source reading raised nothing that should stop it. "
                  "Read the change before approving.", "",
                  "| PR | Change | What changed, from the source | Notes |", "|---|---|---|---|"]
            for p in sec["approve"]:
                a = p["analysis"]
                cmp_ = " ".join(f"[diff]({r['compare_url']})" for r in a["refs"][:4] if r.get("compare_url"))
                low = [f"{c['path']}: {c['why']}" for c in a["concerns"]]
                L.append(f"| {_link(p)}{_new(p)} | {_versions(p)} {cmp_} | "
                         f"{_t(' '.join(s['text'] for s in a['summaries'][:3])) or '-'} | "
                         f"{_t('; '.join(_distinct(a['notes'] + low + a['judgement']['check_by_hand']))) or '-'} |")
            L += ["", "To approve them together, replace `REVIEWER` in `approve.graphql` with your GitHub handle, "
                  "delete any PR you don't agree with, and send it:", "", "```",
                  "gh api graphql -F query=@approve.graphql", "```", "",
                  "You can't approve a PR you wrote. Wait a minute or two for the `approval` status, then send the "
                  "`merge-after-approving` files the same way. If a merge request fails with a 502, check which PRs "
                  "merged before sending it again.", ""]
        if sec["look"]:
            L += ["## Needs a person", ""]
            for p in sec["look"]:
                a = p.get("analysis") or {}
                L += [f"### {_link(p)}{_new(p)} {_versions(p)}", ""]
                if p.get("superseded_by"):
                    L += [f"Replaced by #{p['superseded_by']}.", ""]
                L += [f"- {_t(h)}" for h in p["why_list"]]
                rows = [(k, x) for k, v in ((a.get("verify") or {}).get("rows") or {}).items() for x in v]
                if rows:
                    L += ["", "From the `verify` log:", "", "| Check | Result | Detail | Subject of the check changed in this bump |",
                          "|---|---|---|---|"]
                    by = {r["sha"][:12]: r for r in a["refs"]}
                    for k, x in rows:
                        same = (by.get(k) or {}).get("unchanged", {}).get(x["check"])
                        L.append(f"| {_t(x['check'])} | {x['status']} | {_t(x['detail'])} | "
                                 f"{'no, so probably carried over' if same is True else 'yes' if same is False else 'not determined'} |")
                j = a.get("judgement") or {}
                if j.get("why"):
                    cases = ", ".join(f"{c['action']} case {c['case']}" for c in j["cases"])
                    L += ["", f"Model's reading{' (' + _t(cases) + ')' if cases else ''}: {_t(j['why'])}"]
                if j.get("check_by_hand"):
                    L += ["", "Look at:"] + [f"- {_t(x)}" for x in j["check_by_hand"]]
                cmp_ = [r["compare_url"] for r in a.get("refs") or [] if r.get("compare_url")]
                if cmp_:
                    L += ["", "Upstream: " + " ".join(f"[diff {i}]({u})" for i, u in enumerate(cmp_, 1))]
                L.append("")
        if sec["unread"]:
            L += ["## Could not be analysed", ""] + [f"- {_link(p)} {_t(p['title'], 120)}: {_t(p['why_list'][0])}"
                                                    for p in sec["unread"]] + [""]
        if sec["code"]:
            L += ["## Code changes, green, waiting for an ordinary review", ""] + [
                f"- {_link(p)}{_new(p)} {_t(p['title'], 120)} (by {_t(p['author'])})" for p in sec["code"]] + [""]
        if sec["waiting"]:
            L += ["## Waiting on something else", ""] + [
                f"- {_link(p)} {_t(p['title'], 120)}: {_t(p['why'])}" for p in sec["waiting"]] + [""]
        if not prs:
            L += ["No open pull requests.", ""]

        # ---------- drafts.md ----------
        if drafts:
            D = [f"# Drafts, {date}", "", "Nothing here has been posted. Read, edit, replace `REVIEWER` with your "
                 "GitHub handle, then post. Put the issue's link where the comment says `ISSUE_LINK`.", ""]
            for d in private:
                D += [f"## Do not post: {_t(d['action'])} (PR #{d['pr']})", "", _t(d["why"]) + ".", ""]
            for d in live:
                fence = "~~~~~~"
                D += [f"## {_t(d['target'])}: {_t(d['title'])}", "",
                      f"For PR #{d['pr']}, case {d['case']}. First drafted {d['first_drafted']}."
                      + ("" if d.get("searched", True) else " The search for existing issues failed, so look before posting."), ""]
                if d.get("existing"):
                    D += ["Possibly related, check first:", ""] + [
                        f"- [{_t(x['title'], 120)}]({x['url']}) ({x['state']})" for x in d["existing"][:6]] + [""]
                D += ["Issue:", "", fence + "markdown", d["body"], fence, "", f"Comment on #{d['pr']}:", "",
                      fence + "markdown", d["comment"], fence, ""]
            other = [d for d in drafts if d["status"] not in ("draft", "report_privately")]
            if other:
                D += ["## No draft needed or possible", ""] + [
                    f"- {_t(d['action'])} (PR #{d['pr']}, case {d['case']}): "
                    + (("already raised: " + ", ".join(x["url"] for x in d["existing"])) if d["status"] == "already_raised"
                       else _t(d.get("why"))) for d in other] + [""]
            files["drafts.md"] = "\n".join(D)
            L += [f"Drafts of issues and comments are in `drafts.md` ({len(live)}).", ""]

        # ---------- wildcards.md ----------
        plans = []
        if wild.get("namespace"):
            for k, v in (data_store.use_namespace(wild["namespace"]).get_all() or {}).items():
                try:
                    plans.append(json.loads(v) if isinstance(v, str) else v)
                except Exception:
                    failures.append(f"wildcard plan {k} could not be read")
            plans.sort(key=lambda p: p["entry"].lower())
            by = {}
            for p in plans:
                by.setdefault(p["status"], []).append(p)
            added = sum(max(0, len(v["entries"])) for p in by.get("ready", []) + by.get("projects_first", [])
                        for v in p["versions"].values())
            W = [f"# Replacing the wildcard entries, {date}", "",
                 f"{wc.get('total', 0)} entries in `actions.yml` allow an action at any version. "
                 f"{wc.get('planned', 0)} have a plan so far.", "",
                 "| Answer | Entries |", "|---|---|",
                 f"| Nobody uses it: remove | {len(by.get('remove', []))} |",
                 f"| Every use is pinned: replace now | {len(by.get('ready', []))} |",
                 f"| Some projects use a tag: they pin first | {len(by.get('projects_first', []))} |",
                 f"| Something is in the way | {len(by.get('look', []))} |", "",
                 "Open one pull request per action, so one that fails `verify` doesn't hold up the rest. "
                 "These versions have not been checked yet: `verify` does that on the pull request. Check that its log names "
                 "every version you add.", "",
                 f"`approved_patterns.yml` has {wild.get('patterns_now', '?')} entries now. The plans below would add up to "
                 f"{added} before old versions expire. The repository caps the file at 800 to 1000.", "",
                 "Usage is what GitHub code search finds on default branches. A release branch can still use an "
                 "action listed here as unused.", ""]

            def _fragment(p):
                out = ["```yaml"]
                for a, v in p["versions"].items():
                    out.append(f"{a}:")
                    for sha, det in v["entries"].items():
                        out.append(f"  '{sha}':")
                        out += [f"    {k}: {det[k]}" for k in ("tag", "expires_at") if det.get(k)]
                        if not det.get("tag") and not det.get("expires_at"):
                            out[-1] = f"  '{sha}': {{}}"
                return out + ["```"]

            if by.get("remove"):
                W += ["## Remove", ""] + [f"- `{_t(p['entry'])}`" for p in by["remove"]] + [""]
            if by.get("ready"):
                W += ["## Replace now", ""]
                for p in by["ready"]:
                    W += [f"### `{_t(p['entry'])}`", "", f"{p['uses']} use(s) in: {_t(', '.join(p['repos']), 1500)}", ""] + _fragment(p) + [""]
            if by.get("projects_first"):
                W += ["## Projects pin first", "", "Removing these entries now would stop the listed workflows from starting.", ""]
                for p in by["projects_first"]:
                    W += [f"### `{_t(p['entry'])}`", "", "| Project | Workflow | Uses now | Should use |", "|---|---|---|---|"]
                    for u in sorted(p["unpinned"], key=lambda u: (u["repo"], u["path"])):
                        n = next((v["newest"] for a, v in p["versions"].items() if a.lower() == u["action"].lower()), {})
                        W.append(f"| {_t(u['repo'])} | {_t(u['path'])} | `{_t(u['action'])}@{_t(u['ref'])}` | "
                                 + (f"`{_t(u['action'])}@{n['sha']}  # {_t(n['tag'])}` |" if n.get("sha") else "- |"))
                    W += ["", "Then:", ""] + _fragment(p) + [""]
            if by.get("look"):
                W += ["## Something is in the way", ""] + [
                    f"- `{_t(p['entry'])}` ({p['uses']} use(s)): {_t('; '.join(p['issues']), 800)}" for p in by["look"]] + [""]
            files["wildcards.md"] = "\n".join(W)
            L += ["The plan for the wildcard entries is in `wildcards.md`.", ""]
        files["report.md"] = "\n".join(L)

        # ---------- digest ----------
        counts = {k: len(v) for k, v in sec.items()}
        counts["drafts"] = len(live)
        bits = [f"{n} {label}" for n, label in (
            (len(urgent), "allowed action(s) breaking"),
            (counts["merge"], "to merge"), (counts["approve"], "to approve"),
            (counts["look"] + counts["unread"], "to look at"), (counts["drafts"], "upstream draft(s)")) if n]
        subject = f"[{short}] " + (", ".join(bits) or "nothing to do") + f" ({date})"
        plain = lambda p: re.sub(r"`|\\", "", _versions(p)).replace("→", "->")
        G = []
        if urgent:
            G += ["Allowed actions that stop working:"] + [f"  {_broken_line(k)}" for k in urgent] + [""]
        if canary and canary["conclusion"] not in ("success", "skipped", None):
            G += [f"The hourly check on main is failing: {canary['url']}", ""]
        for k, head in (("merge", "Ready to merge"), ("approve", "Proposed for approval"), ("look", "Needs a person"),
                        ("unread", "Could not be analysed")):
            if sec[k]:
                G.append(f"{head}:")
                for p in sec[k]:
                    G.append(f"  #{p['number']}{_new(p)} {plain(p)}"
                             + (" (not reviewed here, approved by " + ", ".join(p["approved_by"]) + ")"
                                if k == "merge" and _unreviewed(p) else ""))
                    if k in ("look", "unread"):
                        G.append(f"      {_t(p['why_list'][0], 160)}" + (f" (+{len(p['why_list']) - 1} more)" if len(p["why_list"]) > 1 else ""))
                G.append("")
        if private:
            G += ["Check before saying anything in public: " + ", ".join(sorted({d["action"] for d in private})), ""]
        if live:
            G += ["Drafts for upstream:"] + [f"  {d['target']}: {d['title']}" for d in live] + [""]
        if plans:
            G += [f"Wildcard entries: {wc.get('total', 0)} left, {wc.get('planned', 0)} planned; "
                  f"{wc.get('ready', 0)} can be replaced now, {wc.get('remove', 0)} are unused.", ""]
        if sec["code"]:
            G += ["Code changes waiting for a review: " + ", ".join(f"#{p['number']}" for p in sec["code"]), ""]
        if failures:
            G += ["This run is incomplete:"] + [f"  {_t(f, 200)}" for f in failures[:5]] + [""]
        if params.get("report_url"):
            G += [f"Report: {params['report_url']}", ""]
        digest = "\n".join(G) + "Nothing has been posted, approved or merged.\n"

        ns_name = f"allowlist_reports:{repo}@{run_id}"
        ns = data_store.use_namespace(ns_name)
        for k, v in {**files, "digest.txt": digest}.items():
            ns.set(k, v)
        # ---------- for Governor's Drafts card ----------
        ui = []
        for p in sec["approve"]:
            ui.append({"kind": "other", "number": p["number"], "title": f"Approval: {plain(p)}",
                       "url": f"https://github.com/{repo}/pull/{p['number']}", "body": _note(p), "labels": [],
                       "classification": "approve", "confidence": None, "why": "Every check in the gate passed.",
                       "checks": ["Read the change first. Replace @REVIEWER with your handle."]})
        for d in live:
            rel = [f"Check first: {x['url']}" for x in (d.get("existing") or [])[:3]]
            ui.append({"kind": "new_issue", "number": None, "title": f"{d['target']}: {d['title']}",
                       "url": f"https://github.com/{d['target']}/issues/new", "body": d["body"], "labels": [],
                       "classification": f"case {d['case']}", "confidence": None, "why": f"For PR #{d['pr']}.",
                       "checks": ["Replace @REVIEWER with your handle."] + rel})
            ui.append({"kind": "comment", "number": d["pr"], "title": f"Comment about {d['action']}",
                       "url": f"https://github.com/{repo}/pull/{d['pr']}", "body": d["comment"], "labels": [],
                       "classification": f"case {d['case']}", "confidence": None, "why": "Post after the issue.",
                       "checks": ["Put the new issue's link in place of ISSUE_LINK."]})
        review = [{"number": n, "url": f"https://github.com/{repo}/pull/{n}"} for n in sorted({d["pr"] for d in private})]

        return {"outputText": json.dumps({
            "drafts": ui, "security_review": review, "namespace": ns_name, "files": sorted(files), "subject": subject, "digest": digest,
            "has_news": has_news, "counts": counts, "state": state})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
