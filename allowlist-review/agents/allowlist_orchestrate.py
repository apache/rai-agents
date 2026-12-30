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

# allowlist_orchestrate
#
# The single entry point. Does on a schedule what a maintainer does today by
# asking an agent to "sweep all PRs" in apache/infrastructure-actions:
#
#   allowlist_fetch_queue      snapshot the open PRs and sort them
#   allowlist_analyze_pr (xN)  review each PR that changes the allow list
#   allowlist_draft_upstream   draft issues for actions that fail for a reason
#   allowlist_check_nested     find allowed actions that use one that isn't
#   allowlist_plan_wildcards   plan the next batch of '*' replacements
#   allowlist_render_report    report, GraphQL batches, digest
#   allowlist_push_github      publish to outputRepo
#   allowlist_send_mail        mail the digest, if mailTo is set
#
# It never approves, merges, comments or opens an issue, and no agent here has
# code that could: it writes the report to outputRepo and mails the digest. Give it a
# read-only sourceToken so that is true of the credentials too.
#
# The review rules are the repository's own: the case table and precedents are
# read from .agents/skills/analyze-action-pr/SKILL.md on the default branch at
# the start of each run. A precedent added there is used on the next run. If
# the file can't be read the run stops.
#
# Inputs:
#   sourceRepo       (default apache/infrastructure-actions)
#   sourceToken      read-only GitHub token
#   outputRepo       PRIVATE repository for the report
#   outputToken      token that can push to outputRepo
#   outputDirectory  (default allowlist-review)
#   mode             sweep | wildcards | all (default all), or mailtest: send
#                    one test mail and do nothing else
#   prNumbers        (optional) comma-separated; only these PRs
#   force            (optional) "true": analyse again even if nothing changed
#   mailTo           (optional) comma-separated apache.org addresses; empty
#                    means no mail
#   mailFrom         the sender, required with mailTo
#   smtpUser, smtpPassword  (optional) account for the mail relay
#
# A mail goes out when there is news since the last run, or when the run
# failed. A run limited by prNumbers sends none. What counts as "the last run"
# moves on only once the mail is accepted, so news is not lost with a mail
# that failed.
#
# Output: outputText (short summary), email_subject, email_body, has_news,
#         run_health, mailed; drafts, security_review and warnings for Governor's
#         Drafts card
#
# No LLM call. The tier config is still loaded here, so that a missing
# variable stops the run at once, with the whole list.

import httpx


async def run(input_dict, tools):
    import asyncio
    import json
    import os
    import re
    import time
    from datetime import datetime, timezone

    import httpx

    AGENT_NAME = "allowlist_orchestrate"
    started = time.monotonic()
    health = {"broken": False, "degraded": False, "reasons": []}

    async def _stop(msg):
        print(f"[{AGENT_NAME}] STOPPED: {msg}", flush=True)
        health.update(broken=True, reasons=[msg])
        subject = f"[{source_repo.split('/')[-1]}] the allow-list review did not run"
        body = f"The allow-list review did not finish.\n\n{msg}\n"
        mailed = await _mail(subject, body)
        return {"outputText": f"Error: {msg}\n{mailed}".strip(), "email_subject": subject,
                "email_body": body, "has_news": True, "run_health": health, "mailed": mailed,
                "drafts": [], "security_review": [], "warnings": [msg]}

    def _get(name, default=""):
        return str(input_dict.get(name) or default).strip()

    source_repo = _get("sourceRepo", "apache/infrastructure-actions").strip("/")
    source_token = _get("sourceToken")
    output_repo, output_token = _get("outputRepo").strip("/"), _get("outputToken")
    output_dir = _get("outputDirectory", "allowlist-review").strip("/")
    mode = _get("mode", "all").lower()
    force = _get("force").lower() in ("true", "1", "yes")

    mail = {"to": _get("mailTo"), "from": _get("mailFrom"), "user": _get("smtpUser"),
            "password": str(input_dict.get("smtpPassword") or ""),
            "host": (os.environ.get("ALLOWLIST_SMTP_HOST") or "mail-relay.apache.org:587").strip()}
    mail_ok = False  # until the settings have been checked

    def _scrub(s):
        for secret in (source_token, output_token, mail["password"]):
            if len(secret) >= 8:
                s = s.replace(secret, "<REDACTED>")
        return re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", "<REDACTED>", s)

    async def _call(agent, payload):
        """Call a sub-agent and parse its JSON. A failure is raised with the
        agent's name, so nothing fails without a trace."""
        res = await gofannon_client.call(agent_name=agent, input_dict={"inputText": json.dumps(payload)})
        text = res.get("outputText") if isinstance(res, dict) else str(res)
        try:
            out = json.loads(text)
        except Exception:
            raise RuntimeError(f"{agent} returned no JSON: {_scrub(str(text))[:200]}")
        if not isinstance(out, dict) or out.get("error"):
            raise RuntimeError(f"{agent}: {_scrub(str(out.get('error') if isinstance(out, dict) else out))[:400]}")
        return out

    async def _mail(subject, body):
        """Send a mail if one is wanted. Returns a line saying what happened;
        a failure also goes into run_health. Never raises."""
        if not mail["to"]:
            return "Mail: none, mailTo is not set"
        if _get("prNumbers"):
            return "Mail: none, this run was limited to prNumbers"
        if not mail_ok:
            return "Mail: none, the mail settings were not usable"
        try:
            r = await _call("allowlist_send_mail", {**mail, "subject": subject, "body": _scrub(body)})
            if r["refused"]:
                raise RuntimeError(f"refused: {r['refused']}")
            return "Mail: accepted for " + ", ".join(r["sent"])
        except Exception as e:
            health["degraded"] = True
            health["reasons"].append(_scrub(f"the mail was not sent: {e}"))
            return "Mail: FAILED, " + _scrub(str(e))[:300]

    try:
        # ---------- check everything that can be checked first ----------
        if mail["to"]:
            try:
                await _call("allowlist_send_mail", {**mail, "check": True})
                mail_ok = True
            except Exception as e:
                return await _stop(f"mail settings: {e}")
        if mode == "mailtest":
            if not mail["to"]:
                return await _stop("mailtest needs mailTo and mailFrom")
            mailed = await _mail("[allow-list review] test mail",
                                 "This is a test of the allow-list review's mail settings. Nothing was reviewed.\n")
            return {"outputText": mailed, "email_subject": "", "email_body": "", "has_news": False,
                    "run_health": {**health, "broken": health["degraded"]}, "mailed": mailed,
                    "drafts": [], "security_review": [], "warnings": health["reasons"]}
        if mode not in ("sweep", "wildcards", "all"):
            return await _stop(f"mode is sweep, wildcards, all or mailtest, not {mode}")
        for label, r in (("sourceRepo", source_repo), ("outputRepo", output_repo)):
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", r):
                return await _stop(f"{label} must be owner/repo")
        if not source_token or not output_token:
            return await _stop("sourceToken and outputToken are required")
        if output_repo.lower() == source_repo.lower():
            return await _stop("outputRepo is the repository under review; the report needs a private one of its own")
        if not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", output_dir) or ".." in output_dir:
            return await _stop("outputDirectory is a plain relative path")
        try:
            only = [int(x) for x in re.split(r"[,\s]+", _get("prNumbers")) if x]
        except ValueError:
            return await _stop("prNumbers is a comma-separated list of numbers")
        missing = [f"ALLOWLIST_{t}_{k}" for t in ("HEAVY", "MEDIUM")
                   for k in ("PROVIDER", "MODEL", "MAX_TOKENS", "REASONING", "TEMPERATURE", "TIMEOUT")
                   if not (os.environ.get(f"ALLOWLIST_{t}_{k}") or "").strip()]
        if missing and mode != "wildcards":
            return await _stop("missing environment variables: " + ", ".join(missing)
                         + " (see agents/env/allowlist_orchestrate.env)")
        pr_concurrency = int(os.environ.get("ALLOWLIST_PR_CONCURRENCY") or 2)
        batch = int(os.environ.get("ALLOWLIST_WILDCARD_BATCH") or 10)

        async with httpx.AsyncClient(timeout=30.0) as client:
            async def _repo(r, tok):
                resp = await client.get(f"https://api.github.com/repos/{r}", headers={
                    "Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"})
                return resp.status_code, (resp.json() if resp.status_code == 200 else {})

            st, meta = await _repo(output_repo, output_token)
            if st != 200:
                return await _stop(f"outputRepo {output_repo}: HTTP {st}; it does not exist or the token cannot see it")
            if not (meta.get("permissions") or {}).get("push"):
                return await _stop(f"outputToken can read {output_repo} but not push to it")
            # The report can name a suspected problem before upstream knows.
            if not meta.get("private") and (os.environ.get("ALLOWLIST_PUBLIC_OUTPUT") or "").lower() != "true":
                return await _stop(f"{output_repo} is public, and reports can describe problems nobody has been told about "
                             "yet. Use a private repository, or set ALLOWLIST_PUBLIC_OUTPUT=true")
            st, meta = await _repo(source_repo, source_token)
            if st != 200:
                return await _stop(f"sourceRepo {source_repo}: HTTP {st}")
            if (meta.get("permissions") or {}).get("push"):
                health["reasons"].append("sourceToken can write to the repository under review; give it a read-only token")
                print(f"[{AGENT_NAME}] WARNING: {health['reasons'][-1]}", flush=True)
            branch = meta.get("default_branch") or "main"
            resp = await client.get(f"https://api.github.com/repos/{source_repo}/commits/{branch}", headers={
                "Authorization": f"Bearer {source_token}"})
            if resp.status_code != 200:
                return await _stop(f"could not read the head of {branch}: HTTP {resp.status_code}")
            head_sha = resp.json()["sha"]

            skill = None
            if mode != "wildcards":
                path = os.environ.get("ALLOWLIST_SKILL_PATH") or ".agents/skills/analyze-action-pr/SKILL.md"
                resp = await client.get(f"https://api.github.com/repos/{source_repo}/contents/{path}",
                                        params={"ref": head_sha}, headers={
                                            "Authorization": f"Bearer {source_token}",
                                            "Accept": "application/vnd.github.raw+json"})
                text = resp.text if resp.status_code == 200 else ""
                cases = re.search(r"(?ms)^### 3\. Classify.*?(?=^### )", text)
                rows = re.search(r"(?ms)^## Recent precedents\s*$(.*?)(?=^## |\Z)", text)
                if not cases:
                    return await _stop(f"no case table in {source_repo}/{path} (HTTP {resp.status_code}); the review rules "
                                 "live there, so this doesn't guess them")
                import hashlib
                skill = {"sha": hashlib.sha256(text.encode()).hexdigest()[:16], "cases": cases.group(0).strip(),
                         "precedents": [ln for ln in (rows.group(1) if rows else "").splitlines()
                                        if ln.startswith("|") and not re.match(r"^\|\s*(?:PR\s*\||-)", ln)]}

        now = datetime.now(timezone.utc)
        date, run_id = now.strftime("%Y-%m-%d"), now.strftime("%Y%m%dT%H%M%SZ")
        push_dir = f"{output_dir}/{date}-{run_id[9:13]}"
        print(f"[{AGENT_NAME}] {source_repo}@{head_sha[:12]}, mode {mode}, run {run_id}"
              + (f", {len(skill['precedents'])} precedents" if skill else ""), flush=True)
        failures, prs, drafts, wild = [], [], [], {}

        # ---------- the queue ----------
        if mode in ("sweep", "all"):
            try:
                q = await _call("allowlist_fetch_queue", {"repo": source_repo, "token": source_token,
                                                          "run_id": run_id, "pr_numbers": only})
            except Exception as e:
                return await _stop(f"the queue could not be read: {e}")
            if q.get("not_open"):
                failures.append("not open: " + ", ".join(f"#{n}" for n in q["not_open"]))
            ns = data_store.use_namespace(q["namespace"])
            prs = [json.loads(ns.get(f"pr-{n}")) for n in q["numbers"]]
            gate = asyncio.Semaphore(pr_concurrency)

            async def _review(p):
                p["analysis"] = None
                wanted = p["bucket"] in ("review", "merge_now", "triage") and p["kind"] != "code"
                if not wanted:
                    return
                async with gate:
                    try:
                        p["analysis"] = await _call("allowlist_analyze_pr", {
                            "repo": source_repo, "token": source_token, "base_sha": q["base_sha"],
                            "pr": p, "skill": skill, "force": force})
                    except Exception as e:
                        p["analysis"] = {"error": str(e) or type(e).__name__}
                        failures.append(f"#{p['number']} was not analysed: {e}")
                        return
                    if any(c["case"] in ("A", "B", "C", "E", "F")
                           for c in p["analysis"]["judgement"]["cases"]):
                        try:
                            d = await _call("allowlist_draft_upstream", {
                                "repo": source_repo, "token": source_token, "analysis": p["analysis"]})
                            drafts.extend(d["drafts"])
                        except Exception as e:
                            failures.append(f"#{p['number']}: nothing drafted: {e}")

            await asyncio.gather(*(_review(p) for p in prs))
            # Two PRs can lead to the same request upstream; keep one.
            drafts = list({(d.get("target"), d["case"], d["status"], d["action"] if d["status"] != "draft" else ""): d
                           for d in drafts}.values())

        # ---------- the list itself ----------
        nested = {}
        if mode in ("sweep", "all") and not only:
            try:
                nested = await _call("allowlist_check_nested", {"repo": source_repo, "token": source_token,
                                                                "base_sha": head_sha})
            except Exception as e:
                failures.append(f"the list was not checked for nested actions: {e}")

        # ---------- the wildcards ----------
        if mode in ("wildcards", "all") and not only:
            try:
                wild = await _call("allowlist_plan_wildcards", {"repo": source_repo, "token": source_token,
                                                                "base_sha": head_sha, "batch": batch})
                for k, v in (wild.get("failed") or {}).items():
                    failures.append(f"wildcard {k}: {v}")
            except Exception as e:
                failures.append(f"the wildcard plan failed: {e}")

        # ---------- report ----------
        url = f"https://github.com/{output_repo}/tree/HEAD/{push_dir}"
        rep = await _call("allowlist_render_report", {
            "repo": source_repo, "run_id": run_id, "date": date, "prs": prs, "drafts": drafts,
            "wildcards": wild, "nested": nested, "failures": failures, "report_url": url,
            "mode": mode})
        files = data_store.use_namespace(rep["namespace"])
        unpushed = []
        meta_yml = "\n".join([
            f"source: {source_repo}", f"commit: {head_sha}", f"run_id: {run_id}", f"mode: {mode}",
            f"skill_sha256_16: {skill['sha'] if skill else 'null'}",
            f"model_heavy: {os.environ.get('ALLOWLIST_HEAVY_MODEL') or 'null'}",
            f"model_medium: {os.environ.get('ALLOWLIST_MEDIUM_MODEL') or 'null'}",
            f"failures: {len(failures)}", f"run_seconds: {time.monotonic() - started:.0f}",
            "reviewed_by: UNSET", ""])
        for name, content in [(n, files.get(n)) for n in rep["files"]] + [("metadata.yml", meta_yml)]:
            res = await gofannon_client.call(agent_name="allowlist_push_github", input_dict={
                "inputText": json.dumps({"repo": output_repo, "token": output_token,
                                         "directory": push_dir, "filename": name}),
                "commitMessage": f"Allow-list review {date}: {name}", "fileContents": _scrub(content or "")})
            try:
                pushed = bool(json.loads(res.get("outputText") or "").get("content"))
            except Exception:
                pushed = False
            if not pushed:
                unpushed.append(name)
                print(f"[{AGENT_NAME}] NOT pushed: {name}: {_scrub(str(res))[:300]}", flush=True)
        body = rep["digest"]
        if unpushed:
            health["reasons"].append("not published: " + ", ".join(unpushed))
            body = (f"Not published to {output_repo}: {', '.join(unpushed)}. The files are in the data store, "
                    f"namespace {rep['namespace']}.\n\n" + body)

        health["reasons"] += failures
        health["degraded"] = bool(failures or unpushed)
        news = bool(rep["has_news"] or unpushed)
        mailed = await _mail(rep["subject"], body) if news else "Mail: none, nothing new since the last run"
        # Only now is this run what the next one is compared with. After a
        # mail or a push that failed, the next run reports the same news again.
        if not only and not unpushed and not mailed.startswith("Mail: FAILED"):
            data_store.use_namespace(f"allowlist_state:{source_repo}").set("last", json.dumps(rep["state"]))
        health["broken"] = bool(unpushed and "report.md" in unpushed) or bool(
            prs and all((p.get("analysis") or {}).get("error") for p in prs if p.get("analysis") is not None)
            and any(p.get("analysis") for p in prs))
        c = rep["counts"]
        summary = [rep["subject"], f"Report: {url}" if not unpushed else "Report: not fully published",
                   f"Analysed: {sum(1 for p in prs if p.get('analysis') and not p['analysis'].get('error'))} PR(s), "
                   f"{sum(1 for p in prs if (p.get('analysis') or {}).get('cached'))} unchanged since an earlier run",
                   f"Waiting or code review: {c['waiting'] + c['code']}",
                   mailed,
                   f"Wall time: {(time.monotonic() - started) / 60:.0f} min"]
        if health["reasons"]:
            summary += ["Problems:"] + [f"  - {r[:200]}" for r in health["reasons"][:5]]
        return {"outputText": "\n".join(summary), "email_subject": rep["subject"], "email_body": body,
                "has_news": news, "run_health": health, "mailed": mailed,
                "drafts": rep["drafts"], "security_review": rep["security_review"], "warnings": health["reasons"]}
    except Exception as e:
        return await _stop(_scrub(f"{type(e).__name__}: {e}"))
