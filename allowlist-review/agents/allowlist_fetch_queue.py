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

# allowlist_fetch_queue
#
# Snapshots the open pull requests of the allow-list repository
# (apache/infrastructure-actions) and sorts each into a bucket. This is steps
# 1 and 2 of that repository's sweep-open-prs skill, in code: the buckets
# depend only on fields GitHub returns, so no model is asked.
#
# Two states are not verdicts and are asked for again before sorting, as the
# skill says: mergeability UNKNOWN (GitHub is recomputing it) and a check that
# is still running. Whatever has not settled after the retries goes to
# "recheck".
#
# Buckets:
#   merge_now      green, approved on its current commit, CLEAN
#   review         green, waiting for an approval; allowlist_analyze_pr and its
#                  gate decide whether to propose one
#   triage         a check failed, or GitHub reports something unexpected
#   code_review    green, but a code change: needs an ordinary review
#   blocked_author changes were requested
#   conflicting    needs a rebase
#   recheck        not settled yet
#   draft          draft PR
#
# Kinds:
#   allowlist_bump   dependabot, touches only the generated composite action
#   allowlist_manual a person's PR, touches only allow-list files
#   allowlist_mixed  touches allow-list files and others
#   workflow_bump    dependabot, only workflow / action files
#   lock_bump        dependabot, only lock files
#   code             anything else
#
# Inputs (inputText = JSON object):
#   repo        (required) owner/repo
#   token       (required) GitHub token, read-only is enough (GraphQL needs one)
#   run_id      (required) names the snapshot namespace
#   pr_numbers  (optional) only these PRs
#   settle_waits (optional) seconds to wait before each re-query, default [20, 60]
#
# Output (outputText = JSON): {repo, base_sha, namespace, count, buckets, unsettled}
# Records: allowlist_queue:{repo}@{run_id} / pr-{number}
#
# No LLM call.


async def run(input_dict, tools):
    import asyncio
    import json
    import re
    import time

    import httpx

    AGENT_NAME = "allowlist_fetch_queue"

    def _err(msg):
        return {"outputText": json.dumps({"error": msg})}

    try:
        # --- github (shared; tests/test_shared_blocks.py keeps the copies identical) ---
        _API = "https://api.github.com"

        async def _gh(client, path, token, params=None, accept=None, raw=False,
                      method="GET", body=None):
            """One GitHub API request. Returns (status, data); data is text
            when raw. Waits out rate limits up to 5 minutes and retries
            transport errors and 5xx. Any other status goes to the caller."""
            headers = {"Accept": accept or "application/vnd.github+json",
                       "X-GitHub-Api-Version": "2022-11-28"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            last = None
            for attempt in range(5):
                try:
                    resp = await client.request(method, _API + path, headers=headers,
                                                params=params, json=body)
                except httpx.HTTPError as e:
                    last = f"{type(e).__name__}: {e}"
                    await asyncio.sleep(min(2 ** attempt, 20))
                    continue
                limited = resp.status_code == 429 or (
                    resp.status_code == 403
                    and (resp.headers.get("x-ratelimit-remaining") == "0"
                         or resp.headers.get("retry-after")
                         or "rate limit" in resp.text[:500].lower()))
                if limited:
                    wait = resp.headers.get("retry-after")
                    if not wait and resp.headers.get("x-ratelimit-reset"):
                        wait = int(resp.headers["x-ratelimit-reset"]) - int(time.time()) + 2
                    wait = max(1, int(wait or 60))
                    last = f"rate limited, reset in {wait}s"
                    if wait > 300:
                        break
                    print(f"[{AGENT_NAME}] {last}; waiting", flush=True)
                    await asyncio.sleep(wait)
                    continue
                if resp.status_code >= 500:
                    last = f"HTTP {resp.status_code}"
                    await asyncio.sleep(min(2 ** attempt, 20))
                    continue
                if raw:
                    return resp.status_code, resp.text
                try:
                    return resp.status_code, resp.json()
                except ValueError:
                    return resp.status_code, None
            raise RuntimeError(f"GitHub {method} {path} failed: {last}")
        # --- end github ---
        ALLOWLIST_FILES = {
            "actions.yml",
            "approved_patterns.yml",
            ".github/actions/for-dependabot-triggered-reviews/action.yml",
        }
        COMPOSITE = ".github/actions/for-dependabot-triggered-reviews/action.yml"
        LOCK_NAMES = {"uv.lock", "package-lock.json", "poetry.lock", "yarn.lock", "pnpm-lock.yaml"}

        def _kind(author, files, complete):
            """What sort of PR this is. A file list that may be short is
            never given a kind that can lead to a proposed approval."""
            fs = set(files)
            bot = author in ("dependabot", "dependabot[bot]")
            touches = fs & ALLOWLIST_FILES
            if not complete or not fs:
                return "allowlist_mixed" if touches else "code"
            if touches:
                if bot and fs == {COMPOSITE}:
                    return "allowlist_bump"
                return "allowlist_manual" if fs <= ALLOWLIST_FILES else "allowlist_mixed"
            if bot and all(f.rsplit("/", 1)[-1] in LOCK_NAMES for f in fs):
                return "lock_bump"
            if bot and all(f.startswith(".github/workflows/") or f.endswith(("action.yml", "action.yaml"))
                           for f in fs):
                return "workflow_bump"
            return "code"

        def _checks(nodes):
            """Split the rollup into failed and unfinished checks.

            A CheckRun has no conclusion until its status is COMPLETED, so
            status is read first. `approval` is a commit status: PENDING is
            its normal state on an unreviewed allow-list PR, only ERROR and
            FAILURE are failures. An `approval` check RUN that failed is left
            over from the old gate."""
            failed, running, notes, verify = [], [], [], []
            for c in nodes:
                if c.get("__typename") == "CheckRun":
                    name = c.get("name") or "?"
                    state = c.get("status") if c.get("status") != "COMPLETED" else c.get("conclusion")
                    url, cid = c.get("detailsUrl"), c.get("databaseId")
                    if name == "approval" and state == "FAILURE":
                        notes.append("a failed `approval` check run is left over from the old gate; "
                                     "rebase the PR to replace it")
                        continue
                else:
                    name, state = c.get("context") or "?", c.get("state")
                    url, cid = c.get("targetUrl"), None
                    if name == "approval" and state in ("PENDING", "EXPECTED"):
                        continue
                item = {"name": name, "state": state, "url": url, "id": cid}
                if name == "verify" and state != "SKIPPED":
                    verify.append(item)
                if state in ("SUCCESS", "NEUTRAL", "SKIPPED"):
                    continue
                if state in ("QUEUED", "IN_PROGRESS", "PENDING", "EXPECTED", "WAITING", "REQUESTED", None):
                    running.append(item)
                else:
                    failed.append(item)
            return failed, running, notes, verify

        def _record(n):
            commit = ((((n.get("commits") or {}).get("nodes") or [{}])[0] or {}).get("commit") or {})
            contexts = (commit.get("statusCheckRollup") or {}).get("contexts") or {}
            checks = contexts.get("nodes") or []
            failed, running, notes, verify = _checks(checks)
            if (contexts.get("pageInfo") or {}).get("hasNextPage"):
                failed.append({"name": "(more than 100 checks; not all were read)", "state": "UNREAD"})
            files = [f["path"] for f in (n.get("files") or {}).get("nodes") or [] if f.get("path")]
            complete = len(files) == (n.get("changedFiles") or 0)
            author = (n.get("author") or {}).get("login") or "ghost"
            head = n.get("headRefOid") or ""
            approvals = [r for r in (n.get("latestOpinionatedReviews") or {}).get("nodes") or []
                         if r.get("state") == "APPROVED"]
            rec = {
                "number": n["number"], "id": n.get("id"), "title": n.get("title") or "",
                "url": n.get("url"), "author": author, "body": (n.get("bodyText") or "")[:2000],
                "draft": bool(n.get("isDraft")), "head_sha": head, "base": n.get("baseRefName"),
                "updated_at": n.get("updatedAt"), "created_at": n.get("createdAt"),
                "mergeable": n.get("mergeable"), "merge_state": n.get("mergeStateStatus"),
                "review": n.get("reviewDecision"), "files": files, "files_complete": complete,
                "approved_by": sorted({(r.get("author") or {}).get("login") or "?" for r in approvals}),
                "approved_head": any(((r.get("commit") or {}).get("oid") == head) for r in approvals),
                "failed": failed, "running": running, "notes": notes, "verify": verify,
                "checks_seen": len(checks),
                "kind": _kind(author, files, complete),
            }
            return rec

        def _settled(r):
            return r["mergeable"] != "UNKNOWN" and r["merge_state"] != "UNKNOWN" \
                and not r["running"] and r["checks_seen"] > 0

        def _bucket(r):
            if r["draft"]:
                return "draft", "draft PR"
            if r["mergeable"] == "CONFLICTING":
                return "conflicting", "needs a rebase first"
            if r["review"] == "CHANGES_REQUESTED":
                return "blocked_author", "changes were requested"
            if r["failed"]:
                return "triage", "not green: " + ", ".join(
                    f"{c['name']}={c['state']}" for c in r["failed"])
            if not _settled(r):
                what = ", ".join(c["name"] for c in r["running"]) or (
                    "no checks yet" if not r["checks_seen"] else "mergeability")
                return "recheck", f"not settled yet: {what}"
            if r["review"] == "APPROVED":
                if not r["approved_head"]:
                    return "review", "approved, but on an older commit; the current one needs a look"
                if r["merge_state"] == "CLEAN":
                    return "merge_now", "green and approved"
                return "triage", f"green and approved, but GitHub reports {r['merge_state']}"
            if r["kind"] == "code":
                return "code_review", "a code change; needs an ordinary review"
            return "review", "green, waiting for an approval"

        try:
            params = json.loads(input_dict.get("inputText") or "")
        except Exception as e:
            return _err(f"inputText must be a JSON object: {e}")
        if not isinstance(params, dict):
            return _err("inputText must be a JSON object")
        repo = (params.get("repo") or "").strip().strip("/")
        token = (params.get("token") or "").strip()
        run_id = (params.get("run_id") or "").strip()
        only = {int(x) for x in params.get("pr_numbers") or []}
        waits = params.get("settle_waits")
        waits = [20, 60] if waits is None else waits
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            return _err("repo is owner/repo")
        if not token or not run_id:
            return _err("token and run_id are required")
        owner, name = repo.split("/")

        NODE = """
          id number title url bodyText isDraft createdAt updatedAt headRefOid baseRefName
          mergeable mergeStateStatus reviewDecision changedFiles author{login}
          files(first:100){nodes{path}}
          latestOpinionatedReviews(first:50){nodes{state author{login} commit{oid}}}
          commits(last:1){nodes{commit{statusCheckRollup{contexts(first:100){
            pageInfo{hasNextPage}
            nodes{__typename
              ...on CheckRun{name status conclusion databaseId detailsUrl}
              ...on StatusContext{context state targetUrl}}}}}}}"""
        LIST_Q = ("query($owner:String!,$name:String!,$cursor:String){repository(owner:$owner,name:$name){"
                  "defaultBranchRef{name target{oid}} pullRequests(first:20,states:OPEN,after:$cursor,"
                  "orderBy:{field:CREATED_AT,direction:DESC}){pageInfo{hasNextPage endCursor} nodes{"
                  + NODE + "}}}}")
        ONE_Q = ("query($owner:String!,$name:String!,$n:Int!){repository(owner:$owner,name:$name){"
                 "pullRequest(number:$n){" + NODE + "}}}")

        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=15.0),
                                     follow_redirects=True) as client:
            async def _gql(query, variables):
                status, data = await _gh(client, "/graphql", token, method="POST",
                                         body={"query": query, "variables": variables})
                if status != 200 or not isinstance(data, dict):
                    raise RuntimeError(f"GraphQL HTTP {status}")
                if data.get("errors"):
                    raise RuntimeError("GraphQL: " + "; ".join(
                        e.get("message", "") for e in data["errors"])[:300])
                node = (data.get("data") or {}).get("repository")
                if not node:
                    raise RuntimeError(f"{repo} not found, or the token cannot see it")
                return node

            records, cursor, base_sha, default = {}, None, None, None
            while True:
                node = await _gql(LIST_Q, {"owner": owner, "name": name, "cursor": cursor})
                ref = node.get("defaultBranchRef") or {}
                base_sha = base_sha or (ref.get("target") or {}).get("oid")
                default = default or ref.get("name")
                conn = node["pullRequests"]
                for n in conn["nodes"]:
                    if not only or n["number"] in only:
                        records[n["number"]] = _record(n)
                if not conn["pageInfo"]["hasNextPage"]:
                    break
                cursor = conn["pageInfo"]["endCursor"]

            for wait in waits:
                todo = [num for num, r in records.items()
                        if not _settled(r) and not r["draft"] and r["mergeable"] != "CONFLICTING"]
                if not todo:
                    break
                print(f"[{AGENT_NAME}] not settled: {todo}; asking again in {wait}s", flush=True)
                await asyncio.sleep(wait)
                for num in todo:
                    node = await _gql(ONE_Q, {"owner": owner, "name": name, "n": num})
                    if node.get("pullRequest"):
                        records[num] = _record(node["pullRequest"])

        # A PR against another branch does not change the allow list.
        for r in records.values():
            r["bucket"], r["why"] = _bucket(r)
            if r["base"] != default and r["bucket"] in ("review", "merge_now"):
                r["bucket"], r["why"] = "triage", f"targets {r['base']}, not {default}"

        # Dependabot's newer bump of the same action replaces the older one.
        newest = {}
        for num in sorted(records):
            m = re.search(r"\b[Bb]ump (\S+) from \S+ to \S+(?: in (\S+))?", records[num]["title"])
            if m and records[num]["author"].startswith("dependabot"):
                key = (m.group(1), m.group(2))
                if key in newest:
                    records[newest[key]]["superseded_by"] = num
                newest[key] = num

        ns_name = f"allowlist_queue:{repo}@{run_id}"
        ns = data_store.use_namespace(ns_name)
        try:
            ns.clear()
        except Exception:
            pass
        for num, r in records.items():
            ns.set(f"pr-{num}", json.dumps(r))
        buckets = {}
        for num, r in sorted(records.items()):
            buckets.setdefault(r["bucket"], []).append(num)
        missing = sorted(only - set(records))
        print(f"[{AGENT_NAME}] {len(records)} open PR(s) at {repo}@{(base_sha or '')[:12]}: "
              + "; ".join(f"{b} {ns_}" for b, ns_ in sorted(buckets.items())), flush=True)
        return {"outputText": json.dumps({
            "repo": repo, "base_sha": base_sha, "default_branch": default, "namespace": ns_name,
            "count": len(records), "numbers": sorted(records), "buckets": buckets,
            "not_open": missing})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
