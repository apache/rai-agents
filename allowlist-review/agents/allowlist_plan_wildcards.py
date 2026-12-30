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

# allowlist_plan_wildcards
#
# Works through the entries in actions.yml that allow an action at ANY version
# ('*') and plans how to replace each with specific versions.
#
# The catch it plans around: with a wildcard, `uses: owner/action@v5` runs.
# Once only commits are listed, a tag runs only if the project locks it to an
# approved commit in actions.lock; otherwise the workflow fails to start. So
# removing a wildcard breaks every project that still uses a tag. Each entry
# gets one of four answers:
#
#   remove          no Apache project uses it: delete the entry
#   ready           every use found is pinned to a commit: replace it now with
#                   the newest release, and keep the commits in use for 12 weeks
#   projects_first  some projects use a tag or branch: they must pin first. The
#                   plan has the exact line each should use.
#   look            something stands in the way (archived, no release, the
#                   search was incomplete), and the plan says what
#
# A plan is not an approval. The versions it lists go in by pull request,
# where the repository's `verify` job rebuilds and checks each one.
#
# GitHub code search allows 10 requests a minute and sees only default
# branches. So each run takes a batch, oldest plan first, and the store keeps
# the rest.
#
# Inputs (inputText = JSON object):
#   repo, token, base_sha  (required)
#   org                    (optional, default: the owner of repo)
#   batch                  (optional, default 10) entries to work on this run
#   names                  (optional) only these entries
#
# Output (outputText = JSON): {counts, done_now, failed, namespace, patterns_now}
# Plans: allowlist_wildcards:{repo} / {entry}
#
# No LLM call.


async def run(input_dict, tools):
    import asyncio
    import json
    import re
    import time
    from datetime import datetime, timedelta, timezone
    from urllib.parse import quote

    import httpx

    AGENT_NAME = "allowlist_plan_wildcards"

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
        SHA = re.compile(r"[0-9a-f]{40}")
        MAX_FILES = 300
        try:
            params = json.loads(input_dict.get("inputText") or "")
        except Exception as e:
            return _err(f"inputText must be a JSON object: {e}")
        repo = (params.get("repo") or "").strip().strip("/")
        token = (params.get("token") or "").strip()
        base_sha = (params.get("base_sha") or "").strip()
        if not repo or not token or not base_sha:
            return _err("repo, token and base_sha are required")
        org = (params.get("org") or repo.split("/")[0]).strip()
        batch = int(params.get("batch") or 10)
        names = set(params.get("names") or [])
        pause = float(params.get("search_pause", 6.5))

        def _uses(text, entry):
            """Every use of an entry in a workflow: (action, ref, comment tag)."""
            prefix = entry[:-1] if entry.endswith("/*") else entry
            out = []
            for m in re.finditer(r"(?m)^[ \t]*(?:-[ \t]+)?['\"]?uses['\"]?:[ \t]*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@"
                                 r"([^\s'\"#]+)['\"]?[ \t]*(?:#[ \t]*(\S+))?", text):
                name = m.group(1)
                if name.lower() == prefix.lower() or (entry.endswith("/*") and name.lower().startswith(prefix.lower())):
                    out.append((name, m.group(2), m.group(3)))
            return out

        def _wildcards(text):
            """{entry: {sha: details}} for entries that have a '*' version."""
            out, name, ref = {}, None, None
            for line in text.splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m = re.match(r"^( *)(['\"]?)([^'\"]+?)\2:(?:\s+(.*))?$", re.sub(r"\s+#.*$", "", line.rstrip()))
                if not m:
                    continue
                ind, k, v = len(m.group(1)), m.group(3), (m.group(4) or "").strip().strip("'\"")
                if ind == 0:
                    name = k
                    out[name] = {}
                elif ind == 2 and name:
                    ref = k
                    out[name][ref] = {}
                elif ref:
                    out[name][ref][k] = v
            return {n: r for n, r in out.items() if "*" in r}

        def _semver(tag):
            m = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?", tag)
            return tuple(int(x or 0) for x in m.groups()) if m else None

        def _locked(lock, workflow, action):
            """The commit a project's actions.lock pins an action to in one workflow."""
            inside = False
            for ln in lock.splitlines():
                m = re.match(r"^ {4}['\"]?([^'\"]+?)['\"]?:\s*$", ln)
                if m:
                    inside = m.group(1) == workflow
                    continue
                m = re.match(r"^\s+-\s+['\"]?([^@'\"]+)@([0-9a-f]{40})['\"]?\s*$", ln)
                if inside and m and m.group(1).lower() == action.lower():
                    return m.group(2)
            return None

        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=15.0),
                                     follow_redirects=True) as client:
            memo = {}

            async def _get(path, params=None, raw=False):
                key = (path, json.dumps(params, sort_keys=True), raw)
                if key not in memo:
                    memo[key] = await _gh(client, path, token, params=params, raw=raw,
                                          accept="application/vnd.github.raw+json" if raw else None)
                return memo[key]

            async def _commit(up, ref):
                st, d = await _get(f"/repos/{up}/commits/{quote(ref, safe='/')}", {"per_page": 1})
                return d.get("sha") if st == 200 else None

            async def _find(entry):
                """Uses of an entry across the org, and whether that is all of them."""
                term = entry[:-1] if entry.endswith("/*") else entry
                hits, complete, page = {}, True, 1
                while True:
                    await asyncio.sleep(pause)
                    st, res = await _gh(client, "/search/code", token, params={
                        "q": f'"{term}" org:{org} language:YAML', "per_page": 100, "page": page})
                    if st != 200:
                        raise RuntimeError(f"code search: HTTP {st}")
                    complete = complete and not res.get("incomplete_results")
                    for it in res.get("items") or []:
                        r = it["repository"]["full_name"]
                        if r.lower() != repo.lower():
                            hits[(r, it["path"])] = 1
                    if page * 100 >= res.get("total_count", 0) or not res.get("items"):
                        break
                    if len(hits) >= MAX_FILES or page >= 10:
                        complete = False
                        break
                    page += 1
                uses = []
                sem = asyncio.Semaphore(4)

                async def one(r, p):
                    nonlocal complete
                    async with sem:
                        st, meta = await _get(f"/repos/{r}")
                        if st != 200:
                            complete = False
                            return
                        # Workflows don't run in an archived repository.
                        if meta.get("archived"):
                            return
                        st, text = await _get(f"/repos/{r}/contents/{quote(p, safe='/')}", raw=True)
                        if st != 200:
                            complete = complete and st == 404
                            return
                        for name, ref, tag in _uses(text, entry):
                            sha = ref if SHA.fullmatch(ref) else None
                            if not sha:
                                st, lock = await _get(f"/repos/{r}/contents/.github/workflows/actions.lock", raw=True)
                                sha = _locked(lock, p, name) if st == 200 else None
                            uses.append({"repo": r, "path": p, "action": name, "ref": ref, "sha": sha, "tag": tag})
                await asyncio.gather(*(one(*k) for k in list(hits)[:MAX_FILES]))
                return uses, complete

            async def _newest(up):
                """The newest release's (tag, commit), or the highest version tag."""
                st, rel = await _get(f"/repos/{up}/releases/latest")
                tag = rel.get("tag_name") if st == 200 else None
                if not tag:
                    st, tags = await _get(f"/repos/{up}/tags", {"per_page": 100})
                    ranked = sorted((t["name"] for t in (tags if st == 200 else []) if _semver(t["name"])),
                                    key=_semver)
                    tag = ranked[-1] if ranked else None
                return (tag, await _commit(up, "tags/" + tag)) if tag else (None, None)

            st, actions_yml = await _get(f"/repos/{repo}/contents/actions.yml", {"ref": base_sha}, raw=True)
            st2, patterns = await _get(f"/repos/{repo}/contents/approved_patterns.yml", {"ref": base_sha}, raw=True)
            if st != 200 or st2 != 200:
                return _err(f"could not read actions.yml and approved_patterns.yml at {base_sha[:12]}")
            entries = _wildcards(actions_yml)
            ns = data_store.use_namespace(f"allowlist_wildcards:{repo}")
            plans = {}
            for k in ns.list_keys() or []:
                if k not in entries:  # the wildcard is gone: this one is finished
                    ns.delete(k)
                    continue
                try:
                    plans[k] = json.loads(ns.get(k))
                except Exception:
                    pass
            todo = sorted((n for n in entries if not names or n in names),
                          key=lambda n: (plans.get(n, {}).get("checked_at", ""), n.lower()))[:batch]
            expires = (datetime.now(timezone.utc) + timedelta(weeks=12)).strftime("%Y-%m-%d")
            failed = {}

            for entry in todo:
                try:
                    uses, complete = await _find(entry)
                    issues, versions = [], {}
                    if not complete:
                        issues.append("the search did not see every use")
                    glob = entry.endswith("/*")
                    # Two spellings of one action are one action to GitHub. Keep the
                    # entry's own, or for an owner-wide entry the commonest.
                    uses.sort(key=lambda u: (u["repo"], u["path"], u["action"], u["ref"]))
                    spelled = {}
                    for u in uses:
                        spelled.setdefault(u["action"].lower(), []).append(u["action"])
                    actions = [max(sorted(set(v)), key=v.count) for _, v in sorted(spelled.items())] if glob else [entry]
                    for a in actions if uses else []:
                        up = "/".join(a.split("/")[:2])
                        st, meta = await _get(f"/repos/{up}")
                        if st != 200:
                            issues.append(f"{up} no longer exists")
                            continue
                        if meta.get("archived"):
                            issues.append(f"{up} is archived, so it gets no more fixes")
                        tag, sha = await _newest(up)
                        listed = entries.get(a, {})
                        cur = next((s for s, d in listed.items() if s != "*" and "keep" not in d and "expires_at" not in d), None)
                        mine = [u for u in uses if u["action"].lower() == a.lower()]
                        in_use = {}
                        for u in mine:
                            if u["sha"]:
                                in_use.setdefault(u["sha"], u["tag"] if SHA.fullmatch(u["ref"]) else u["ref"])
                        out = {}
                        if sha:
                            out[sha] = {"tag": tag}
                        elif cur:
                            out[cur] = {"tag": listed[cur].get("tag")}
                        else:
                            issues.append(f"{up} has no release or version tag to pin to")
                        for s, t in sorted(in_use.items()):
                            if s in out:
                                continue
                            if not await _commit(up, s):
                                issues.append(f"{a}@{s[:12]} is in use but not found upstream")
                                continue
                            ok = t and re.fullmatch(r"[\w./-]+", t) and await _commit(up, "tags/" + t) == s
                            out[s] = {"tag": t if ok else None, "expires_at": expires}
                        for s, d in listed.items():  # what is already listed stays
                            if s != "*" and s not in out:
                                out[s] = {"tag": d.get("tag"), "expires_at": d.get("expires_at") or expires}
                        versions[a] = {"newest": {"tag": tag, "sha": sha}, "entries": out}
                    unpinned = [u for u in uses if not u["sha"]]
                    status = ("look" if issues else "remove" if not uses else
                              "projects_first" if unpinned else "ready")
                    plan = {"entry": entry, "status": status, "issues": issues, "uses": len(uses),
                            "repos": sorted({u["repo"] for u in uses}), "unpinned": unpinned, "versions": versions,
                            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                    ns.set(entry, json.dumps(plan))
                    plans[entry] = plan
                    print(f"[{AGENT_NAME}] {entry}: {status}, {len(uses)} use(s) in {len(plan['repos'])} project(s)"
                          + (f"; {'; '.join(issues)}" if issues else ""), flush=True)
                except Exception as e:
                    failed[entry] = f"{type(e).__name__}: {e}"
                    print(f"[{AGENT_NAME}] {entry}: FAILED {failed[entry]}", flush=True)

        counts = {"total": len(entries), "planned": len(plans)}
        for p in plans.values():
            counts[p["status"]] = counts.get(p["status"], 0) + 1
        return {"outputText": json.dumps({
            "counts": counts, "done_now": [n for n in todo if n not in failed], "failed": failed,
            "namespace": f"allowlist_wildcards:{repo}",
            "patterns_now": len(re.findall(r"(?m)^\s*-\s+\S", patterns))})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
