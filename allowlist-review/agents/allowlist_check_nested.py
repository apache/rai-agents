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

# allowlist_check_nested
#
# Checks the allow list against itself. An allowed action often uses other
# actions, and each of those has to be allowed too, at that exact commit. When
# one of them expires first, the outer action stops working in every project
# that uses it, and nothing about the outer action's own entry looks wrong.
#
# That happened on 2026-12-14: carabiner-dev/actions/ampel/verify v1.2.9
# expired while sbt/setup-sbt v1.5.11 to v1.6.1 still used it, and about 26
# repositories depended on them. A sweep of open PRs sees this only if a PR
# for the outer action happens to be open. This looks at every entry.
#
# For each version in actions.yml that has not expired, it follows `uses:`
# through every level and reports each nested version that is
#   missing    not on the list now
#   expiring   on the list, but gone before the version that needs it
#
# This reads the repository's files, not the organisation's live setting.
# Infra copies one to the other, and the copy can lag, so "missing" means
# "fails once the setting catches up" and may not be visible yet.
#
# An action's source at a commit never changes, so it is fetched once, ever.
#
# Inputs (inputText = JSON object):
#   repo, token, base_sha  (required)
#   org        (optional, default: the owner of repo)
#   searches   (optional, default 12) code searches for affected projects
#
# Output (outputText = JSON):
#   {checked, unreadable, problems: [{action, sha, tag, status, expires_at,
#    needed_by: [{name, sha, tag, expires_at, via}], projects, projects_complete}],
#    canary}
# Cache: allowlist_nested / {action}@{sha}
#
# No LLM call.


async def run(input_dict, tools):
    import asyncio
    import json
    import re
    import time
    from datetime import datetime, timezone
    from urllib.parse import quote

    import httpx

    AGENT_NAME = "allowlist_check_nested"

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
        NAME = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+"
        TRUSTED = ("actions/", "github/", "apache/")
        FOREVER = "9999-12-31"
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
        searches = int(params.get("searches", 12))
        pause = float(params.get("search_pause", 6.5))
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        def _entries(text):
            """actions.yml as {name: {ref: {tag, expires_at, keep}}}."""
            out, name, ref = {}, None, None
            for line in text.splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m = re.match(r"^( *)(['\"]?)([^'\"]+?)\2:(?:\s+(.*))?$", re.sub(r"\s+#.*$", "", line.rstrip()))
                if not m:
                    continue
                ind, k, v = len(m.group(1)), m.group(3), (m.group(4) or "").strip().strip("'\"")
                if ind == 0:
                    name, ref = k, None
                    out[name] = {}
                elif ind == 2 and name:
                    ref = k
                    out[name][ref] = {}
                elif ref:
                    out[name][ref][k] = v
            return out

        def _steps(text):
            """The part of an action.yml that runs. Descriptions often hold an
            example `uses:` line, which is not a use."""
            m = re.search(r"(?ms)^['\"]?(?:runs|jobs)['\"]?:.*?(?=^[^\s#]|\Z)", text or "")
            return m.group(0) if m else text or ""

        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=15.0),
                                     follow_redirects=True) as client:
            st, text = await _gh(client, f"/repos/{repo}/contents/actions.yml", token, params={"ref": base_sha},
                                 accept="application/vnd.github.raw+json", raw=True)
            st2, pat = await _gh(client, f"/repos/{repo}/contents/approved_patterns.yml", token,
                                 params={"ref": base_sha}, accept="application/vnd.github.raw+json", raw=True)
            if st != 200 or st2 != 200:
                return _err(f"could not read actions.yml and approved_patterns.yml at {base_sha[:12]}")
            entries = _entries(text)
            patterns = {m.group(1).lower() for m in re.finditer(r"(?m)^\s*-\s+['\"]?([^\s'\"#]+)", pat)}
            # As in gateway.py: `keep` outranks expires_at, and an entry is
            # removed on its date, not after it.
            def _end(d):
                return FOREVER if d.get("keep", "").lower() == "true" else d.get("expires_at") or FOREVER

            dates = {f"{n}@{r}".lower(): _end(d)
                     for n, refs in entries.items() for r, d in refs.items()}

            def _until(name, ref):
                """The last day a version is allowed, or None if it isn't."""
                n, full = name.lower(), f"{name}@{ref}".lower()
                if n.startswith(TRUSTED) or f"{n}@*" in patterns:
                    return FOREVER
                parts = n.split("/")
                if any(f"{'/'.join(parts[:i])}/*@*" in patterns for i in range(1, len(parts))):
                    return FOREVER
                if full not in patterns and full not in dates:
                    return None
                until = dates.get(full, FOREVER)
                return until if until > today else None

            cache = data_store.use_namespace("allowlist_nested")
            gate, unreadable, inflight = asyncio.Semaphore(6), set(), {}

            async def _fetch(name, ref):
                """The (action, ref, tag) list a version uses; None if unreadable."""
                key = f"{name}@{ref}"
                pinned = re.fullmatch(r"[0-9a-f]{40}", ref)
                if pinned:
                    try:
                        hit = json.loads(cache.get(key) or "null")
                    except Exception:
                        hit = None
                    if hit is not None:
                        return hit
                up, sub = "/".join(name.split("/")[:2]), "/".join(name.split("/")[2:])
                paths = [sub] if sub.endswith((".yml", ".yaml")) else [
                    f"{sub}/{f}".lstrip("/") for f in ("action.yml", "action.yaml", "Dockerfile")]
                src = None
                async with gate:
                    for p in paths:
                        s, t = await _gh(client, f"/repos/{up}/contents/{quote(p, safe='/')}", token,
                                         params={"ref": ref}, accept="application/vnd.github.raw+json", raw=True)
                        if s == 200:
                            src = "" if p.endswith("Dockerfile") else t
                            break
                        if s != 404:
                            break
                if src is None:
                    unreadable.add(key)
                    return None
                out = [[m.group(1), m.group(2), m.group(3)] for m in re.finditer(
                    rf"(?m)^[ \t]*(?:-[ \t]+)?['\"]?uses['\"]?:[ \t]*['\"]?({NAME})@([^\s'\"#]+)['\"]?[ \t]*(?:#[ \t]*(\S+))?", _steps(src))]
                if pinned:
                    cache.set(key, json.dumps(out))
                return out

            async def _nested(name, ref):
                key = f"{name}@{ref}"
                if key not in inflight:
                    inflight[key] = asyncio.ensure_future(_fetch(name, ref))
                return await inflight[key]

            problems = {}

            async def _follow(root, name, ref, via, seen):
                for n, r, tag in await _nested(name, ref) or []:
                    key = f"{n}@{r}"
                    if key in seen or n.lower().startswith(TRUSTED):
                        continue
                    seen.add(key)
                    until = _until(n, r)
                    if until is None or until < root["until"]:
                        p = problems.setdefault(key, {"action": n, "sha": r, "tag": tag, "expires_at": until,
                                                      "status": "expiring" if until else "missing", "needed_by": []})
                        p["needed_by"].append({"name": root["name"], "sha": root["sha"], "tag": root["tag"], "via": via,
                                               "expires_at": None if root["until"] == FOREVER else root["until"]})
                    await _follow(root, n, r, via + [key], seen)

            roots = []
            for n, refs in entries.items():
                for r, d in refs.items():
                    until = _end(d)
                    if re.fullmatch(r"[0-9a-f]{40}", r) and re.fullmatch(NAME, n) and until > today:
                        roots.append({"name": n, "sha": r, "tag": d.get("tag"), "until": until})
            await asyncio.gather(*(_follow(x, x["name"], x["sha"], [], set()) for x in roots))

            # A root that is itself only there to serve another is reported
            # through the outermost action, which is what projects use.
            for p in problems.values():
                inner = {v for q in p["needed_by"] for v in q["via"]}
                outer = [q for q in p["needed_by"] if f"{q['name']}@{q['sha']}" not in inner]
                p["needed_by"] = sorted(outer or p["needed_by"], key=lambda q: (q["name"], q["tag"] or ""))
            out = sorted(problems.values(), key=lambda p: (p["expires_at"] or "", p["action"]))

            # ---------- who is affected ----------
            found, used = {}, 0
            for p in out:
                p["projects"], p["projects_complete"] = [], True
                for q in p["needed_by"]:
                    if q["sha"] not in found:
                        if used >= searches:
                            p["projects_complete"] = False
                            continue
                        used += 1
                        await asyncio.sleep(pause)
                        s, res = await _gh(client, "/search/code", token, params={
                            "q": f'"{q["sha"]}" org:{org} language:YAML', "per_page": 100})
                        found[q["sha"]] = (sorted({i["repository"]["full_name"] for i in res.get("items") or []} - {repo}),
                                           not res.get("incomplete_results") and res.get("total_count", 0) <= 100) \
                            if s == 200 else ([], False)
                    p["projects"] = sorted(set(p["projects"]) | set(found[q["sha"]][0]))
                    p["projects_complete"] = p["projects_complete"] and found[q["sha"]][1]

            # ---------- the repository's own hourly check ----------
            canary = None
            s, runs = await _gh(client, f"/repos/{repo}/actions/workflows/check-for-transitive-failures.yml/runs",
                                token, params={"branch": "main", "status": "completed", "per_page": 1})
            if s == 200 and runs.get("workflow_runs"):
                w = runs["workflow_runs"][0]
                canary = {"conclusion": w.get("conclusion"), "url": w.get("html_url"), "at": w.get("updated_at")}

        # A listed entry with no action.yml at its root is a collection used by
        # sub-path (slsa-framework/actions); only a nested one that can't be
        # read is worth saying.
        unreadable -= {f"{x['name']}@{x['sha']}" for x in roots}
        n_missing = sum(p["status"] == "missing" for p in out)
        print(f"[{AGENT_NAME}] {len(roots)} versions: {n_missing} nested version(s) missing, "
              f"{len(out) - n_missing} expiring too soon, {len(unreadable)} unreadable", flush=True)
        return {"outputText": json.dumps({"checked": len(roots), "unreadable": sorted(unreadable),
                                          "problems": out, "canary": canary})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
