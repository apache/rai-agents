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

"""
gha_action_health

Identifies GitHub Actions dependencies with low bus factor: few active
maintainers, abandoned repos, or single-contributor dominance. Named
after the "Weekend at Bernies" pattern where a project appears alive
but its maintainers have moved on.

Reads action references from ci-publishing-detail or ci-workflows,
deduplicates to unique third-party action repos, and queries the
GitHub API for contributor and commit recency data.

Inputs:
  github_owner  — org to analyze (e.g. "apache")
  read_pat      — GitHub PAT for API calls
"""

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx


async def run(input_dict, tools):
    mcpc = {url: RemoteMCPClient(remote_url=url) for url in tools.keys()}
    http_client = httpx.AsyncClient(timeout=15)
    try:
        import asyncio
        import json
        import re
        from collections import defaultdict
        from datetime import datetime, timezone

        github_owner = input_dict.get("github_owner", "apache")
        read_pat = input_dict.get("read_pat", "")
        rescan = str(input_dict.get("rescan", "false")).lower().strip() in ("true", "1", "yes")

        print(f"Action health analysis for {github_owner}", flush=True)

        if not read_pat:
            return {"outputText": json.dumps({
                "error": "read_pat is required for GitHub API calls"})}

        # ── Check cache first — skip if data already exists ──
        action_health_ns = data_store.use_namespace(f"ci-action-health:{github_owner}")
        if not rescan:
            cached_report = None
            try:
                cached_report = action_health_ns.get("latest_report")
            except Exception:
                pass
            if cached_report and isinstance(cached_report, str) and len(cached_report) > 100:
                print(f"  Using cached report ({len(cached_report)} chars)", flush=True)
                return {"outputText": cached_report}

        github_headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {read_pat}",
        }

        # ASF-exempt orgs — actions from these don't need Bernie checks
        EXEMPT_ORGS = {"actions", "github", "apache"}

        # ── Collect all action references from cached YAML ──
        wf_ns = data_store.use_namespace(f"ci-workflows:{github_owner}")
        all_keys = wf_ns.list_keys()
        prefetch_keys = [k for k in all_keys if k.startswith("__prefetch__:")]
        prefetch_data = wf_ns.get_many(prefetch_keys) if prefetch_keys else {}

        # Build YAML key list from prefetch metadata
        yaml_keys = []
        for pk, meta in prefetch_data.items():
            repo_name = pk.replace("__prefetch__:", "")
            if not meta or not isinstance(meta, dict) or not meta.get("complete"):
                continue
            for wf in meta.get("workflows", []):
                yaml_keys.append(f"{repo_name}/{wf}")

        all_yaml = wf_ns.get_many(yaml_keys) if yaml_keys else {}
        print(f"  Read {len(all_yaml)} workflow files", flush=True)

        # Parse all uses: lines across all workflows
        # action_repo -> set of (asf_repo, wf_file) that use it
        action_users = defaultdict(set)  # "owner/repo" -> {(asf_repo, wf_file)}
        action_versions = defaultdict(set)  # "owner/repo" -> {"v1", "abc123", ...}

        for yaml_key, content in all_yaml.items():
            if not content or not isinstance(content, str):
                continue
            asf_repo = yaml_key.split("/", 1)[0]
            wf_file = yaml_key.split("/", 1)[1] if "/" in yaml_key else yaml_key

            for m in re.finditer(r'uses:\s*([^@\s]+)@([^\s#]+)', content):
                action_ref = m.group(1).strip()
                version = m.group(2).strip()

                # Parse owner/repo from the action reference
                parts = action_ref.split("/")
                if len(parts) < 2:
                    continue
                action_owner = parts[0]
                action_repo = parts[1]

                # Skip exempt orgs
                if action_owner.lower() in EXEMPT_ORGS:
                    continue

                action_full = f"{action_owner}/{action_repo}"
                action_users[action_full].add((asf_repo, wf_file))
                action_versions[action_full].add(version)

        unique_actions = sorted(action_users.keys())
        print(f"  Found {len(unique_actions)} unique third-party action repos", flush=True)

        # ── Query GitHub API for each action repo (concurrent) ──
        sem = asyncio.Semaphore(10)
        action_health = {}  # action_full -> health dict

        async def check_action(action_full):
            async with sem:
                health = {
                    'action': action_full,
                    'last_commit': None,
                    'last_commit_days_ago': None,
                    'total_contributors': 0,
                    'recent_contributors': 0,  # active in past year
                    'top_contributor_share': 0.0,
                    'top_contributor': None,
                    'archived': False,
                    'risk': 'unknown',
                    'error': None,
                }

                try:
                    # Repo metadata (archived status)
                    repo_resp = await http_client.get(
                        f"https://api.github.com/repos/{action_full}",
                        headers=github_headers)
                    if repo_resp.status_code == 404:
                        health['error'] = 'repo not found'
                        health['risk'] = 'critical'
                        return action_full, health
                    if repo_resp.status_code != 200:
                        health['error'] = f'HTTP {repo_resp.status_code}'
                        return action_full, health

                    repo_data = repo_resp.json()
                    health['archived'] = repo_data.get('archived', False)

                    # Last commit
                    commits_resp = await http_client.get(
                        f"https://api.github.com/repos/{action_full}/commits?per_page=1",
                        headers=github_headers)
                    if commits_resp.status_code == 200:
                        commits = commits_resp.json()
                        if commits:
                            date_str = commits[0].get('commit', {}).get('committer', {}).get('date', '')
                            if date_str:
                                health['last_commit'] = date_str[:10]
                                try:
                                    last_dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                                    days = (datetime.now(timezone.utc) - last_dt).days
                                    health['last_commit_days_ago'] = days
                                except Exception:
                                    pass

                    # Contributors (top 30)
                    contribs_resp = await http_client.get(
                        f"https://api.github.com/repos/{action_full}/contributors?per_page=30&anon=false",
                        headers=github_headers)
                    if contribs_resp.status_code == 200:
                        contribs = contribs_resp.json()
                        if isinstance(contribs, list):
                            health['total_contributors'] = len(contribs)
                            total_commits = sum(c.get('contributions', 0) for c in contribs)
                            if contribs and total_commits > 0:
                                top = contribs[0]
                                health['top_contributor'] = top.get('login', '?')
                                health['top_contributor_share'] = round(
                                    top.get('contributions', 0) / total_commits * 100, 1)

                    # Recent contributors (commits in past year)
                    since = datetime.now(timezone.utc).replace(year=datetime.now().year - 1).isoformat()
                    recent_resp = await http_client.get(
                        f"https://api.github.com/repos/{action_full}/commits?per_page=100&since={since}",
                        headers=github_headers)
                    if recent_resp.status_code == 200:
                        recent_commits = recent_resp.json()
                        if isinstance(recent_commits, list):
                            recent_authors = set()
                            for c in recent_commits:
                                author = c.get('author')
                                if author and author.get('login'):
                                    login = author['login']
                                    if not login.endswith('[bot]'):
                                        recent_authors.add(login)
                            health['recent_contributors'] = len(recent_authors)

                    # ── Risk classification ──
                    days = health.get('last_commit_days_ago')
                    recent = health['recent_contributors']
                    share = health['top_contributor_share']

                    if health['archived']:
                        health['risk'] = 'critical'
                    elif health.get('error'):
                        health['risk'] = 'unknown'
                    elif days and days > 730:  # 2+ years no commits
                        health['risk'] = 'critical'
                    elif days and days > 365:  # 1-2 years
                        health['risk'] = 'high'
                    elif recent == 0:
                        health['risk'] = 'high'
                    elif recent == 1 and share > 80:
                        health['risk'] = 'high'
                    elif recent <= 2:
                        health['risk'] = 'medium'
                    elif share > 80:
                        health['risk'] = 'medium'
                    else:
                        health['risk'] = 'low'

                except Exception as e:
                    health['error'] = str(e)[:100]

                return action_full, health

        results = await asyncio.gather(*[check_action(a) for a in unique_actions])
        for action_full, health in results:
            action_health[action_full] = health

        print(f"  Checked {len(action_health)} action repos", flush=True)

        # ── Count by risk level ──
        risk_counts = defaultdict(int)
        for h in action_health.values():
            risk_counts[h['risk']] += 1

        print(f"  Risk: critical={risk_counts['critical']} high={risk_counts['high']} "
              f"medium={risk_counts['medium']} low={risk_counts['low']}", flush=True)

        # ── Generate report ──
        lines = []
        lines.append(f"# Bernies: CI Supply Chain Health — {github_owner}\n")
        lines.append("Identifies GitHub Actions dependencies with low bus factor: "
                     "few active maintainers, abandoned repos, or single-contributor dominance. "
                     "Named after the [Weekend at Bernies](https://github.com/andrew/weekend-at-bernies) "
                     "pattern.\n")

        lines.append("## Summary\n")
        lines.append(f"**{len(unique_actions)}** unique third-party actions across the org "
                     f"(excludes actions/\\*, github/\\*, apache/\\*).\n")
        lines.append("| Risk | Actions | Description |")
        lines.append("|------|---------|-------------|")
        lines.append(f"| CRITICAL | {risk_counts['critical']} | Archived, deleted, or 2+ years without commits |")
        lines.append(f"| HIGH | {risk_counts['high']} | 1-2 years stale, zero recent contributors, or single-maintainer with >80% share |")
        lines.append(f"| MEDIUM | {risk_counts['medium']} | 1-2 active contributors or dominant single contributor |")
        lines.append(f"| LOW | {risk_counts['low']} | 3+ recent contributors, healthy activity |")
        lines.append("")

        # Sort by risk level then blast radius
        RISK_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'unknown': 4}

        def sort_key(action):
            h = action_health[action]
            return (RISK_ORDER.get(h['risk'], 9), -len(action_users[action]))

        # ── Detail by risk level ──
        for risk_level, risk_label in [('critical', 'CRITICAL'), ('high', 'HIGH'),
                                        ('medium', 'MEDIUM'), ('low', 'LOW')]:
            risky = [a for a in unique_actions if action_health[a]['risk'] == risk_level]
            if not risky:
                continue

            lines.append(f"## {risk_label} ({len(risky)} actions)\n")

            for action in sorted(risky, key=sort_key):
                h = action_health[action]
                users = action_users[action]
                versions = action_versions[action]
                n_repos = len(set(r for r, _ in users))

                lines.append(f"### [{action}](https://github.com/{action})\n")

                # Health stats
                stats = []
                if h['archived']:
                    stats.append("**ARCHIVED**")
                if h.get('error') == 'repo not found':
                    stats.append("**DELETED**")
                if h['last_commit']:
                    days = h.get('last_commit_days_ago', '?')
                    stats.append(f"Last commit: {h['last_commit']} ({days} days ago)")
                if h['recent_contributors'] is not None:
                    stats.append(f"Active contributors (past year): {h['recent_contributors']}")
                if h['total_contributors']:
                    stats.append(f"Total contributors: {h['total_contributors']}")
                if h['top_contributor'] and h['top_contributor_share']:
                    stats.append(f"Top contributor: {h['top_contributor']} ({h['top_contributor_share']}% of commits)")

                for s in stats:
                    lines.append(f"- {s}")

                # Versions in use
                pinned = [v for v in versions if re.match(r'^[a-f0-9]{40}$', v)]
                unpinned = [v for v in versions if not re.match(r'^[a-f0-9]{40}$', v)]
                if unpinned:
                    lines.append(f"- Versions: {', '.join(sorted(unpinned))}")
                if pinned:
                    lines.append(f"- SHA-pinned: {len(pinned)} ref(s)")

                # Blast radius
                lines.append(f"- **Used by {n_repos} repos** in {len(users)} workflows")
                if n_repos <= 10:
                    for repo, wf in sorted(users):
                        lines.append(f"  - {github_owner}/{repo} `{wf}`")

                # Recommendation
                if risk_level == 'critical':
                    lines.append(f"- **Action: replace immediately.** Find an alternative or fork.")
                elif risk_level == 'high':
                    lines.append(f"- **Action: plan replacement.** Monitor for signs of abandonment.")

                lines.append("")

        lines.append("---\n")
        lines.append(f"*{len(unique_actions)} actions checked. "
                     f"{risk_counts['critical']} critical, {risk_counts['high']} high, "
                     f"{risk_counts['medium']} medium, {risk_counts['low']} low risk.*")

        report = "\n".join(lines)

        # Store in CouchDB
        action_health_ns = data_store.use_namespace(f"ci-action-health:{github_owner}")
        action_health_ns.set_many({
            "latest_report": report,
            "latest_data": json.dumps({
                'generated_at': datetime.now(timezone.utc).isoformat(),
                'action_health': action_health,
                'action_users': {k: list(v) for k, v in action_users.items()},
            }),
        })

        print(f"Report: {len(report)} chars", flush=True)

        return {"outputText": report}

    finally:
        await http_client.aclose()