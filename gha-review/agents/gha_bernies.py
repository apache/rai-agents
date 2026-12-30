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
gha_bernies

Identifies project dependencies with low bus factor: packages maintained
by too few people, abandoned upstream, or single-maintainer dominated.

Reads manifest files (pyproject.toml, package.json, pom.xml, Cargo.toml,
go.mod) from repos via GitHub API, parses dependencies, and queries
package registries for maintainer/contributor data.

Inputs:
  github_owner  — org to analyze (e.g. "apache")
  read_pat      — GitHub PAT for API calls
  repos         — optional comma-separated filter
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
        repos_filter = [r.strip() for r in input_dict.get("repos", "").split(",") if r.strip()]

        if not read_pat:
            return {"outputText": json.dumps({"error": "read_pat required"})}

        rescan = str(input_dict.get("rescan", "false")).lower().strip() in ("true", "1", "yes")

        print(f"Bernies dependency analysis for {github_owner}", flush=True)

        # ── Check cache first — skip if data already exists ──
        bernies_ns = data_store.use_namespace(f"ci-bernies:{github_owner}")
        if not rescan:
            cached_report = None
            try:
                cached_report = bernies_ns.get("latest_report")
            except Exception:
                pass
            if cached_report and isinstance(cached_report, str) and len(cached_report) > 100:
                print(f"  Using cached report ({len(cached_report)} chars)", flush=True)
                return {"outputText": cached_report}

        github_headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {read_pat}",
        }

        # ── Manifest file patterns and parsers ──

        MANIFEST_SPECS = {
            'python': {
                'files': ['pyproject.toml', 'requirements.txt', 'setup.cfg'],
                'ecosystem': 'pypi',
            },
            'node': {
                'files': ['package.json'],
                'ecosystem': 'npm',
            },
            'java': {
                'files': ['pom.xml', 'build.gradle', 'build.gradle.kts'],
                'ecosystem': 'maven',
            },
            'scala': {
                'files': ['build.sbt'],
                'ecosystem': 'maven',
            },
            'rust': {
                'files': ['Cargo.toml'],
                'ecosystem': 'crates_io',
            },
            'go': {
                'files': ['go.mod'],
                'ecosystem': 'go',
            },
            'ruby': {
                'files': ['Gemfile'],
                'ecosystem': 'rubygems',
            },
        }

        def parse_python_deps(content, filename):
            deps = set()
            if filename == 'requirements.txt':
                for line in content.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#') and not line.startswith('-'):
                        pkg = re.split(r'[>=<!~\[;]', line)[0].strip()
                        if pkg and not pkg.startswith('http'):
                            deps.add(pkg.lower())
            elif filename == 'pyproject.toml':
                # Only parse inside dependencies = [...] arrays
                # Handles both [project] dependencies and [tool.poetry.dependencies]
                in_deps_array = False
                in_poetry_deps = False
                for line in content.split('\n'):
                    stripped = line.strip()
                    # Track poetry dependencies section
                    if re.match(r'\[tool\.poetry\.dependencies\]', stripped):
                        in_poetry_deps = True
                        in_deps_array = False
                        continue
                    # Any new section header ends current section
                    if stripped.startswith('['):
                        in_poetry_deps = False
                        in_deps_array = False
                        continue
                    # Start of dependencies array under [project]
                    if re.match(r'dependencies\s*=\s*\[', stripped):
                        in_deps_array = True
                        # Handle inline: dependencies = ["pkg1", "pkg2"]
                        inline = re.findall(r'"([^"]+)"', stripped)
                        for item in inline:
                            pkg = re.split(r'[>=<!~\[;]', item)[0].strip()
                            if pkg:
                                deps.add(pkg.lower())
                        if ']' in stripped:
                            in_deps_array = False
                        continue
                    # Inside dependencies = [ ... ] array
                    if in_deps_array:
                        if ']' in stripped:
                            in_deps_array = False
                        m = re.match(r'"([^"]+)"', stripped)
                        if m:
                            pkg = re.split(r'[>=<!~\[;]', m.group(1))[0].strip()
                            if pkg:
                                deps.add(pkg.lower())
                        continue
                    # Inside [tool.poetry.dependencies]
                    if in_poetry_deps:
                        # poetry format: package-name = "^1.0" or package = {version = "..."}
                        m = re.match(r'(\w[\w.-]*)\s*=', stripped)
                        if m:
                            name = m.group(1)
                            # Skip python version constraint
                            if name.lower() != 'python':
                                deps.add(name.lower())
            elif filename == 'setup.cfg':
                in_deps = False
                for line in content.split('\n'):
                    if line.strip() == 'install_requires =':
                        in_deps = True
                        continue
                    if in_deps:
                        if line and not line[0].isspace():
                            break
                        pkg = re.split(r'[>=<!~\[;]', line.strip())[0].strip()
                        if pkg:
                            deps.add(pkg.lower())
            return deps

        def parse_node_deps(content):
            deps = set()
            try:
                data = json.loads(content)
                for section in ('dependencies', 'devDependencies', 'peerDependencies'):
                    for pkg in data.get(section, {}):
                        if not pkg.startswith('file:') and not pkg.startswith('.'):
                            deps.add(pkg)
            except Exception:
                pass
            return deps

        def parse_java_deps(content):
            deps = set()
            for m in re.finditer(r'<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>',
                                content, re.DOTALL):
                group = m.group(1).strip()
                artifact = m.group(2).strip()
                if not group.startswith('${') and not artifact.startswith('${'):
                    deps.add(f"{group}:{artifact}")
            return deps

        def parse_rust_deps(content):
            deps = set()
            in_deps = False
            for line in content.split('\n'):
                if re.match(r'\[(.*dependencies.*)\]', line):
                    in_deps = True
                    continue
                if line.startswith('[') and in_deps:
                    in_deps = False
                    continue
                if in_deps:
                    m = re.match(r'(\w[\w-]*)\s*=', line)
                    if m:
                        deps.add(m.group(1))
            return deps

        def parse_go_deps(content):
            deps = set()
            in_require = False
            for line in content.split('\n'):
                if line.strip() == 'require (':
                    in_require = True
                    continue
                if line.strip() == ')' and in_require:
                    in_require = False
                    continue
                if in_require:
                    parts = line.strip().split()
                    if parts and not parts[0].startswith('//'):
                        deps.add(parts[0])
            return deps

        def parse_ruby_deps(content):
            deps = set()
            for m in re.finditer(r"gem\s+['\"]([^'\"]+)['\"]", content):
                deps.add(m.group(1))
            return deps

        def parse_gradle_deps(content):
            """Parse build.gradle or build.gradle.kts for Maven coordinates."""
            deps = set()
            # Groovy string format: implementation 'group:artifact:version'
            for m in re.finditer(r"(?:implementation|api|compile|testImplementation|testCompile|"
                                r"runtimeOnly|compileOnly|annotationProcessor|kapt)\s*"
                                r"['\"]([^'\"]+:[^'\"]+)['\"]", content):
                parts = m.group(1).split(':')
                if len(parts) >= 2:
                    group, artifact = parts[0], parts[1]
                    if not group.startswith('$') and not artifact.startswith('$'):
                        deps.add(f"{group}:{artifact}")
            # Kotlin DSL: implementation("group:artifact:version")
            for m in re.finditer(r"(?:implementation|api|compile|testImplementation|testCompile|"
                                r"runtimeOnly|compileOnly|annotationProcessor|kapt)\s*"
                                r'\(\s*"([^"]+:[^"]+)"\s*\)', content):
                parts = m.group(1).split(':')
                if len(parts) >= 2:
                    group, artifact = parts[0], parts[1]
                    if not group.startswith('$') and not artifact.startswith('$'):
                        deps.add(f"{group}:{artifact}")
            # Map notation: compile group: 'com.google', name: 'guava', version: '32'
            for m in re.finditer(r"group:\s*['\"]([^'\"]+)['\"],\s*name:\s*['\"]([^'\"]+)['\"]", content):
                group, artifact = m.group(1), m.group(2)
                if not group.startswith('$') and not artifact.startswith('$'):
                    deps.add(f"{group}:{artifact}")
            return deps

        def parse_sbt_deps(content):
            """Parse build.sbt for Maven coordinates."""
            deps = set()
            # libraryDependencies += "org" %% "artifact" % "version"
            # libraryDependencies += "org" % "artifact" % "version"
            for m in re.finditer(r'"([^"]+)"\s+%%?\s+"([^"]+)"\s+%\s+"([^"]+)"', content):
                group, artifact = m.group(1), m.group(2)
                if not group.startswith('$'):
                    deps.add(f"{group}:{artifact}")
            return deps

        PARSERS = {
            'pyproject.toml': lambda c: parse_python_deps(c, 'pyproject.toml'),
            'requirements.txt': lambda c: parse_python_deps(c, 'requirements.txt'),
            'setup.cfg': lambda c: parse_python_deps(c, 'setup.cfg'),
            'package.json': parse_node_deps,
            'pom.xml': parse_java_deps,
            'build.gradle': parse_gradle_deps,
            'build.gradle.kts': parse_gradle_deps,
            'build.sbt': parse_sbt_deps,
            'Cargo.toml': parse_rust_deps,
            'go.mod': parse_go_deps,
            'Gemfile': parse_ruby_deps,
        }

        # ── Registry API queries for maintainer data ──

        async def extract_github_url(info):
            """Extract GitHub repo URL from PyPI project_urls."""
            urls = info.get('project_urls') or {}
            for key in ('Source', 'source', 'Source Code', 'Repository', 'GitHub', 'Code'):
                url = urls.get(key, '')
                if url and 'github.com' in url.lower():
                    # Normalize to owner/repo
                    m = re.search(r'github\.com/([^/]+/[^/]+)', url)
                    if m:
                        return m.group(1).rstrip('/')
            # Fallback: check home_page
            hp = info.get('home_page', '') or ''
            if 'github.com' in hp.lower():
                m = re.search(r'github\.com/([^/]+/[^/]+)', hp)
                if m:
                    return m.group(1).rstrip('/')
            return None

        def parse_email_list(field):
            """Extract names from comma-separated 'Name <email>' fields."""
            if not field:
                return set()
            people = set()
            for entry in field.split(','):
                entry = entry.strip()
                if not entry:
                    continue
                # Extract name from "Name <email>" format
                m = re.match(r'([^<]+?)(?:\s*<[^>]+>)?$', entry)
                if m:
                    name = m.group(1).strip()
                    if name and name.lower() not in ('none', '', 'unknown'):
                        people.add(name.lower())
            return people

        async def check_pypi(pkg):
            try:
                r = await http_client.get(f"https://pypi.org/pypi/{pkg}/json")
                if r.status_code != 200:
                    return None
                data = r.json()
                info = data.get('info', {})

                # Parse all email fields for maintainer names
                maintainer_email = info.get('maintainer_email', '') or ''
                author_email = info.get('author_email', '') or ''
                maintainer = info.get('maintainer', '') or ''
                author = info.get('author', '') or ''

                people = set()
                people.update(parse_email_list(maintainer_email))
                people.update(parse_email_list(author_email))
                # Fall back to free-text fields if emails didn't yield names
                if not people:
                    for field in [maintainer, author]:
                        for name in field.split(','):
                            name = name.strip()
                            if name and name.lower() not in ('none', ''):
                                people.add(name.lower())

                # Extract GitHub URL for source_repo
                gh_repo = await extract_github_url(info)
                source_url = f"https://github.com/{gh_repo}" if gh_repo else None
                total_contributors = 0
                archived = False

                # Always check GitHub if URL available (for archived status + contributor data)
                if gh_repo:
                    gh_count, gh_names, gh_total, gh_archived, gh_ok = await get_github_maintainers(gh_repo)
                    total_contributors = gh_total
                    archived = gh_archived
                    if gh_count > len(people):
                        people = set(gh_names)

                return {
                    'name': pkg,
                    'ecosystem': 'pypi',
                    'version': info.get('version', '?'),
                    'maintainer_count': max(len(people), total_contributors) if max(len(people), total_contributors) > 0 else 1,
                    'maintainers': sorted(list(people))[:5],
                    'home_page': info.get('home_page', '') or '',
                    'source_repo': source_url,
                    'total_contributors': total_contributors,
                    'archived': archived,
                    'source_unknown': gh_repo is None,
                    'api_success': gh_ok if gh_repo else True,
                }
            except Exception:
                return None

        async def check_npm(pkg):
            try:
                r = await http_client.get(f"https://registry.npmjs.org/{pkg}")
                if r.status_code != 200:
                    return None
                data = r.json()
                maintainers = data.get('maintainers', [])
                latest = data.get('dist-tags', {}).get('latest', '?')
                repo_url = data.get('repository', {})
                if isinstance(repo_url, dict):
                    repo_url = repo_url.get('url', '')

                # Extract GitHub repo and check archived status
                gh_repo = None
                archived = False
                total_contributors = 0
                if repo_url and 'github.com' in str(repo_url).lower():
                    m = re.search(r'github\.com/([^/]+/[^/.\s]+)', str(repo_url))
                    if m:
                        gh_repo = m.group(1).rstrip('/').removesuffix('.git')
                        _, _, total_contributors, archived, _ok = await get_github_maintainers(gh_repo)

                return {
                    'name': pkg,
                    'ecosystem': 'npm',
                    'version': latest,
                    'maintainer_count': max(len(maintainers), total_contributors) if max(len(maintainers), total_contributors) > 0 else 1,
                    'maintainers': [m.get('name', '?') for m in maintainers[:5]],
                    'source_repo': f"https://github.com/{gh_repo}" if gh_repo else str(repo_url),
                    'total_contributors': total_contributors,
                    'archived': archived,
                    'source_unknown': gh_repo is None,
                    'api_success': gh_ok if gh_repo else True,
                }
            except Exception:
                return None

        async def check_crates(pkg):
            try:
                r = await http_client.get(f"https://crates.io/api/v1/crates/{pkg}",
                                         headers={"User-Agent": "apache-ci-scan/1.0"})
                if r.status_code != 200:
                    return None
                data = r.json()
                crate = data.get('crate', {})
                # Get owners
                owners_resp = await http_client.get(
                    f"https://crates.io/api/v1/crates/{pkg}/owners",
                    headers={"User-Agent": "apache-ci-scan/1.0"})
                owners = []
                if owners_resp.status_code == 200:
                    owners = owners_resp.json().get('users', [])

                # Check GitHub for archived status
                gh_repo = None
                archived = False
                total_contributors = 0
                repo_url = crate.get('repository', '')
                if repo_url and 'github.com' in repo_url.lower():
                    m = re.search(r'github\.com/([^/]+/[^/.\s]+)', repo_url)
                    if m:
                        gh_repo = m.group(1).rstrip('/').removesuffix('.git')
                        _, _, total_contributors, archived, _ok = await get_github_maintainers(gh_repo)

                return {
                    'name': pkg,
                    'ecosystem': 'crates.io',
                    'version': crate.get('newest_version', '?'),
                    'maintainer_count': max(len(owners), total_contributors) if max(len(owners), total_contributors) > 0 else 1,
                    'maintainers': [o.get('login', '?') for o in owners[:5]],
                    'source_repo': f"https://github.com/{gh_repo}" if gh_repo else repo_url,
                    'total_contributors': total_contributors,
                    'archived': archived,
                    'source_unknown': gh_repo is None,
                    'api_success': gh_ok if gh_repo else True,
                }
            except Exception:
                return None

        REGISTRY_CHECKS = {
            'pypi': check_pypi,
            'npm': check_npm,
            'crates_io': check_crates,
        }

        # ── GitHub contributor helper (shared by all checkers) ──

        BOT_PATTERNS = {'[bot]', 'dependabot', 'renovate', 'github-actions',
                        'greenkeeper', 'snyk-bot', 'codecov', 'coveralls'}

        def is_bot(login):
            login_lower = login.lower()
            return (login_lower.endswith('[bot]') or
                    any(b in login_lower for b in BOT_PATTERNS))

        # Per-repo GitHub result cache (avoids 15 calls for 15 junit artifacts from same repo)
        _gh_repo_cache = {}

        async def get_github_maintainers(gh_repo):
            """Query GitHub for ACTIVE (past-year) human contributors."""
            if gh_repo in _gh_repo_cache:
                return _gh_repo_cache[gh_repo]

            try:
                from datetime import timedelta

                # Step 1: Repo metadata
                repo_url = f"https://api.github.com/repos/{gh_repo}"
                repo_resp = await http_client.get(repo_url, headers=github_headers, follow_redirects=True)

                archived = False
                if repo_resp.status_code == 200:
                    repo_data = repo_resp.json()
                    archived = repo_data.get('archived', False)
                elif repo_resp.status_code == 404:
                    result = (0, [], 0, False, True)
                    _gh_repo_cache[gh_repo] = result
                    return result
                elif repo_resp.status_code == 403:
                    result = (0, [], 0, False, False)
                    _gh_repo_cache[gh_repo] = result
                    return result
                else:
                    result = (0, [], 0, False, False)
                    _gh_repo_cache[gh_repo] = result
                    return result

                # Step 2: All contributors
                contrib_url = f"https://api.github.com/repos/{gh_repo}/contributors?per_page=30&anon=false"
                all_resp = await http_client.get(contrib_url, headers=github_headers, follow_redirects=True)

                total_contributors = 0
                if all_resp.status_code == 200:
                    contribs = all_resp.json()
                    if isinstance(contribs, list):
                        total_contributors = len([c for c in contribs
                                                  if not is_bot(c.get('login', ''))])
                elif all_resp.status_code == 403:
                    result = (0, [], 0, archived, False)
                    _gh_repo_cache[gh_repo] = result
                    return result

                # Step 3: Recent commits
                since = (datetime.now(timezone.utc) - timedelta(days=365)).isoformat()
                commits_url = f"https://api.github.com/repos/{gh_repo}/commits?per_page=100&since={since}"
                resp = await http_client.get(commits_url, headers=github_headers, follow_redirects=True)

                if resp.status_code == 403:
                    result = (total_contributors, [], total_contributors, archived, False)
                    _gh_repo_cache[gh_repo] = result
                    return result
                if resp.status_code != 200:
                    result = (total_contributors, [], total_contributors, archived, True)
                    _gh_repo_cache[gh_repo] = result
                    return result

                commits = resp.json()
                if not isinstance(commits, list):
                    result = (total_contributors, [], total_contributors, archived, True)
                    _gh_repo_cache[gh_repo] = result
                    return result

                active = {}
                for c in commits:
                    author = c.get('author')
                    if author and author.get('login'):
                        login = author['login']
                        if not is_bot(login):
                            active[login] = active.get(login, 0) + 1
                    else:
                        git_author = c.get('commit', {}).get('author', {}).get('name', '')
                        if git_author and not is_bot(git_author):
                            active[git_author] = active.get(git_author, 0) + 1

                sorted_active = sorted(active.items(), key=lambda x: -x[1])
                names = [name for name, _ in sorted_active[:5]]
                result = (len(active), names, total_contributors, archived, True)
                _gh_repo_cache[gh_repo] = result
                return result
            except Exception as e:
                return 0, [], 0, False, False

        # ── RubyGems checker ──

        async def check_rubygems(pkg):
            try:
                # Get gem info (public, no auth needed)
                r = await http_client.get(f"https://rubygems.org/api/v1/gems/{pkg}.json")
                if r.status_code != 200:
                    return None
                data = r.json()
                version = data.get('version', '?')
                source_url = data.get('source_code_uri', '') or data.get('homepage_uri', '')

                # Try owners endpoint (may require auth)
                owners_count = 0
                owner_names = []
                try:
                    owners_resp = await http_client.get(
                        f"https://rubygems.org/api/v1/gems/{pkg}/owners.json")
                    if owners_resp.status_code == 200:
                        owners = owners_resp.json()
                        if isinstance(owners, list):
                            owners_count = len(owners)
                            owner_names = [o.get('handle', '?') for o in owners[:5]]
                except Exception:
                    pass

                # If owners API failed or returned few, try GitHub
                gh_repo = None
                archived = False
                gh_total = 0
                if source_url and 'github.com' in source_url.lower():
                    m = re.search(r'github\.com/([^/]+/[^/]+)', source_url)
                    if m:
                        gh_repo = m.group(1).rstrip('/').removesuffix('.git')

                # Always check GitHub if available (archived status + contributor fallback)
                if gh_repo:
                    gh_count, gh_names, gh_total, archived = await get_github_maintainers(gh_repo)
                    if gh_count > owners_count:
                        owners_count = gh_count
                        owner_names = gh_names

                return {
                    'name': pkg,
                    'ecosystem': 'rubygems',
                    'version': version,
                    'maintainer_count': max(owners_count, gh_total) if max(owners_count, gh_total) > 0 else 1,
                    'maintainers': owner_names,
                    'source_repo': f"https://github.com/{gh_repo}" if gh_repo else source_url,
                    'total_contributors': gh_total,
                    'archived': archived,
                    'source_unknown': gh_repo is None,
                    'api_success': gh_ok if gh_repo else True,
                }
            except Exception:
                return None

        # ── Go module checker ──

        async def check_go(pkg):
            try:
                # Go module paths that start with github.com/ are direct repos
                gh_repo = None
                if pkg.startswith('github.com/'):
                    parts = pkg.replace('github.com/', '').split('/')
                    if len(parts) >= 2:
                        gh_repo = f"{parts[0]}/{parts[1]}"

                # For non-github paths, resolve via go-import meta tag
                if not gh_repo:
                    # Static map for common vanity URLs (avoids HTTP call)
                    vanity_map = {
                        'golang.org/x/': 'golang/',
                        'go.uber.org/': 'uber-go/',
                        'google.golang.org/': 'google/',
                    }
                    for prefix, gh_org in vanity_map.items():
                        if pkg.startswith(prefix):
                            mod_name = pkg.replace(prefix, '').split('/')[0]
                            gh_repo = f"{gh_org}{mod_name}"
                            break

                # Dynamic resolution: fetch vanity URL and parse go-import meta tag
                if not gh_repo:
                    try:
                        mod_root = '/'.join(pkg.split('/')[:3])  # e.g. gopkg.in/yaml.v3
                        meta_resp = await http_client.get(
                            f"https://{mod_root}?go-get=1",
                            follow_redirects=True, timeout=10)
                        if meta_resp.status_code == 200:
                            # Parse <meta name="go-import" content="root vcs repo-url">
                            m = re.search(
                                r'<meta\s+name="go-import"\s+content="[^"]*\s+git\s+(https://github\.com/[^"]+)"',
                                meta_resp.text)
                            if m:
                                gh_url = m.group(1)
                                m2 = re.search(r'github\.com/([^/]+/[^/.\s]+)', gh_url)
                                if m2:
                                    gh_repo = m2.group(1).removesuffix('.git')
                    except Exception:
                        pass

                if not gh_repo:
                    return None  # Can't resolve to GitHub

                count, names, total, archived, api_ok = await get_github_maintainers(gh_repo)

                if count == 0 and total == 0 and api_ok:
                    return None  # Repo exists but empty

                return {
                    'name': pkg,
                    'ecosystem': 'go',
                    'version': '?',
                    'maintainer_count': max(count, total) if max(count, total) > 0 else 1,
                    'maintainers': names,
                    'source_repo': f"https://github.com/{gh_repo}",
                    'total_contributors': total,
                    'archived': archived,
                    'api_success': api_ok,
                }
            except Exception:
                return None

        # ── Maven checker ──

        async def check_maven(pkg):
            try:
                if ':' not in pkg:
                    return None
                group_id, artifact_id = pkg.split(':', 1)

                # org.apache.* dependencies are ASF-maintained (3+ PMC members by policy)
                if group_id.startswith('org.apache.'):
                    return {
                        'name': pkg,
                        'ecosystem': 'maven',
                        'version': '?',
                        'maintainer_count': 3,
                        'maintainers': ['(ASF PMC — 3+ members by policy)'],
                        'source_repo': '',
                        'asf_internal': True,
                    }

                # Search Maven Central for the artifact
                search_url = (f"https://search.maven.org/solrsearch/select?"
                             f"q=g:{group_id}+AND+a:{artifact_id}&rows=1&wt=json")
                r = await http_client.get(search_url)
                if r.status_code != 200:
                    return None
                data = r.json()
                docs = data.get('response', {}).get('docs', [])
                if not docs:
                    return None
                doc = docs[0]
                version = doc.get('latestVersion', '?')

                # Try to get POM for GitHub URL
                group_path = group_id.replace('.', '/')
                pom_url = (f"https://repo1.maven.org/maven2/{group_path}/"
                          f"{artifact_id}/{version}/{artifact_id}-{version}.pom")
                gh_repo = None
                try:
                    pom_resp = await http_client.get(pom_url, timeout=10)
                    if pom_resp.status_code == 200:
                        pom = pom_resp.text
                        # Look for GitHub URL in POM
                        for pattern in [
                            r'<url>\s*(https?://github\.com/[^<]+)\s*</url>',
                            r'<connection>\s*scm:git:(?:https?://)?(?:git@)?github\.com[:/]([^<]+?)(?:\.git)?\s*</connection>',
                            r'<developerConnection>[^<]*github\.com[:/]([^<]+?)(?:\.git)?</developerConnection>',
                        ]:
                            m = re.search(pattern, pom, re.IGNORECASE)
                            if m:
                                url_or_path = m.group(1)
                                # Extract owner/repo
                                m2 = re.search(r'github\.com/([^/]+/[^/\s<]+)', url_or_path)
                                if m2:
                                    gh_repo = m2.group(1).rstrip('/').removesuffix('.git')
                                elif '/' in url_or_path and not url_or_path.startswith('http'):
                                    gh_repo = url_or_path.rstrip('/').removesuffix('.git')
                                if gh_repo:
                                    break
                except Exception:
                    pass

                if not gh_repo:
                    # Guess: many Apache projects follow apache/{artifactId} pattern
                    if group_id.startswith('org.apache.'):
                        project = group_id.replace('org.apache.', '').split('.')[0]
                        gh_repo = f"apache/{project}"

                if not gh_repo:
                    return None

                count, names, total, archived, api_ok = await get_github_maintainers(gh_repo)

                # Debug trace for known problem packages
                if 'junit' in pkg or 'servlet' in pkg:
                    print(f"  DEBUG {pkg}: gh={gh_repo} count={count} names={names[:3]} total={total} archived={archived} api_ok={api_ok}", flush=True)

                return {
                    'name': pkg,
                    'ecosystem': 'maven',
                    'version': version,
                    'maintainer_count': max(count, total) if max(count, total) > 0 else 1,
                    'maintainers': names,
                    'source_repo': f"https://github.com/{gh_repo}",
                    'total_contributors': total,
                    'archived': archived,
                    'api_success': api_ok,
                }
            except Exception:
                return None

        REGISTRY_CHECKS = {
            'pypi': check_pypi,
            'npm': check_npm,
            'crates_io': check_crates,
            'rubygems': check_rubygems,
            'go': check_go,
            'maven': check_maven,
        }

        # ── Discover repos from prefetch ──

        wf_ns = data_store.use_namespace(f"ci-workflows:{github_owner}")
        all_keys = wf_ns.list_keys()
        prefetch_keys = [k for k in all_keys if k.startswith("__prefetch__:")]
        prefetch_data = wf_ns.get_many(prefetch_keys) if prefetch_keys else {}

        # Get extras (has file tree info)
        extras_keys = [k for k in all_keys if k.startswith("__extras__:")]
        extras_data = wf_ns.get_many(extras_keys) if extras_keys else {}

        repo_names = []
        for pk, meta in sorted(prefetch_data.items()):
            name = pk.replace("__prefetch__:", "")
            if meta and isinstance(meta, dict) and meta.get("complete"):
                if not repos_filter or name in repos_filter:
                    repo_names.append(name)

        # Only check repos that publish (from publishing detail)
        detail_ns = data_store.use_namespace(f"ci-publishing-detail:{github_owner}")
        detail_data = None
        try:
            detail_data = detail_ns.get("latest_data")
        except Exception:
            pass

        publishing_repos = set()
        if detail_data and isinstance(detail_data, dict):
            for repo in detail_data.get('repos', []):
                publishing_repos.add(repo.get('repo', '').replace(f'{github_owner}/', ''))

        # If we have publishing data, only check those repos
        if publishing_repos:
            target_repos = [r for r in repo_names if r in publishing_repos]
            print(f"  Checking {len(target_repos)} publishing repos (of {len(repo_names)} total)", flush=True)
        else:
            target_repos = repo_names
            print(f"  No publishing data — checking all {len(target_repos)} repos", flush=True)

        # ── Fetch manifest files and parse dependencies ──
        sem = asyncio.Semaphore(10)
        all_deps = defaultdict(set)  # ecosystem -> set of package names
        repo_deps = {}  # repo -> {ecosystem: [deps]}
        fetch_stats = {"ok": 0, "not_found": 0, "rate_limited": 0, "error": 0, "cached": 0}

        # Bulk-read cached manifests (avoid re-downloading on every run)
        manifest_keys = bernies_ns.list_keys()
        cached_manifest_keys = [k for k in manifest_keys if k.startswith("manifest:")]
        cached_manifests = bernies_ns.get_many(cached_manifest_keys) if cached_manifest_keys else {}
        print(f"  Manifest cache: {len(cached_manifests)} entries", flush=True)

        new_manifests = {}  # key -> content (batch-write after loop)

        async def fetch_manifest(repo_name, manifest_file):
            cache_key = f"manifest:{repo_name}:{manifest_file}"

            # Check cache first
            cached = cached_manifests.get(cache_key)
            if cached is not None:
                fetch_stats["cached"] += 1
                if cached == "__404__":
                    fetch_stats["not_found"] += 1
                    return manifest_file, None
                return manifest_file, cached

            # Fetch from GitHub API
            async with sem:
                try:
                    url = f"https://api.github.com/repos/{github_owner}/{repo_name}/contents/{manifest_file}"
                    r = await http_client.get(url, headers=github_headers)
                    if r.status_code == 200:
                        data = r.json()
                        download_url = data.get('download_url')
                        if download_url:
                            content_resp = await http_client.get(download_url, follow_redirects=True)
                            if content_resp.status_code == 200:
                                fetch_stats["ok"] += 1
                                new_manifests[cache_key] = content_resp.text
                                return manifest_file, content_resp.text
                            elif content_resp.status_code == 403:
                                fetch_stats["rate_limited"] += 1
                                return manifest_file, None
                            else:
                                fetch_stats["error"] += 1
                    elif r.status_code == 404:
                        fetch_stats["not_found"] += 1
                        new_manifests[cache_key] = "__404__"
                    elif r.status_code == 403:
                        fetch_stats["rate_limited"] += 1
                        return manifest_file, None
                    else:
                        fetch_stats["error"] += 1
                except Exception as e:
                    fetch_stats["error"] += 1
                    pass
                return manifest_file, None

        for idx, repo_name in enumerate(target_repos):
            if (idx + 1) % 50 == 0:
                print(f"  [{idx+1}/{len(target_repos)}] Fetching manifests...", flush=True)

            # Check which manifest files exist from the tree
            extras = extras_data.get(f"__extras__:{repo_name}", {})

            # Fetch all manifest files concurrently
            tasks = []
            for lang, spec in MANIFEST_SPECS.items():
                for manifest_file in spec['files']:
                    tasks.append(fetch_manifest(repo_name, manifest_file))

            results = await asyncio.gather(*tasks)

            repo_dep_map = defaultdict(set)
            for manifest_file, content in results:
                if content and manifest_file in PARSERS:
                    deps = PARSERS[manifest_file](content)
                    if deps:
                        # Find ecosystem for this manifest
                        for lang, spec in MANIFEST_SPECS.items():
                            if manifest_file in spec['files']:
                                eco = spec['ecosystem']
                                repo_dep_map[eco].update(deps)
                                all_deps[eco].update(deps)
                                break

            if repo_dep_map:
                repo_deps[repo_name] = {eco: sorted(deps) for eco, deps in repo_dep_map.items()}

        print(f"  Found dependencies in {len(repo_deps)} repos", flush=True)
        print(f"  Fetch stats: {fetch_stats['ok']} downloaded, {fetch_stats['cached']} cached, "
              f"{fetch_stats['not_found']} not found, "
              f"{fetch_stats['rate_limited']} rate limited, {fetch_stats['error']} errors", flush=True)

        # Batch-write new manifest cache entries
        if new_manifests:
            bernies_ns.set_many(new_manifests)
            print(f"  Cached {len(new_manifests)} new manifests", flush=True)
        for eco, deps in sorted(all_deps.items()):
            print(f"    {eco}: {len(deps)} unique packages", flush=True)

        # ── Check maintainer data for unique dependencies ──
        dep_health = {}  # (ecosystem, pkg) -> health dict
        dep_users = defaultdict(set)  # (ecosystem, pkg) -> set of repos

        # Build reverse map
        for repo, eco_deps in repo_deps.items():
            for eco, deps in eco_deps.items():
                for dep in deps:
                    dep_users[(eco, dep)].add(repo)

        # Only check deps used by 2+ repos, or all if total is manageable
        total_unique = sum(len(d) for d in all_deps.values())
        if total_unique > 500:
            check_deps = [(eco, dep) for (eco, dep), repos in dep_users.items()
                         if len(repos) >= 2 and eco in REGISTRY_CHECKS]
            print(f"  Checking {len(check_deps)} shared dependencies (of {total_unique} total)", flush=True)
        else:
            check_deps = [(eco, dep) for eco, dep in dep_users.keys()
                         if eco in REGISTRY_CHECKS]
            print(f"  Checking {len(check_deps)} dependencies", flush=True)

        # Load cached health data (avoid re-querying registries/GitHub)
        # rescan skips the report cache but KEEPS health data — it accumulates
        # across runs. Only orchestrator fresh=true clears everything.
        health_cache_keys = [k for k in manifest_keys if k.startswith("health:")]
        cached_health = bernies_ns.get_many(health_cache_keys) if health_cache_keys else {}
        print(f"  Health cache: {len(cached_health)} entries", flush=True)
        new_health_cache = {}
        health_stats = {"cached": 0, "checked": 0, "failed": 0}

        check_sem = asyncio.Semaphore(5)

        def is_valid_health(h):
            """Check if cached health data is usable."""
            if not h or not isinstance(h, dict):
                return False
            if h.get('asf_internal'):
                return True

            mc = h.get('maintainer_count', 0)
            names = h.get('maintainers', [])
            total = h.get('total_contributors', 0)
            has_names = names and any(n for n in names)

            # Clearly good data — trust regardless of api_success
            if mc >= 3:
                return True
            if mc >= 2 and has_names:
                return True

            # Suspect data (mc ≤ 1) — require evidence it's real
            if h.get('api_success') and total > 0:
                return True  # API worked and got contributor data
            if h.get('api_success') and has_names:
                return True  # API worked and got actual names

            return False

        async def check_dep(eco, pkg):
            cache_key = f"health:{eco}:{pkg}"

            # Check cache — only use if it has real data
            cached = cached_health.get(cache_key)
            if cached and is_valid_health(cached):
                # Recalculate maintainer_count using max(active, total)
                # in case the entry was cached before this logic was added
                total = cached.get('total_contributors', 0)
                mc = cached.get('maintainer_count', 0)
                if total > mc:
                    cached['maintainer_count'] = total
                health_stats["cached"] += 1
                return (eco, pkg), cached

            async with check_sem:
                checker = REGISTRY_CHECKS.get(eco)
                if not checker:
                    return (eco, pkg), None
                result = await checker(pkg)
                if result and result.get('maintainer_count', 0) > 0:
                    health_stats["checked"] += 1
                    new_health_cache[cache_key] = result
                else:
                    health_stats["failed"] += 1
                return (eco, pkg), result

        results = await asyncio.gather(*[check_dep(eco, pkg) for eco, pkg in check_deps])
        uncheckable = []  # (eco, pkg, repos_count)
        for (eco, pkg), health in results:
            if health:
                dep_health[(eco, pkg)] = health
            else:
                repos = dep_users.get((eco, pkg), set())
                uncheckable.append((eco, pkg, len(repos)))

        # Cache new health results
        if new_health_cache:
            bernies_ns.set_many(new_health_cache)

        print(f"  Got maintainer data for {len(dep_health)} packages "
              f"({health_stats['cached']} cached, {health_stats['checked']} fresh, "
              f"{health_stats['failed']} failed)", flush=True)

        # ── Classify risk ──
        # Stability heuristic: packages with low recent activity but high
        # total contributor count are likely stable/mature, not abandoned.
        # junit, protobuf, etc. don't need frequent commits.
        risky = []
        for (eco, pkg), health in sorted(dep_health.items()):
            if health.get('asf_internal'):
                continue
            mc = health.get('maintainer_count', 0)
            total = health.get('total_contributors', 0)
            archived = health.get('archived', False)
            repos = dep_users.get((eco, pkg), set())

            if archived:
                risk = 'critical'
            elif mc == 0 and total == 0:
                risk = 'high'
            elif mc == 0 and total >= 5:
                # No recent activity but has historical contributors — stable/dormant
                risk = 'medium'
            elif mc <= 1 and total >= 10:
                # Very few recent but many historical — likely stable
                risk = 'low'
                health['stability_note'] = f'stable ({total} total contributors, {mc} active past year)'
            elif mc == 1:
                risk = 'high'
            elif mc == 2:
                risk = 'medium'
            else:
                risk = 'low'

            health['risk'] = risk
            health['repo_count'] = len(repos)
            if risk in ('critical', 'high', 'medium'):
                risky.append((eco, pkg, health, repos))

        risky.sort(key=lambda x: ({'critical': 0, 'high': 1, 'medium': 2}.get(x[2]['risk'], 3),
                                   -x[2]['repo_count']))

        # ── Generate report ──
        lines = []
        lines.append(f"# Bernies: Dependency Health — {github_owner}\n")
        lines.append("Identifies project dependencies with low bus factor: packages maintained "
                     "by too few people. Named after the [Weekend at Bernies]"
                     "(https://github.com/andrew/weekend-at-bernies) pattern where a project "
                     "appears alive but its maintainers have moved on.\n")

        lines.append("## Summary\n")
        lines.append(f"- **{len(repo_deps)}** repos with parseable dependency manifests")
        lines.append(f"- **{total_unique}** unique dependencies across all ecosystems")
        lines.append(f"- **{len(dep_health)}** checked against registries and GitHub")
        lines.append(f"- **{len(risky)}** flagged with maintainer risk")
        lines.append(f"- **{len(uncheckable)}** could not be verified (no registry data or source repo found)\n")

        lines.append("## Methodology\n")
        lines.append("Each dependency is checked against its package registry (PyPI, npm, crates.io, "
                     "RubyGems) for maintainer data, and against GitHub for contributor activity and "
                     "archived status. For Go and Maven, GitHub is the primary data source since those "
                     "registries don't expose maintainer information.\n")
        lines.append("Maintainer counts use **active contributors in the past year**, filtered for bots. "
                     "When a package has few recent contributors but many historical ones (10+), it is "
                     "classified as **stable** rather than at-risk — mature projects like junit or protobuf "
                     "don't need frequent commits.\n")
        lines.append("Maven dependencies with `org.apache.*` groupIds are excluded — ASF projects have "
                     "≥3 PMC members by governance policy.\n")

        if not risky:
            lines.append("No dependencies flagged with maintainer risk.\n")
        else:
            lines.append("## Flagged Dependencies\n")
            lines.append("| Risk | Package | Ecosystem | Maintainers | Used By |")
            lines.append("|------|---------|-----------|-------------|---------|")
            for eco, pkg, health, repos in risky:
                mc = health.get('maintainer_count', '?')
                names = ', '.join(health.get('maintainers', [])[:3])
                lines.append(f"| {health['risk'].upper()} | `{pkg}` | {eco} | {mc} ({names}) | {len(repos)} repos |")
            lines.append("")

            # Detail by risk level
            for risk_level in ('critical', 'high', 'medium'):
                items = [(e, p, h, r) for e, p, h, r in risky if h['risk'] == risk_level]
                if not items:
                    continue
                lines.append(f"## {risk_level.upper()} ({len(items)} packages)\n")
                for eco, pkg, health, repos in items:
                    mc = health.get('maintainer_count', '?')
                    version = health.get('version', '?')
                    names = ', '.join(health.get('maintainers', []))
                    source = health.get('source_repo', '')

                    lines.append(f"### `{pkg}` ({eco})\n")
                    lines.append(f"- Version: {version}")
                    lines.append(f"- Maintainers: {mc}")
                    if names:
                        lines.append(f"- Names: {names}")
                    if source:
                        lines.append(f"- Source: {source}")
                    lines.append(f"- Used by **{len(repos)} repos**:")
                    for repo in sorted(repos)[:15]:
                        lines.append(f"  - {github_owner}/{repo}")
                    if len(repos) > 15:
                        lines.append(f"  - ...and {len(repos) - 15} more")
                    lines.append("")

        # Ecosystem breakdown
        lines.append("## Dependencies by Ecosystem\n")
        lines.append("| Ecosystem | Repos | Unique Deps | Checked | Flagged |")
        lines.append("|-----------|-------|-------------|---------|---------|")
        for eco in sorted(all_deps.keys()):
            n_repos = len([r for r, d in repo_deps.items() if eco in d])
            n_deps = len(all_deps[eco])
            n_checked = len([1 for (e, _), h in dep_health.items() if e == eco])
            n_flagged = len([1 for e, _, h, _ in risky if e == eco])
            lines.append(f"| {eco} | {n_repos} | {n_deps} | {n_checked} | {n_flagged} |")
        lines.append("")

        # PMC breakdown
        def extract_pmc(repo_name):
            name = repo_name
            if name.startswith('incubator-'):
                name = name[len('incubator-'):]
            return name.split('-')[0]

        pmc_risky = {}  # pmc -> [(eco, pkg, health, repos)]
        for eco, pkg, health, repos in risky:
            for repo in repos:
                pmc = extract_pmc(repo)
                pmc_risky.setdefault(pmc, [])
                if (eco, pkg) not in [(e, p) for e, p, _, _ in pmc_risky[pmc]]:
                    pmc_risky[pmc].append((eco, pkg, health, repos))

        if pmc_risky:
            lines.append("## By Project\n")
            lines.append("| Project | Risky Deps | Worst | Report |")
            lines.append("|---------|-----------|-------|--------|")
            for pmc in sorted(pmc_risky.keys()):
                items = pmc_risky[pmc]
                worst = min(items, key=lambda x: {'critical': 0, 'high': 1, 'medium': 2}.get(x[2]['risk'], 3))
                lines.append(f"| {pmc} | {len(items)} | {worst[2]['risk'].upper()} | [pmcs/{pmc}.md](pmcs/{pmc}.md) |")
            lines.append("")

        # Uncheckable packages
        if uncheckable:
            uncheckable.sort(key=lambda x: (-x[2], x[0], x[1]))
            lines.append("## Uncheckable Dependencies\n")
            lines.append(f"{len(uncheckable)} dependencies could not be verified — no source repository "
                         "found in the package registry, the registry returned no data, or the GitHub "
                         "repo no longer exists. These are not necessarily at risk but cannot be assessed.\n")

            # Group by ecosystem
            uncheckable_by_eco = {}
            for eco, pkg, n_repos in uncheckable:
                uncheckable_by_eco.setdefault(eco, []).append((pkg, n_repos))

            lines.append("| Ecosystem | Unverified | Example packages |")
            lines.append("|-----------|-----------|-----------------|")
            for eco in sorted(uncheckable_by_eco.keys()):
                items = uncheckable_by_eco[eco]
                examples = ', '.join(f'`{p}`' for p, _ in sorted(items, key=lambda x: -x[1])[:3])
                lines.append(f"| {eco} | {len(items)} | {examples} |")
            lines.append("")

        lines.append("---\n")
        lines.append(f"*Checked {len(dep_health)} dependencies across {len(repo_deps)} repos. "
                     f"{len(risky)} flagged, {len(uncheckable)} unverifiable. "
                     f"org.apache.* deps excluded (ASF-maintained).*")

        report = "\n".join(lines)

        # Store report + per-PMC dependency data for PMC page integration
        bernies_ns = data_store.use_namespace(f"ci-bernies:{github_owner}")
        couch_data = {
            "latest_report": report,
            "latest_data": json.dumps({
                'generated_at': datetime.now(timezone.utc).isoformat(),
                'dep_health': {f"{e}:{p}": h for (e, p), h in dep_health.items()},
                'risky_count': len(risky),
            }),
        }

        # Per-PMC dependency risk data (read by security agent for PMC pages)
        for pmc, items in pmc_risky.items():
            couch_data[f"pmc:{pmc}"] = json.dumps([
                {
                    'package': pkg,
                    'ecosystem': eco,
                    'risk': health['risk'],
                    'maintainer_count': health.get('maintainer_count', 0),
                    'maintainers': health.get('maintainers', []),
                    'source_repo': health.get('source_repo', ''),
                }
                for eco, pkg, health, _ in items
            ])

        bernies_ns.set_many(couch_data)

        return {"outputText": report}

    finally:
        await http_client.aclose()