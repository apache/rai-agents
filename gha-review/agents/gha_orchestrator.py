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
gha_orchestrator

Runs the full pipeline and pushes reports to a GitHub repo.
Inputs: github_owner, read_pat, write_repo, write_directory, write_pat, fresh.
"""

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx

async def run(input_dict, tools):
    mcpc = {url: RemoteMCPClient(remote_url=url) for url in tools.keys()}
    http_client = httpx.AsyncClient()
    try:
        import json

        github_owner = input_dict.get("github_owner", "").strip()
        read_pat = input_dict.get("read_pat", "").strip()
        write_repo = input_dict.get("write_repo", "").strip()
        write_directory = input_dict.get("write_directory", "").strip()
        write_pat = input_dict.get("write_pat", "").strip()
        fresh = str(input_dict.get("fresh", "false")).lower().strip() in ("true", "1", "yes")

        for name, val in [("github_owner", github_owner), ("read_pat", read_pat),
                          ("write_repo", write_repo), ("write_directory", write_directory),
                          ("write_pat", write_pat)]:
            if not val:
                return {"outputText": f"Error: `{name}` is required."}

        pushed = []
        errors = []
        collected_files = {}  # filepath -> content (for batch commit)

        def collect_file(filename, content):
            """Stage a file for batch commit."""
            filepath = f"{write_directory}/{filename}" if write_directory else filename
            collected_files[filepath] = content
            pushed.append((filename, "OK"))
            print(f"  ✓ {filename}", flush=True)

        async def push_all_collected(commit_msg):
            """Push all collected files in a single Git commit."""
            if not collected_files:
                return

            import base64
            import asyncio

            # Use a fresh client for the push (longer timeout for large files)
            push_client = httpx.AsyncClient(timeout=60)

            headers = {
                "Authorization": f"Bearer {write_pat}",
                "Accept": "application/vnd.github+json",
            }
            api = "https://api.github.com"

            try:
                # 1. Get current HEAD
                ref_resp = await push_client.get(
                    f"{api}/repos/{write_repo}/git/ref/heads/main",
                    headers=headers)
                if ref_resp.status_code != 200:
                    ref_resp = await push_client.get(
                        f"{api}/repos/{write_repo}/git/ref/heads/master",
                        headers=headers)
                if ref_resp.status_code != 200:
                    print(f"  ✗ Could not get branch ref: {ref_resp.status_code} {ref_resp.text[:200]}", flush=True)
                    errors.append(f"Batch push: branch ref: {ref_resp.status_code}")
                    return
                ref_data = ref_resp.json()
                head_sha = ref_data["object"]["sha"]
                branch_ref = ref_data["ref"]

                # 2. Get current tree
                commit_resp = await push_client.get(
                    f"{api}/repos/{write_repo}/git/commits/{head_sha}",
                    headers=headers)
                if commit_resp.status_code != 200:
                    errors.append(f"Batch push: could not get commit: {commit_resp.status_code}")
                    return
                base_tree = commit_resp.json()["tree"]["sha"]

                # 3. Create blobs concurrently (10-way parallel)
                blob_sem = asyncio.Semaphore(5)
                blob_results = {}  # filepath -> sha

                async def create_blob(filepath, content):
                    async with blob_sem:
                        try:
                            blob_resp = await push_client.post(
                                f"{api}/repos/{write_repo}/git/blobs",
                                headers=headers,
                                json={
                                    "content": base64.b64encode(content.encode("utf-8")).decode("utf-8"),
                                    "encoding": "base64",
                                },
                                timeout=30)
                            if blob_resp.status_code == 201:
                                return filepath, blob_resp.json()["sha"]
                            else:
                                body = blob_resp.text[:200]
                                errors.append(f"Batch push: blob {filepath}: HTTP {blob_resp.status_code} {body}")
                                return filepath, None
                        except Exception as e:
                            errors.append(f"Batch push: blob {filepath}: {e}")
                            return filepath, None

                blob_tasks = [create_blob(fp, content)
                             for fp, content in sorted(collected_files.items())]
                blob_done = await asyncio.gather(*blob_tasks)

                tree_items = []
                for filepath, sha in blob_done:
                    if sha:
                        tree_items.append({
                            "path": filepath,
                            "mode": "100644",
                            "type": "blob",
                            "sha": sha,
                        })

                print(f"  Created {len(tree_items)}/{len(collected_files)} blobs", flush=True)

                if len(tree_items) < len(collected_files):
                    failed = len(collected_files) - len(tree_items)
                    print(f"  ✗ {failed} blobs failed", flush=True)
                    # Show first few errors
                    push_errors = [e for e in errors if 'blob' in e]
                    for e in push_errors[:3]:
                        print(f"    {e}", flush=True)

                if not tree_items:
                    errors.append("Batch push: no blobs created")
                    return

                # 4. Create tree
                tree_resp = await push_client.post(
                    f"{api}/repos/{write_repo}/git/trees",
                    headers=headers,
                    json={"base_tree": base_tree, "tree": tree_items})
                if tree_resp.status_code != 201:
                    errors.append(f"Batch push: tree creation failed: {tree_resp.status_code}")
                    return
                new_tree_sha = tree_resp.json()["sha"]

                # 5. Create commit
                commit_create_resp = await push_client.post(
                    f"{api}/repos/{write_repo}/git/commits",
                    headers=headers,
                    json={
                        "message": commit_msg,
                        "tree": new_tree_sha,
                        "parents": [head_sha],
                    })
                if commit_create_resp.status_code != 201:
                    errors.append(f"Batch push: commit creation failed: {commit_create_resp.status_code}")
                    return
                new_commit_sha = commit_create_resp.json()["sha"]

                # 6. Update branch ref
                ref_update_resp = await push_client.patch(
                    f"{api}/repos/{write_repo}/git/{branch_ref}",
                    headers=headers,
                    json={"sha": new_commit_sha})
                if ref_update_resp.status_code != 200:
                    errors.append(f"Batch push: ref update failed: {ref_update_resp.status_code}")
                    return

                print(f"\n  Batch commit: {len(tree_items)} files in 1 commit ({new_commit_sha[:8]})", flush=True)

            except Exception as e:
                errors.append(f"Batch push: {type(e).__name__}: {e}")
                print(f"  ✗ Batch push error: {e}", flush=True)
            finally:
                await push_client.aclose()

        async def run_agent(name, **kwargs):
            try:
                result = await gofannon_client.call(
                    agent_name=name,
                    input_dict={k: str(v) for k, v in kwargs.items() if v},
                )
                return result.get("outputText", "")
            except Exception as e:
                errors.append(f"Agent {name}: {e}")
                print(f"  ✗ AGENT {name}: {e}", flush=True)
                return None

        async def push_multi_file_output(output, fallback_name):
            """Parse JSON {files: {name: content}} and route to directories."""
            if not output:
                return
            try:
                data = json.loads(output)
                files = data.get("files", {})
                for fname, content in sorted(files.items()):
                    # Route channel files to channels/ directory
                    if fname.startswith("channel-"):
                        ch_name = fname.replace("channel-", "").replace(".md", "")
                        target = f"channels/{ch_name}.md"
                    # Route PMC files to pmcs/ directory
                    elif fname.startswith("pmc-"):
                        pmc_name = fname.replace("pmc-", "").replace(".md", "")
                        target = f"pmcs/{pmc_name}.md"
                    # Route index files
                    elif fname == "channels-index.md":
                        target = "channels/README.md"
                    elif fname == "pmcs-index.md":
                        target = "pmcs/README.md"
                    else:
                        # Top-level file, use as-is
                        target = fname
                    collect_file(target, content)
                return
            except (json.JSONDecodeError, AttributeError):
                pass
            collect_file(fallback_name, output)

        def generate_readme(owner):
            return f"""# GitHub Actions Security Review: {owner}

Automated CI/CD security and publishing analysis. Start with [brief.md](brief.md) for the executive action plan.

## Reports

| Report | Description |
|--------|-------------|
| [brief.md](brief.md) | Executive action plan — what to fix first |
| [review.md](review.md) | Combined risk assessment with per-repo breakdown |
| [publishing.md](publishing.md) | Workflow classification: release, snapshot, CI, docs |
| [security.md](security.md) | Org-wide security summary grouped by severity |
| [publishing_detail.md](publishing_detail.md) | Enriched: secrets, action SHAs, triggers, run history |
| [publishing_risks.md](publishing_risks.md) | Dangerous publishing patterns |
| [artifact_verification.md](artifact_verification.md) | Registry cross-reference: verified vs phantom packages |
| [action_health.md](action_health.md) | GitHub Actions dependency health |
| [bernies.md](bernies.md) | Project dependency bus factor analysis |

## Per-Channel Reports

Publishing detail broken down by distribution channel. See [channels/](channels/) for the full list.

| Channel | Report |
|---------|--------|
| PyPI | [channels/pypi.md](channels/pypi.md) |
| npm | [channels/npm.md](channels/npm.md) |
| Maven Central | [channels/maven_central.md](channels/maven_central.md) |
| Docker Hub | [channels/docker_hub.md](channels/docker_hub.md) |
| crates.io | [channels/crates_io.md](channels/crates_io.md) |
| NuGet | [channels/nuget.md](channels/nuget.md) |
| GitHub Releases | [channels/github_releases.md](channels/github_releases.md) |
| Helm | [channels/helm.md](channels/helm.md) |
| ghcr.io | [channels/ghcr.md](channels/ghcr.md) |

## Per-Project Security Reports

Security findings grouped by ASF project (PMC). See [pmcs/](pmcs/) for all projects.

Each project page tracks finding history across scans — resolved findings are noted
so progress is visible over time. Projects with no active findings show their
resolved history.

## Machine-Readable

| File | Description |
|------|-------------|
| [json_export.json](json_export.json) | Structured export of all repos, workflows, classifications, findings |

## jq Examples

```bash
# Top 10 repos by finding count
jq -r '.repos[] | select(.findings | length > 0) | [.repo, (.findings | length)] | @tsv' json_export.json | sort -t$'\\t' -k2 -rn | head -10

# All CRITICAL findings
jq -r '.repos[].findings[] | select(.severity == "CRITICAL") | [.check, .file, .detail[:80]] | @tsv' json_export.json

# Repos publishing to PyPI with auth method
jq -r '.repos[] | select(.ecosystems[] == "pypi") | [.repo, (.workflows[] | select(.publishes and (.ecosystems[] == "pypi")) | .auth_method)] | @tsv' json_export.json

# Trusted publishing migration candidates
jq -r '.repos[] | select(.trusted_publishing.migration_needed) | [.repo, (.trusted_publishing.eligible_ecosystems | join(","))] | @tsv' json_export.json
```
"""

        # ── Fresh: clear all cached data ──
        if fresh:
            NAMESPACES = [
                f"ci-workflows:{github_owner}",
                f"ci-classification:{github_owner}",
                f"ci-report:{github_owner}",
                f"ci-security:{github_owner}",
                f"ci-publishing-detail:{github_owner}",
                f"ci-artifact-verify:{github_owner}",
                f"ci-action-health:{github_owner}",
                f"ci-bernies:{github_owner}",
                f"ci-combined:{github_owner}",
            ]
            print(f"\n{'='*60}", flush=True)
            print(f"Fresh run: clearing all cached data", flush=True)
            print(f"{'='*60}\n", flush=True)
            total_cleared = 0
            for ns_name in NAMESPACES:
                try:
                    ns = data_store.use_namespace(ns_name)
                    cleared = ns.clear()
                    if cleared:
                        total_cleared += cleared
                        print(f"  Cleared {cleared} keys from {ns_name}", flush=True)
                except Exception as e:
                    print(f"  Could not clear {ns_name}: {e}", flush=True)
            print(f"  Total: {total_cleared} keys cleared\n", flush=True)

        # ══════════════════════════════════════════════════
        # Phase 1: Prefetch
        # ══════════════════════════════════════════════════

        print(f"\n{'='*60}", flush=True)
        print(f"Phase 1: Prefetch — {github_owner}", flush=True)
        print(f"{'='*60}\n", flush=True)

        prefetch_stats = {}
        prefetch_output = await run_agent("gha_prefetch",
            github_owner=github_owner,
            read_pat=read_pat)

        if prefetch_output is None:
            return {"outputText": "Error: Prefetch failed.\n\n" + "\n".join(errors)}
        try:
            prefetch_stats = json.loads(prefetch_output)
        except Exception:
            pass

        # ══════════════════════════════════════════════════
        # Phase 2: Analysis + Reports
        # ══════════════════════════════════════════════════

        print(f"\n{'='*60}", flush=True)
        print(f"Phase 2: Analysis + Reports", flush=True)
        print(f"{'='*60}\n", flush=True)

        print("▸ Publishing classification...", flush=True)
        publishing_report = await run_agent("gha_publishing",
            github_owner=github_owner)
        if publishing_report:
            collect_file("publishing.md", publishing_report)

        print("▸ Security analysis...", flush=True)
        security_report = await run_agent("gha_security",
            github_owner=github_owner)
        await push_multi_file_output(security_report, "security.md")

        print("▸ Publishing detail...", flush=True)
        detail_output = await run_agent("gha_publishing_detail",
            github_owner=github_owner,
            read_pat=read_pat)
        await push_multi_file_output(detail_output, "publishing_detail.md")

        print("▸ Artifact verification...", flush=True)
        verify_output = await run_agent("gha_artifact_verify",
            github_owner=github_owner)
        await push_multi_file_output(verify_output, "artifact_verification.md")

        print("▸ Action health...", flush=True)
        action_health_report = await run_agent("gha_action_health",
            github_owner=github_owner,
            read_pat=read_pat)
        if action_health_report:
            collect_file("action_health.md", action_health_report)

        print("▸ Bernies (dependency health)...", flush=True)
        bernies_report = await run_agent("gha_bernies",
            github_owner=github_owner,
            read_pat=read_pat)
        if bernies_report:
            collect_file("bernies.md", bernies_report)

        print("▸ Combined review...", flush=True)
        review_report = await run_agent("gha_review",
            github_owner=github_owner)
        if review_report:
            collect_file("review.md", review_report)

        print("▸ Executive brief...", flush=True)
        brief_report = await run_agent("gha_brief",
            github_owner=github_owner)
        if brief_report:
            collect_file("brief.md", brief_report)

        print("▸ JSON export...", flush=True)
        json_report = await run_agent("gha_json_export",
            github_owner=github_owner)
        if json_report:
            collect_file("json_export.json", json_report)

        # ── README ──
        print("▸ Report index...", flush=True)
        readme = generate_readme(github_owner)
        collect_file("README.md", readme)

        # ── Batch push all files in one commit ──
        print(f"\n▸ Pushing {len(collected_files)} files...", flush=True)
        await push_all_collected(f"CI scan: {github_owner} ({len(collected_files)} reports)")

        # ══════════════════════════════════════════════════
        # Summary
        # ══════════════════════════════════════════════════

        summary = []
        summary.append(f"# CI Security Scan: {github_owner}\n")

        if prefetch_stats:
            summary.append("## Prefetch\n")
            for k in ('repos', 'wf_fetched', 'wf_skipped', 'wf_yaml_cached', 'ca_total', 'errors'):
                summary.append(f"- {k}: {prefetch_stats.get(k, '?')}")
            summary.append("")

        if brief_report:
            for line in brief_report.split("\n"):
                if line.startswith("*") and "repos scanned" in line:
                    summary.append("## Scan\n")
                    summary.append(line)
                    summary.append("")
                    break

        n_ok = sum(1 for _, s in pushed if s == "OK")
        n_err = sum(1 for _, s in pushed if s != "OK")

        summary.append("## Files\n")
        summary.append(f"Target: `{write_repo}/{write_directory}/`\n")
        for fname, status in pushed:
            icon = "✓" if status == "OK" else "✗"
            summary.append(f"- [{icon}] `{fname}`")
        summary.append("")

        if errors:
            summary.append(f"## Errors ({len(errors)})\n")
            for e in errors:
                summary.append(f"- {e}")
            summary.append("")

        summary.append("---\n")
        summary.append(f"*{n_ok} files pushed, {n_err} errors.*")

        return {"outputText": "\n".join(summary)}

    finally:
        await http_client.aclose()