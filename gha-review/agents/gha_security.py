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
gha_security

Pattern-matches 12 security checks against cached workflow YAML.
No LLM calls — pure regex and structural analysis.

Inputs: github_owner, redacted_severity (optional)
Reads:  ci-workflows:{github_owner}
Writes: ci-security:{github_owner}
"""
from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx

async def run(input_dict, tools):
    mcpc = { url : RemoteMCPClient(remote_url = url) for url in tools.keys() }
    http_client = httpx.AsyncClient()
    try:
        github_owner = input_dict.get("github_owner", "apache")
        redacted_severity = input_dict.get("redacted_severity", "").strip().upper()
        SEV_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        def is_severity_redacted(sev):
            """Return True if sev is at or above the redacted_severity threshold."""
            if not redacted_severity:
                return False
            try:
                return SEV_ORDER.index(sev) >= SEV_ORDER.index(redacted_severity)
            except ValueError:
                return False

        print(f"Security scan starting for github_owner={github_owner}" +
              (f" (redacting {redacted_severity})" if redacted_severity else ""), flush=True)

        workflow_ns = data_store.use_namespace(f"ci-workflows:{github_owner}")
        security_ns = data_store.use_namespace(f"ci-security:{github_owner}")

        all_wf_keys = workflow_ns.list_keys()
        if not all_wf_keys:
            return {"outputText": "Error: no cached workflows found in `ci-workflows:" + github_owner + "`. "
                    "Run the Publishing Analyzer agent first."}

        # Build repo list from prefetch metadata (not raw key scan).
        # list_keys() may be capped at 10,000 which truncates L-Z repos
        # when the namespace has ~12,500 keys. Prefetch metadata keys
        # (__prefetch__:*) sort first and always fit within the cap.
        prefetch_keys = [k for k in all_wf_keys if k.startswith("__prefetch__:")]
        prefetch_data = workflow_ns.get_many(prefetch_keys) if prefetch_keys else {}

        repos = {}
        all_yaml_keys = []
        for pk, meta in prefetch_data.items():
            repo_name = pk.replace("__prefetch__:", "")
            if not meta or not isinstance(meta, dict) or not meta.get("complete"):
                continue
            wf_names = meta.get("workflows", [])
            if wf_names:
                repos[repo_name] = wf_names
                for wf in wf_names:
                    all_yaml_keys.append(f"{repo_name}/{wf}")

        # Also collect composite/extras keys we need
        composite_keys = [k for k in all_wf_keys if k.startswith("__composites__:")]
        extras_keys = [k for k in all_wf_keys if k.startswith("__extras__:")]

        # Bulk-read all YAML content + composites + extras
        all_read_keys = all_yaml_keys + composite_keys + extras_keys
        all_wf_data = workflow_ns.get_many(all_read_keys) if all_read_keys else {}
        print(f"Bulk-read {len(all_wf_data)} cached keys ({len(repos)} repos, {len(all_yaml_keys)} YAML files)", flush=True)

        TRUSTED_ORGS = {
            "actions", "github", "docker", "google-github-actions", "aws-actions",
            "azure", "hashicorp", "gradle", "ruby", "codecov", "peaceiris",
            "pypa", "peter-evans", "softprops", "JamesIves", "crazy-max",
            "dorny", "EnricoMi", "pnpm", "apache",
        }

        # ASF policy: actions in apache/*, github/*, actions/* MAY be used
        # without restrictions. Only actions outside these orgs MUST be
        # SHA-pinned. See https://infra.apache.org/github-actions-policy.html
        ASF_EXEMPT_ORGS = {"actions", "github", "apache"}

        PR_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment"}

        # --- Pattern matching helpers ---

        def is_sha_pinned(ref):
            if not ref:
                return False
            return len(ref) == 40 and all(c in "0123456789abcdef" for c in ref.lower())

        def extract_action_refs(content):
            refs = []
            for line in content.split("\n"):
                stripped = line.strip()
                if "uses:" in stripped:
                    idx = stripped.index("uses:")
                    action_ref = stripped[idx + 5:].strip().strip("'\"")
                    if "#" in action_ref:
                        action_ref = action_ref[:action_ref.index("#")].strip()
                    if action_ref and not action_ref.startswith("$"):
                        refs.append(action_ref)
            return refs

        def parse_action_ref(ref):
            if ref.startswith("./"):
                return {"type": "local", "path": ref, "raw": ref}
            if "@" in ref:
                action_path, version = ref.rsplit("@", 1)
                parts = action_path.split("/")
                org = parts[0] if parts else ""
                name = "/".join(parts[:2]) if len(parts) >= 2 else action_path
                return {"type": "remote", "org": org, "name": name, "full": action_path,
                        "version": version, "pinned": is_sha_pinned(version), "raw": ref}
            return {"type": "unknown", "raw": ref}

        def extract_triggers(content):
            triggers = set()
            in_on = False
            for line in content.split("\n"):
                stripped = line.strip()
                if stripped.startswith("on:"):
                    in_on = True
                    rest = stripped[3:].strip()
                    if rest.startswith("["):
                        for t in rest.strip("[]").split(","):
                            triggers.add(t.strip())
                        in_on = False
                    elif rest and not rest.startswith("#"):
                        triggers.add(rest.rstrip(":"))
                    continue
                if in_on:
                    if stripped and not stripped.startswith("#"):
                        if not line.startswith(" ") and not line.startswith("\t"):
                            in_on = False
                            continue
                        if ":" in stripped:
                            trigger_name = stripped.split(":")[0].strip()
                            if trigger_name and not trigger_name.startswith("-"):
                                triggers.add(trigger_name)
            return triggers

        def extract_permissions(content):
            perms = {}
            in_perms = False
            indent = 0
            for line in content.split("\n"):
                stripped = line.strip()
                if stripped.startswith("permissions:"):
                    rest = stripped[12:].strip()
                    if rest and rest != "{}" and not rest.startswith("#"):
                        perms["_level"] = rest
                        return perms
                    in_perms = True
                    indent = len(line) - len(line.lstrip())
                    continue
                if in_perms:
                    if not stripped or stripped.startswith("#"):
                        continue
                    cur_indent = len(line) - len(line.lstrip())
                    if cur_indent <= indent and stripped:
                        break
                    if ":" in stripped:
                        key, val = stripped.split(":", 1)
                        perms[key.strip()] = val.strip()
            return perms

        def find_injection_in_run_blocks(content, context_label="", triggers=None):
            """Find ${{ }} interpolation in run: blocks. Returns list of (severity, detail, line_num)."""
            findings = []
            in_run = False
            run_indent = 0
            current_step = ""

            for line_num, line in enumerate(content.split("\n"), 1):
                stripped = line.strip()

                if stripped.startswith("- name:"):
                    current_step = stripped[7:].strip().strip("'\"")

                if stripped.startswith("run:"):
                    in_run = True
                    run_indent = len(line) - len(line.lstrip())
                    run_content = stripped[4:].strip()
                    if run_content.startswith("|") or run_content.startswith(">"):
                        continue
                    if "${{" in run_content:
                        findings.extend(_classify_interpolation(run_content, current_step, context_label, triggers, line_num))
                    in_run = False
                    continue

                if in_run:
                    cur_indent = len(line) - len(line.lstrip())
                    if stripped and cur_indent <= run_indent:
                        in_run = False
                    elif "${{" in line:
                        findings.extend(_classify_interpolation(line, current_step, context_label, triggers, line_num))

            return findings

        def _classify_interpolation(line, step_name, context_label="", triggers=None, line_num=None):
            findings = []
            prefix = f" in {context_label}" if context_label else ""
            step_info = f" at step '{step_name}'" if step_name else ""
            triggers = triggers or set()

            import re as _re
            exprs = _re.findall(r'\$\{\{([^}]+)\}\}', line)

            # Determine if PR-related expressions are actually dangerous based on trigger
            # pull_request: fork PRs don't get secrets, so interpolation is low risk
            # pull_request_target: fork PRs DO get base repo secrets — dangerous
            has_prt = "pull_request_target" in triggers
            has_pr_only = "pull_request" in triggers and not has_prt

            for expr in exprs:
                expr = expr.strip()
                expr_lower = expr.lower()

                untrusted_patterns = [
                    "event.pull_request.title", "event.pull_request.body",
                    "event.pull_request.head.ref", "event.pull_request.head.label",
                    "event.issue.title", "event.issue.body",
                    "event.comment.body", "event.review.body",
                    "event.discussion.title", "event.discussion.body",
                ]
                if any(p in expr_lower for p in untrusted_patterns):
                    if has_pr_only:
                        # pull_request trigger: fork PRs don't get secrets
                        findings.append(("LOW",
                            f"Untrusted input `${{{{ {expr} }}}}` interpolated in run block"
                            f"{step_info}{prefix}. Trigger is `pull_request` (not `pull_request_target`), "
                            f"so fork PRs do not have access to secrets. "
                            f"Same-repo PRs are from committers. Shell injection possible but low impact.",
                            line_num))
                    else:
                        findings.append(("CRITICAL",
                            f"Direct interpolation of untrusted input `${{{{ {expr} }}}}` in run block"
                            f"{step_info}{prefix}. Exploitable by external contributors.",
                            line_num))
                    continue

                if "secrets." in expr_lower:
                    findings.append(("LOW",
                        f"Secret `${{{{ {expr} }}}}` directly interpolated in run block"
                        f"{step_info}{prefix}. Trusted value but risks log leakage.",
                        line_num))
                    continue

                if "event.inputs." in expr_lower or "inputs." in expr_lower:
                    findings.append(("LOW",
                        f"Workflow input `${{{{ {expr} }}}}` directly interpolated in run block"
                        f"{step_info}{prefix}. Trusted committer input but should use env: block.",
                        line_num))
                    continue

                github_controlled = [
                    "github.actor", "github.sha", "github.ref", "github.repository",
                    "github.run_id", "github.run_number", "github.workspace",
                    "github.ref_name", "github.head_ref", "github.base_ref",
                    "runner.", "matrix.", "steps.", "needs.", "env.",
                ]
                if any(p in expr_lower for p in github_controlled):
                    continue

            return findings

        def extract_trigger_event_types(content, trigger_name):
            """Extract event types for any trigger (e.g., pull_request_target, pull_request).
            Returns set of types like {'labeled', 'opened', 'synchronize'}."""
            types = set()
            in_trigger = False
            trigger_indent = 0
            for line in content.split("\n"):
                stripped = line.strip()
                indent = len(line) - len(line.lstrip())
                if stripped.startswith(trigger_name):
                    in_trigger = True
                    trigger_indent = indent
                    continue
                if in_trigger:
                    if stripped and indent <= trigger_indent and not stripped.startswith("types"):
                        break
                    if stripped.startswith("types:"):
                        rest = stripped[6:].strip()
                        if rest.startswith("["):
                            for t in rest.strip("[]").split(","):
                                types.add(t.strip())
                        continue
                    if stripped.startswith("-"):
                        types.add(stripped.lstrip("- ").strip())
            return types

        def extract_prt_event_types(content):
            """Extract event types for pull_request_target (e.g., labeled, opened, synchronize)."""
            return extract_trigger_event_types(content, "pull_request_target")

        def check_prt_checkout(content):
            triggers = extract_triggers(content)
            if "pull_request_target" not in triggers:
                return None

            # Parse checkout steps and their ref: parameters
            lines = content.split("\n")
            in_checkout = False
            checkout_indent = 0
            checkouts = []  # list of (has_ref, ref_value, checkout_line, ref_line)
            current_ref = None
            current_checkout_line = None
            current_ref_line = None

            for i, line in enumerate(lines):
                stripped = line.strip()
                indent = len(line) - len(line.lstrip())

                if "actions/checkout" in stripped and ("uses:" in stripped or "uses :" in stripped):
                    if in_checkout:
                        checkouts.append((current_ref is not None, current_ref or "",
                                          current_checkout_line, current_ref_line))
                    in_checkout = True
                    checkout_indent = indent
                    current_ref = None
                    current_checkout_line = i + 1  # 1-indexed
                    current_ref_line = None
                    continue

                if in_checkout:
                    if stripped and indent <= checkout_indent and not stripped.startswith("with:"):
                        checkouts.append((current_ref is not None, current_ref or "",
                                          current_checkout_line, current_ref_line))
                        in_checkout = False
                        current_ref = None
                        current_checkout_line = None
                        current_ref_line = None
                    elif "ref:" in stripped:
                        current_ref = stripped.split("ref:", 1)[1].strip()
                        current_ref_line = i + 1

            if in_checkout:
                checkouts.append((current_ref is not None, current_ref or "",
                                  current_checkout_line, current_ref_line))

            if not checkouts:
                return None

            # Classify each checkout
            pr_head_patterns = [
                "pull_request.head.sha",
                "pull_request.head.ref",
                "github.event.pull_request.head",
                "github.head_ref",
            ]

            checks_pr_head = False
            has_explicit_base = False
            has_no_ref = False
            finding_line = None

            for has_ref, ref_value, checkout_line, ref_line in checkouts:
                if not has_ref:
                    has_no_ref = True
                    finding_line = checkout_line
                    continue
                ref_lower = ref_value.lower()
                if any(pat in ref_lower for pat in pr_head_patterns):
                    checks_pr_head = True
                    finding_line = ref_line or checkout_line
                    break
                if "base.sha" in ref_lower or "base.ref" in ref_lower:
                    has_explicit_base = True
                    finding_line = checkout_line

            if not checks_pr_head:
                if has_no_ref and not has_explicit_base:
                    return ("INFO", "pull_request_target trigger with checkout action (default ref). "
                            "Default behavior checks out base branch — safe unless ref: is added later.",
                            finding_line)
                elif has_explicit_base:
                    return ("INFO", "pull_request_target trigger with explicit base ref checkout. Safe.",
                            finding_line)
                else:
                    return ("LOW", "pull_request_target trigger with checkout action using custom ref. "
                            "Verify the ref does not resolve to untrusted PR code.",
                            finding_line)

            # --- PR head IS checked out — assess mitigating factors ---

            # Factor 1: Event types — is this maintainer-gated?
            prt_types = extract_prt_event_types(content)
            maintainer_gated_types = {"labeled", "unlabeled", "assigned", "unassigned",
                                       "review_requested", "review_request_removed"}

            is_maintainer_gated = False
            if prt_types and prt_types.issubset(maintainer_gated_types):
                is_maintainer_gated = True

            # Factor 2: Permissions — what can the workflow actually do?
            perms = extract_permissions(content)
            dangerous_perms = {"contents", "packages", "id-token", "actions"}
            has_dangerous_perms = False
            perm_level = perms.get("_level", "")

            if perm_level in ("write-all",):
                has_dangerous_perms = True
            elif not perms:
                # No permissions block at all — inherits repo defaults (often broad)
                has_dangerous_perms = True
            else:
                for perm_name in dangerous_perms:
                    if perms.get(perm_name) == "write":
                        has_dangerous_perms = True
                        break

            # Build detail with mitigating factors
            mitigations = []
            if is_maintainer_gated:
                mitigations.append(f"trigger restricted to maintainer-gated events ({', '.join(sorted(prt_types))})")
            if not has_dangerous_perms:
                write_perms = [k for k, v in perms.items() if v == "write" and k != "_level"]
                mitigations.append(f"limited permissions ({', '.join(write_perms) if write_perms else 'read-only'})")

            # Determine severity
            if is_maintainer_gated and not has_dangerous_perms:
                return ("LOW",
                        "pull_request_target checks out PR head code, but risk is mitigated: "
                        + "; ".join(mitigations) + ". "
                        "Maintainer must trigger the workflow and permissions limit blast radius.",
                        finding_line)
            elif is_maintainer_gated:
                return ("MEDIUM",
                        "pull_request_target checks out PR head code with dangerous permissions, "
                        "but trigger requires maintainer action ("
                        + ", ".join(sorted(prt_types)) + "). "
                        "A maintainer labeling a malicious PR would grant it access to secrets.",
                        finding_line)
            elif not has_dangerous_perms:
                write_perms = [k for k, v in perms.items() if v == "write" and k != "_level"]
                return ("MEDIUM",
                        "pull_request_target checks out PR head code, but permissions are limited to: "
                        + (", ".join(write_perms) if write_perms else "read-only") + ". "
                        "Blast radius is reduced — no access to publishing secrets or contents:write.",
                        finding_line)
            else:
                return ("CRITICAL",
                        "pull_request_target trigger with explicit checkout of PR head code "
                        "(ref: github.event.pull_request.head). Untrusted PR code executes with "
                        "base repo secrets and write permissions.",
                        finding_line)

        def check_self_hosted(content, triggers):
            # Find first line with self-hosted
            sh_line = None
            for line_num, line in enumerate(content.split("\n"), 1):
                if "self-hosted" in line:
                    sh_line = line_num
                    break
            if sh_line is None:
                return None

            has_pr_trigger = bool(triggers & PR_TRIGGERS)
            if not has_pr_trigger:
                return ("INFO", "Uses self-hosted runners. Ensure runners are ephemeral.", sh_line)

            # --- PR trigger present — assess mitigating factors (same 2x2 as prt_checkout) ---

            # Factor 1: Event types — is this maintainer-gated?
            maintainer_gated_types = {"labeled", "unlabeled", "assigned", "unassigned",
                                       "review_requested", "review_request_removed"}
            pr_event_types = set()
            for t in ("pull_request_target", "pull_request"):
                if t in triggers:
                    pr_event_types |= extract_trigger_event_types(content, t)

            is_maintainer_gated = bool(pr_event_types) and pr_event_types.issubset(maintainer_gated_types)

            # Factor 2: Permissions — what can the workflow actually do?
            perms = extract_permissions(content)
            dangerous_perms = {"contents", "packages", "id-token", "actions"}
            has_dangerous_perms = False
            perm_level = perms.get("_level", "")

            if perm_level in ("write-all",):
                has_dangerous_perms = True
            elif not perms:
                has_dangerous_perms = True
            else:
                for perm_name in dangerous_perms:
                    if perms.get(perm_name) == "write":
                        has_dangerous_perms = True
                        break

            # Build detail with mitigating factors
            mitigations = []
            if is_maintainer_gated:
                mitigations.append(f"trigger restricted to maintainer-gated events ({', '.join(sorted(pr_event_types))})")
            if not has_dangerous_perms:
                write_perms = [k for k, v in perms.items() if v == "write" and k != "_level"]
                mitigations.append(f"limited permissions ({', '.join(write_perms) if write_perms else 'read-only'})")

            # Determine severity (same 2x2 as prt_checkout but HIGH ceiling instead of CRITICAL)
            if is_maintainer_gated and not has_dangerous_perms:
                return ("LOW",
                        "Self-hosted runner with PR trigger, but risk is mitigated: "
                        + "; ".join(mitigations) + ". "
                        "Maintainer must trigger the workflow and permissions limit blast radius.",
                        sh_line)
            elif is_maintainer_gated:
                return ("MEDIUM",
                        "Self-hosted runner with PR trigger and dangerous permissions, "
                        "but trigger requires maintainer action ("
                        + ", ".join(sorted(pr_event_types)) + "). "
                        "A maintainer labeling a malicious PR would grant runner access to secrets.",
                        sh_line)
            elif not has_dangerous_perms:
                write_perms = [k for k, v in perms.items() if v == "write" and k != "_level"]
                return ("MEDIUM",
                        "Self-hosted runner with PR trigger, but permissions are limited to: "
                        + (", ".join(write_perms) if write_perms else "read-only") + ". "
                        "Blast radius is reduced — no access to publishing secrets or contents:write.",
                        sh_line)
            else:
                return ("HIGH",
                        "Self-hosted runner with PR trigger. External contributors can "
                        "execute arbitrary code on self-hosted infrastructure with broad permissions.",
                        sh_line)

        def check_permissions(content):
            perms = extract_permissions(content)
            findings = []
            # Find the permissions: line
            perm_line = None
            for line_num, line in enumerate(content.split("\n"), 1):
                if line.strip().startswith("permissions:"):
                    perm_line = line_num
                    break
            level = perms.get("_level", "")
            if level in ("write-all", "read-all|write-all"):
                findings.append(("HIGH", "Workflow uses `permissions: write-all`. "
                                 "Follow least-privilege principle.", perm_line))
            write_perms = [k for k, v in perms.items() if v == "write" and k != "_level"]
            if len(write_perms) > 3:
                findings.append(("LOW", f"Requests write access to {len(write_perms)} scopes: "
                                 f"{', '.join(write_perms)}.", perm_line))
            return findings

        def check_cache_poisoning(content, triggers):
            has_pr = bool(triggers & {"pull_request", "pull_request_target"})
            has_cache = "actions/cache" in content
            if has_cache and has_pr:
                # Find the actions/cache line
                cache_line = None
                for line_num, line in enumerate(content.split("\n"), 1):
                    if "actions/cache" in line:
                        cache_line = line_num
                        break
                for line_num, line in enumerate(content.split("\n"), 1):
                    if "key:" in line and ("pull_request" in line or "head_ref" in line):
                        return ("HIGH", "Cache key derived from PR-controlled value. "
                                "A malicious PR could poison the cache.", line_num)
                return ("INFO", "Uses actions/cache with PR trigger. Verify cache keys "
                        "are not PR-controlled.", cache_line)
            return None

        def deduplicate_findings(findings):
            """Collapse repeated same-check same-file findings into summaries."""
            deduped = []
            # Group by (check, file, severity)
            groups = {}
            for f in findings:
                key = (f["check"], f["file"], f["severity"])
                groups.setdefault(key, []).append(f)

            def _collect_lines(items):
                """Collect non-null line numbers from a list of findings."""
                return sorted(set(item["line"] for item in items if item.get("line")))

            for (check, file, severity), items in groups.items():
                if len(items) == 1:
                    deduped.append(items[0])
                elif check in ("run_block_injection", "composite_action_injection"):
                    # Summarize: extract unique expressions
                    import re as _re
                    exprs = set()
                    for item in items:
                        found = _re.findall(r'`\$\{\{ ([^}]+) \}\}`', item["detail"])
                        exprs.update(found)
                    expr_list = sorted(exprs)[:5]
                    expr_str = ", ".join(f"`{e}`" for e in expr_list)
                    more = f" +{len(exprs) - 5} more" if len(exprs) > 5 else ""
                    collected = _collect_lines(items)
                    entry = {
                        "check": check,
                        "file": file,
                        "severity": severity,
                        "detail": (f"{len(items)} instances of direct interpolation in run blocks. "
                                   f"Expressions: {expr_str}{more}."),
                        "count": len(items),
                    }
                    if collected:
                        entry["lines"] = collected
                    deduped.append(entry)
                elif check == "composite_action_unpinned":
                    # Summarize unpinned refs inside one composite action
                    refs = [item["detail"].split("`")[1] if "`" in item["detail"] else "?" for item in items]
                    unique_refs = sorted(set(refs))
                    collected = _collect_lines(items)
                    entry = {
                        "check": check,
                        "file": file,
                        "severity": severity,
                        "detail": (f"{len(items)} unpinned action refs in composite action: "
                                   f"{', '.join(f'`{r}`' for r in unique_refs[:5])}"
                                   + (f" +{len(unique_refs)-5} more" if len(unique_refs) > 5 else "")),
                        "count": len(items),
                    }
                    if collected:
                        entry["lines"] = collected
                    deduped.append(entry)
                else:
                    # For other checks, keep first and note count
                    entry = dict(items[0])
                    if len(items) > 1:
                        entry["detail"] = f"({len(items)}x) {entry['detail']}"
                        entry["count"] = len(items)
                        collected = _collect_lines(items)
                        if collected:
                            entry["lines"] = collected
                    deduped.append(entry)

            return deduped


        # ===== Main scan loop =====
        all_findings = {}
        repos_scanned = 0
        pending_writes = {}  # accumulated for set_many after loop

        # For redacted mode: bulk-read all cached findings upfront
        if redacted_severity:
            sec_keys = security_ns.list_keys()
            finding_keys = [k for k in sec_keys if k.startswith("findings:")]
            cached_findings = security_ns.get_many(finding_keys) if finding_keys else {}
        else:
            cached_findings = {}

        for repo_name, wf_names in sorted(repos.items()):
            repos_scanned += 1

            if repos_scanned % 10 == 1:
                print(f"[{repos_scanned}/{len(repos)}] Scanning {repo_name}...", flush=True)

            # When redacting: use bulk-read findings, filter, don't rescan
            if redacted_severity:
                cached = cached_findings.get(f"findings:{repo_name}")
                if cached:
                    filtered = [f for f in cached if not is_severity_redacted(f.get("severity", "INFO"))]
                    if filtered:
                        all_findings[repo_name] = filtered
                continue

            repo_findings = []
            all_action_refs = []
            repo_triggers = set()

            # --- Analyze each cached workflow ---
            for wf_name in wf_names:
                # Skip composite action files — analyzed separately in Check 9
                if ".github/actions/" in wf_name:
                    continue

                content = all_wf_data.get(f"{repo_name}/{wf_name}")
                if not content or not isinstance(content, str):
                    continue

                triggers = extract_triggers(content)
                repo_triggers.update(triggers)
                action_refs = extract_action_refs(content)
                all_action_refs.extend([(wf_name, ref) for ref in action_refs])

                # Check 1: pull_request_target + checkout
                prt = check_prt_checkout(content)
                if prt:
                    repo_findings.append({"check": "prt_checkout", "severity": prt[0],
                                          "file": wf_name, "detail": prt[1],
                                          "line": prt[2] if len(prt) > 2 else None})

                # Check 2: Self-hosted runners
                sh = check_self_hosted(content, triggers)
                if sh:
                    repo_findings.append({"check": "self_hosted_runner", "severity": sh[0],
                                          "file": wf_name, "detail": sh[1],
                                          "line": sh[2] if len(sh) > 2 else None})

                # Check 3: Permissions
                for item in check_permissions(content):
                    repo_findings.append({"check": "broad_permissions", "severity": item[0],
                                          "file": wf_name, "detail": item[1],
                                          "line": item[2] if len(item) > 2 else None})

                # Check 4: Cache poisoning
                cp = check_cache_poisoning(content, triggers)
                if cp:
                    repo_findings.append({"check": "cache_poisoning", "severity": cp[0],
                                          "file": wf_name, "detail": cp[1],
                                          "line": cp[2] if len(cp) > 2 else None})

                # Check 5: Injection in workflow run blocks
                injections = find_injection_in_run_blocks(content, context_label=f"workflow {wf_name}", triggers=triggers)
                for item in injections:
                    repo_findings.append({"check": "run_block_injection", "severity": item[0],
                                          "file": wf_name, "detail": item[1],
                                          "line": item[2] if len(item) > 2 else None})

            # Check 6: Unpinned actions (repo-wide summary)
            unpinned = []
            third_party = []
            for wf_name, ref in all_action_refs:
                parsed = parse_action_ref(ref)
                if parsed["type"] == "local":
                    continue
                if parsed["type"] == "remote":
                    # ASF policy: actions in apache/*, github/*, actions/* are
                    # exempt from pinning requirements. Only flag unpinned refs
                    # for actions outside these namespaces.
                    if not parsed["pinned"] and parsed["org"] not in ASF_EXEMPT_ORGS:
                        unpinned.append({"file": wf_name, "action": parsed["raw"],
                                         "org": parsed["org"], "name": parsed["name"]})
                    if parsed["org"] not in TRUSTED_ORGS:
                        third_party.append({"file": wf_name, "action": parsed["raw"],
                                            "org": parsed["org"], "name": parsed["name"]})

            if unpinned:
                by_action = {}
                for u in unpinned:
                    by_action.setdefault(u["name"], []).append(u["file"])
                top = sorted(by_action.items(), key=lambda x: -len(x[1]))[:5]
                detail_parts = [f"`{name}` ({len(files)})" for name, files in top]
                repo_findings.append({
                    "check": "unpinned_actions", "severity": "MEDIUM",
                    "file": "(repo-wide)",
                    "detail": (f"{len(unpinned)} unpinned third-party action refs (mutable tags, "
                               f"outside actions/*/github/*/apache/*). "
                               f"Top: {', '.join(detail_parts)}."),
                    "count": len(unpinned), "total_refs": len(all_action_refs),
                })

            if third_party:
                unique = sorted(set(t["name"] for t in third_party))
                repo_findings.append({
                    "check": "third_party_actions", "severity": "INFO",
                    "file": "(repo-wide)",
                    "detail": (f"{len(unique)} third-party actions: "
                               f"{', '.join(unique[:10])}"
                               + (f" +{len(unique)-10} more" if len(unique) > 10 else "")),
                    "count": len(unique),
                })

            # --- Read extra files from prefetch cache ---

            # Check 7: CODEOWNERS (from prefetch __extras__)
            extras = all_wf_data.get(f"__extras__:{repo_name}")
            if extras:
                if not extras.get("has_codeowners"):
                    repo_findings.append({
                        "check": "missing_codeowners", "severity": "LOW",
                        "file": "(missing)",
                        "detail": "No CODEOWNERS file. Workflow changes have no mandatory review.",
                    })

                # Check 8: Dependabot / Renovate (from prefetch __extras__)
                if not extras.get("has_dependency_updates"):
                    repo_findings.append({
                        "check": "missing_dependency_updates", "severity": "LOW",
                        "file": "(missing)",
                        "detail": "No dependabot.yml or renovate.json found. ASF policy requires automated dependency management.",
                    })

            # Check 9: Composite actions — read from prefetch cache or fall back to GitHub
            composite_findings = []
            composite_analyzed = 0
            composite_total = 0

            # Collect (action_name, short_path, action_content) tuples
            composite_items = []

            composites_meta = all_wf_data.get(f"__composites__:{repo_name}")
            if composites_meta and composites_meta.get("complete"):
                cached_actions = composites_meta.get("actions", [])
                for short_path in cached_actions:
                    action_content = all_wf_data.get(f"{repo_name}/{short_path}")
                    if action_content:
                        action_name = short_path.replace(".github/actions/", "").rsplit("/", 1)[0]
                        composite_items.append((action_name, short_path, action_content))

            composite_total = len(composite_items)

            # Analyze each composite action
            for action_name, short_path, action_content in composite_items:
                composite_analyzed += 1

                # Run injection checks
                context = f"composite action .github/actions/{action_name}"
                injections = find_injection_in_run_blocks(action_content, context_label=context)
                for item in injections:
                    composite_findings.append({
                        "check": "composite_action_injection",
                        "severity": item[0],
                        "file": short_path,
                        "detail": item[1],
                        "line": item[2] if len(item) > 2 else None,
                    })

                # Check unpinned actions inside composite (only third-party per ASF policy)
                ca_refs = extract_action_refs(action_content)
                for ref in ca_refs:
                    parsed = parse_action_ref(ref)
                    if (parsed["type"] == "remote" and not parsed["pinned"]
                            and parsed["org"] not in ASF_EXEMPT_ORGS):
                        # Find the line with this uses: ref
                        ref_line = None
                        for ln, cl in enumerate(action_content.split("\n"), 1):
                            if ref in cl:
                                ref_line = ln
                                break
                        composite_findings.append({
                            "check": "composite_action_unpinned",
                            "severity": "MEDIUM",
                            "file": short_path,
                            "detail": (f"Composite action uses unpinned action `{parsed['raw']}`. "
                                       "Supply chain risk."),
                            "line": ref_line,
                        })

                # Check inputs.* directly in run blocks (hidden injection)
                has_input_injection = False
                input_inj_line = None
                in_run = False
                run_indent = 0
                for ln, cline in enumerate(action_content.split("\n"), 1):
                    cs = cline.strip()
                    if cs.startswith("run:"):
                        in_run = True
                        run_indent = len(cline) - len(cline.lstrip())
                        rest = cs[4:].strip()
                        if rest.startswith("|") or rest.startswith(">"):
                            continue
                        if "inputs." in rest and "${{" in rest:
                            has_input_injection = True
                            input_inj_line = ln
                            break
                    elif in_run:
                        ci = len(cline) - len(cline.lstrip())
                        if cs and ci <= run_indent:
                            in_run = False
                        elif "inputs." in cline and "${{" in cline:
                            has_input_injection = True
                            input_inj_line = ln
                            break

                if has_input_injection:
                    composite_findings.append({
                        "check": "composite_action_input_injection",
                        "severity": "MEDIUM",
                        "file": short_path,
                        "detail": (f"Composite action `{action_name}` directly interpolates "
                                   "`inputs.*` in run block. Not exploitable unless a calling workflow "
                                   "passes attacker-controlled values (PR title, branch name, comment body). "
                                   "Currently a latent injection surface — verify callers only pass trusted input."),
                        "line": input_inj_line,
                    })

            # Deduplicate composite findings per file before adding
            composite_findings = deduplicate_findings(composite_findings)
            repo_findings.extend(composite_findings)

            if composite_total > 0:
                print(f"  Composite actions: {composite_analyzed}/{composite_total} analyzed, "
                      f"{len(composite_findings)} finding(s)", flush=True)

            # Deduplicate all findings for this repo
            repo_findings = deduplicate_findings(repo_findings)

            # Accumulate for bulk write after loop
            pending_writes[f"findings:{repo_name}"] = repo_findings
            if repo_findings:
                all_findings[repo_name] = repo_findings

            await asyncio.sleep(0.1)

        # Bulk-write all findings in one CouchDB call
        if pending_writes:
            security_ns.set_many(pending_writes)
            print(f"Bulk-wrote findings for {len(pending_writes)} repos", flush=True)

        print(f"\n{'=' * 60}", flush=True)
        print(f"Security scan complete! {repos_scanned} repos", flush=True)
        total_findings = sum(len(f) for f in all_findings.values())
        print(f"Total findings: {total_findings} across {len(all_findings)} repos", flush=True)
        print(f"{'=' * 60}\n", flush=True)

        # ===== Build report =====
        report_title = f"CI Security Scan: {github_owner}"

        severity_counts = {}
        check_counts = {}
        for repo, findings in all_findings.items():
            for f in findings:
                sev = f.get("severity", "INFO")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                chk = f.get("check", "unknown")
                check_counts[chk] = check_counts.get(chk, 0) + 1

        # ── Report generation ──
        import hashlib

        EXCLUDE_FROM_REPORT = {'missing_codeowners'}
        SEV_ORDER_MAP = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

        def extract_pmc(repo_name):
            name = repo_name
            if name.startswith('incubator-'):
                name = name[len('incubator-'):]
            return name.split('-')[0]

        def wf_link(repo, f):
            """GitHub link to workflow file, with line number if available."""
            file = f.get("file", "")
            base = f"https://github.com/{github_owner}/{repo}/blob/HEAD/.github/workflows/{file}"
            if f.get("line"):
                return f"[{file}#L{f['line']}]({base}#L{f['line']})"
            return f"[{file}]({base})"

        def finding_hash(f):
            """Stable identity for a finding across runs."""
            key = f"{f.get('check','')}:{f.get('file','')}:{f.get('detail','')[:60]}"
            return hashlib.md5(key.encode()).hexdigest()[:12]

        # Filter out excluded checks from display
        display_findings = {}
        for repo, findings in all_findings.items():
            filtered = [f for f in findings if f.get("check") not in EXCLUDE_FROM_REPORT]
            if filtered:
                display_findings[repo] = filtered

        # Severity counts (display only)
        severity_counts = {}
        check_counts = {}
        for repo, findings in display_findings.items():
            for f in findings:
                sev = f.get("severity", "INFO")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                chk = f.get("check", "unknown")
                check_counts[chk] = check_counts.get(chk, 0) + 1
        total_findings = sum(severity_counts.values())

        # Group by severity
        by_severity = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        for repo, findings in display_findings.items():
            for f in findings:
                sev = f.get("severity", "INFO")
                if sev in by_severity:
                    by_severity[sev].append((repo, f))

        # Group by PMC
        pmc_findings = {}  # pmc -> {repo -> [findings]}
        for repo, findings in display_findings.items():
            pmc = extract_pmc(repo)
            pmc_findings.setdefault(pmc, {}).setdefault(repo, []).extend(findings)

        # ── Progress tracking ──
        history_ns = data_store.use_namespace(f"ci-security-history:{github_owner}")
        previous_raw = None
        try:
            previous_raw = history_ns.get("previous_findings")
        except Exception:
            pass
        previous = {}
        if previous_raw and isinstance(previous_raw, dict):
            previous = previous_raw  # {repo: [hash1, hash2, ...]}

        # Compute current hashes
        current_hashes = {}  # {repo: [hash1, ...]}
        for repo, findings in display_findings.items():
            current_hashes[repo] = [finding_hash(f) for f in findings]

        # Find resolved findings
        resolved_raw = None
        try:
            resolved_raw = history_ns.get("resolved_findings")
        except Exception:
            pass
        resolved_all = resolved_raw if isinstance(resolved_raw, list) else []

        # New resolutions this run
        from datetime import datetime, timezone as tz_mod
        run_date = datetime.now(tz_mod.utc).strftime("%Y-%m-%d")
        for repo, prev_hashes in previous.items():
            curr = set(current_hashes.get(repo, []))
            for h in prev_hashes:
                if h not in curr:
                    resolved_all.append({"hash": h, "repo": repo, "resolved_date": run_date})

        # Save current state for next run
        if not redacted_severity:
            try:
                history_ns.set_many({
                    "previous_findings": current_hashes,
                    "resolved_findings": resolved_all,
                })
            except Exception as e:
                print(f"  Warning: could not save history: {e}", flush=True)

        # Resolved findings by PMC
        resolved_by_pmc = {}
        for r in resolved_all:
            pmc = extract_pmc(r.get("repo", ""))
            resolved_by_pmc.setdefault(pmc, []).append(r)

        # ── Generate main security.md (summary linking to PMC pages) ──
        lines = []
        lines.append(f"# Security Analysis: {github_owner}\n")
        lines.append(f"**{len(display_findings)}** repos with findings, "
                     f"**{total_findings}** total findings across "
                     f"**{len(pmc_findings)}** projects.\n")

        lines.append("## Summary by Severity\n")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            items = by_severity.get(sev, [])
            if not items:
                continue
            lines.append(f"### {sev} ({len(items)} findings)\n")
            # Group by check type within severity
            by_check = {}
            for repo, f in items:
                chk = f.get("check", "unknown")
                by_check.setdefault(chk, []).append((repo, f))
            for chk, chk_items in sorted(by_check.items(), key=lambda x: -len(x[1])):
                # Dedupe to PMC level
                affected_pmcs = sorted(set(extract_pmc(r) for r, _ in chk_items))
                pmc_links = ', '.join(f"[{p}](pmcs/{p}.md)" for p in affected_pmcs)
                lines.append(f"**{chk}** ({len(chk_items)} findings) — {pmc_links}\n")
            lines.append("")

        lines.append("## Projects\n")
        lines.append("| Project | Findings | Worst Severity | Report |")
        lines.append("|---------|----------|---------------|--------|")
        for pmc in sorted(pmc_findings.keys()):
            repos = pmc_findings[pmc]
            n = sum(len(fs) for fs in repos.values())
            worst = "INFO"
            for fs in repos.values():
                for f in fs:
                    if SEV_ORDER_MAP.get(f.get("severity","INFO"), 4) < SEV_ORDER_MAP.get(worst, 4):
                        worst = f["severity"]
            lines.append(f"| {pmc} | {n} | {worst} | [pmcs/{pmc}.md](pmcs/{pmc}.md) |")
        lines.append("")

        lines.append("---\n")
        lines.append(f"*{repos_scanned} repos scanned, {total_findings} findings.*")

        report_title = f"Security Analysis: {github_owner}"

        # ── Build multi-file output ──
        files = {}
        files['security.md'] = "\n".join(lines)

        # ── Read bernies per-PMC dependency data ──
        bernies_ns = data_store.use_namespace(f"ci-bernies:{github_owner}")
        pmc_dep_data = {}  # pmc -> [dep risk entries]
        try:
            all_pmc_names = set(pmc_findings.keys())
            # Also check PMCs that might only have dep risks, not security findings
            bernies_keys = bernies_ns.list_keys()
            for k in bernies_keys:
                if k.startswith("pmc:"):
                    all_pmc_names.add(k.replace("pmc:", ""))
            for pmc in all_pmc_names:
                try:
                    raw = bernies_ns.get(f"pmc:{pmc}")
                    if raw and isinstance(raw, str):
                        pmc_dep_data[pmc] = json.loads(raw)
                except Exception:
                    pass
        except Exception as e:
            print(f"  Note: could not read bernies data: {e}", flush=True)

        # ── Per-PMC pages ──
        all_pmc_keys = set(pmc_findings.keys()) | set(pmc_dep_data.keys())
        for pmc in sorted(all_pmc_keys):
            repos = pmc_findings.get(pmc, {})
            pmc_lines = []
            n_findings = sum(len(fs) for fs in repos.values())
            dep_risks = pmc_dep_data.get(pmc, [])

            pmc_lines.append(f"# {pmc}\n")
            summary_parts = []
            if repos:
                summary_parts.append(f"**{len(repos)}** repos, **{n_findings}** active findings")
            if dep_risks:
                summary_parts.append(f"**{len(dep_risks)}** dependencies flagged")
            pmc_lines.append(f"{', '.join(summary_parts) or 'No active issues'}.\n")

            # Security findings by severity
            if repos:
                pmc_by_sev = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
                for repo, findings in repos.items():
                    for f in findings:
                        sev = f.get("severity", "INFO")
                        if sev in pmc_by_sev:
                            pmc_by_sev[sev].append((repo, f))

                for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                    items = pmc_by_sev[sev]
                    if not items:
                        continue
                    pmc_lines.append(f"## {sev}\n")
                    for repo, f in sorted(items, key=lambda x: (x[0], x[1].get("file",""))):
                        pmc_lines.append(f"- **{github_owner}/{repo}** {wf_link(repo, f)} — "
                                        f"[{f['check']}] {f['detail']}")
                    pmc_lines.append("")

            # Dependency risks from bernies
            if dep_risks:
                pmc_lines.append("## Dependency Risks\n")
                pmc_lines.append("Dependencies with low bus factor ([full report](../bernies.md)).\n")
                pmc_lines.append("| Risk | Package | Ecosystem | Maintainers |")
                pmc_lines.append("|------|---------|-----------|-------------|")
                for dep in sorted(dep_risks, key=lambda d: {'critical': 0, 'high': 1, 'medium': 2}.get(d.get('risk', ''), 3)):
                    mc = dep.get('maintainer_count', '?')
                    names = ', '.join(dep.get('maintainers', [])[:3])
                    source = dep.get('source_repo', '')
                    pkg_display = f"[`{dep['package']}`]({source})" if source else f"`{dep['package']}`"
                    pmc_lines.append(f"| {dep['risk'].upper()} | {pkg_display} | {dep['ecosystem']} | {mc} ({names}) |")
                pmc_lines.append("")

            # Resolved findings
            pmc_resolved = resolved_by_pmc.get(pmc, [])
            if pmc_resolved:
                pmc_lines.append("## Resolved\n")
                for r in sorted(pmc_resolved, key=lambda x: x.get("resolved_date", "")):
                    pmc_lines.append(f"- ~~{r.get('repo', '?')}~~ resolved {r.get('resolved_date', '?')}")
                pmc_lines.append("")

            files[f"pmc-{pmc}.md"] = "\n".join(pmc_lines)

        # PMC pages for projects with ONLY resolved findings (all clear)
        for pmc, resolved_list in resolved_by_pmc.items():
            if pmc not in pmc_findings:
                clear_lines = [f"# {pmc}\n",
                               "All clear. No active security findings.\n",
                               "## Resolved\n"]
                for r in sorted(resolved_list, key=lambda x: x.get("resolved_date", "")):
                    clear_lines.append(f"- ~~{r.get('repo', '?')}~~ resolved {r.get('resolved_date', '?')}")
                clear_lines.append("")
                files[f"pmc-{pmc}.md"] = "\n".join(clear_lines)

        # ── PMC index ──
        pmcs_index = ["# Project Security Reports\n",
                      f"**{len(pmc_findings)}** projects with active findings.\n"]
        pmcs_index.append("| Project | Repos | Findings | Worst | Report |")
        pmcs_index.append("|---------|-------|----------|-------|--------|")
        # Sort by worst severity, then finding count
        def pmc_sort_key(pmc):
            repos = pmc_findings.get(pmc, {})
            worst = 4
            n = 0
            for fs in repos.values():
                n += len(fs)
                for f in fs:
                    s = SEV_ORDER_MAP.get(f.get("severity","INFO"), 4)
                    if s < worst:
                        worst = s
            return (worst, -n)

        for pmc in sorted(pmc_findings.keys(), key=pmc_sort_key):
            repos = pmc_findings[pmc]
            n = sum(len(fs) for fs in repos.values())
            worst = "INFO"
            for fs in repos.values():
                for f in fs:
                    if SEV_ORDER_MAP.get(f.get("severity","INFO"), 4) < SEV_ORDER_MAP.get(worst, 4):
                        worst = f["severity"]
            pmcs_index.append(f"| {pmc} | {len(repos)} | {n} | {worst} | [{pmc}.md]({pmc}.md) |")
        pmcs_index.append("")
        files["pmcs-index.md"] = "\n".join(pmcs_index)

        print(f"Generated {len(files)} security report files ({len(pmc_findings)} PMC pages)", flush=True)

        # Store stats (original findings including codeowners, for json_export compatibility)
        if not redacted_severity:
            all_severity_counts = {}
            all_check_counts = {}
            for repo, findings in all_findings.items():
                for f in findings:
                    sev = f.get("severity", "INFO")
                    all_severity_counts[sev] = all_severity_counts.get(sev, 0) + 1
                    chk = f.get("check", "unknown")
                    all_check_counts[chk] = all_check_counts.get(chk, 0) + 1

            security_ns.set_many({
                "latest_report": files['security.md'],
                "latest_stats": {
                    "repos_scanned": repos_scanned,
                    "repos_with_findings": len(all_findings),
                    "total_findings": sum(all_severity_counts.values()),
                    "severity_counts": all_severity_counts,
                    "check_counts": all_check_counts,
                },
            })

        return {"outputText": json.dumps({"files": files})}

    finally:
        await http_client.aclose()