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

# asvs_guidance_digest
#
# Drafts one audit guidance digest per repo from what people decided in
# triage (scans that remember), for a person to accept. A scan loads only
# the accepted version, so a draft changes nothing until someone looks at
# what it changes and accepts it on the Memory page's Triage tab.
#
# What it reads, from every memory domain the run reads:
#   - guidance a scan of the repo would load: a person's at any tier, an
#     agent's once curated (memory.guidance);
#   - every disposition on the repo's findings, demoted ones included:
#     false positives (wrong, and needs context), duplicates, by design;
#   - optionally, legacy audit_guidance: namespaces, while both run.
#
# What it writes: guidance:digest:<owner/repo>, at raw trust, a new version
# when the rules changed. Rules are grouped as design decisions, context
# the scanner lacks, and known false-positive patterns. Code, not the
# prompt, enforces:
#   - every rule cites at least one record it was given, and only those;
#   - a rule's paths are only paths its cited records name;
#   - a single "the finding is wrong" record is never a pattern: it is
#     listed under known false positives with its file.
#
# Run it as a workload, from the Triage tab's prompt when decisions are
# newer than the accepted digest.
#
# Inputs (inputText = JSON object):
#   repo           (required) owner/repo
#   audited        (optional) audited paths whose findings count too, e.g.
#                             ["apache/airflow/airflow-core"]; default [repo]
#   namespaces     (optional) legacy audit_guidance: namespaces to fold in
#
# Env: ASVS_MEDIUM_* (the tier), ASVS_DIGEST_MAX_TOKENS, ASVS_DIGEST_TIMEOUT.


async def run(input_dict, tools):
    import json
    import os
    import re

    def _err(msg):
        return {"outputText": json.dumps({"error": msg})}

    try:
        try:
            params = json.loads(input_dict.get("inputText") or "{}")
        except Exception as e:
            return _err(f"inputText must be JSON: {e}")
        repo = (params.get("repo") or "").strip().strip("/")
        if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
            return _err("repo is owner/repo")
        audited = [a.strip().strip("/") for a in (params.get("audited") or [repo]) if str(a).strip()]
        legacy_ns = [n for n in (params.get("namespaces") or []) if str(n).startswith("audit_guidance:")]
        mem = globals().get("memory")
        if mem is None or not getattr(mem, "enabled", False):
            return _err("memory is off on this gofannon (MEMORY_ENABLED)")
        if not getattr(mem, "can_write", False):
            return _err("this run may not write memory")

        _OMIT = ("none", "off", "")
        _missing = []

        def _env_str(name):
            raw = os.environ.get(name)
            if raw is None or raw.strip() == "":
                _missing.append(name)
                return None
            return raw.strip()

        def _env_int(name):
            raw = _env_str(name)
            if raw is None:
                return None
            try:
                return int(raw)
            except ValueError:
                raise RuntimeError(f"{name}={raw!r} is not an integer")

        def _env_flag(name):
            """Optional on/off variable: True, False, or None when unset
            (None leaves it to gofannon's model config)."""
            raw = (os.environ.get(name) or "").strip().lower()
            if raw in ("1", "true", "yes", "on"):
                return True
            if raw in ("0", "false", "no", "off"):
                return False
            return None

        def _stream_kw(t):
            """stream= for call_llm, only when this tier sets it, so an
            unset variable sends nothing a gofannon without stream support
            would reject."""
            flag = t.get("stream")
            return {} if flag is None else {"stream": flag}

        def _load_tiers(tier_names, extra_names=()):
            resolved = {}
            for tn in tier_names:
                p = f"ASVS_{tn}_"
                resolved[tn] = {
                    "provider": _env_str(p + "PROVIDER"),
                    "model": _env_str(p + "MODEL"),
                    "max_tokens": _env_int(p + "MAX_TOKENS"),
                    "reasoning": _env_str(p + "REASONING"),
                    "temperature": _env_str(p + "TEMPERATURE"),
                    "timeout": _env_int(p + "TIMEOUT"),
                    "concurrency": _env_int(p + "CONCURRENCY"),
                    "stream": _env_flag(p + "STREAM"),
                }
            extras = {}
            for name in extra_names:
                extras[name] = _env_str(name)
            if _missing:
                raise RuntimeError(
                    f"[{AGENT_NAME}] MISSING REQUIRED ENVIRONMENT VARIABLES "
                    f"({len(_missing)}):\n"
                    + "\n".join(f"  - {k}" for k in sorted(_missing))
                    + "\n\nThese agents have no fallback defaults by design: config"
                    "\nlives in env, not in code. Set them as env_vars on the"
                    "\norchestrator agent in the Governor UI (downstream agents"
                    "\ninherit via the call chain), or on this agent directly if"
                    "\ninvoking it standalone."
                    "\n\nReference: agents/env/asvs_orchestrate.env or examples/bedrock.env"
                )
            return resolved, extras

        def _make_tier(resolved):
            def tier(name, **overrides):
                """Resolve a tier into call_llm kwargs.

                Returns {provider, model, params, timeout, concurrency}.
                `params` maps onto call_llm(parameters=...), `timeout` onto its
                timeout arg. Overrides apply to params keys; timeout/concurrency
                are lifted out. An override of None omits that key.
                """
                cfg = resolved[name]
                params = {"max_tokens": cfg["max_tokens"]}
                # none-means-omit. NOTE: for newer Claude models, reasoning_effort
                # is translated by llm_service into thinking={"type":"adaptive"}
                # + output_config={"effort": ...}. Omitting it turns adaptive
                # thinking OFF -- it is not a no-op.
                if cfg["reasoning"].lower() not in _OMIT:
                    params["reasoning_effort"] = cfg["reasoning"]
                if cfg["temperature"].lower() not in _OMIT:
                    params["temperature"] = float(cfg["temperature"])
                timeout = cfg["timeout"]
                concurrency = cfg["concurrency"]
                for k, v in overrides.items():
                    if k == "timeout":
                        timeout = v
                    elif k == "concurrency":
                        concurrency = v
                    elif v is None:
                        params.pop(k, None)
                    elif isinstance(v, str) and v.lower() in _OMIT:
                        # none-means-omit also applies to overrides, so
                        # tier(..., reasoning_effort="none") drops the param rather
                        # than injecting the literal string "none" (invalid at the API).
                        params.pop(k, None)
                    else:
                        params[k] = v
                # Temperature vs thinking is reconciled in Governor's llm_service from each
                # model's config (rejects_temperature[_with_thinking] /
                # requires_nonzero_temperature_with_thinking). Formerly a provider-name
                # rule copied into every agent; see harmonization 4e/5d.
                return {"provider": cfg["provider"], "model": cfg["model"],
                        "params": params, "timeout": timeout, "stream": cfg["stream"],
                        "concurrency": concurrency}
            return tier

        AGENT_NAME = "asvs_guidance_digest"
        _resolved, _extras = _load_tiers(("MEDIUM",), ("ASVS_DIGEST_MAX_TOKENS", "ASVS_DIGEST_TIMEOUT"))
        tier = _make_tier(_resolved)
        LLM = tier("MEDIUM", max_tokens=int(_extras["ASVS_DIGEST_MAX_TOKENS"]),
                   timeout=int(_extras["ASVS_DIGEST_TIMEOUT"]))

        # ----- The records -------------------------------------------------
        g = await mem.guidance(repo, None)
        current = g.get("digest")
        records = {}
        for e in g.get("entries") or []:
            kind = {"policy": "always use", "decision": "design decision",
                    "convention": "context"}.get(e.get("type"), e.get("type"))
            records[e["id"]] = {"id": e["id"], "kind": kind, "title": e.get("title") or e.get("summary"),
                                "text": (e.get("body") or "")[:1200], "paths": []}
        origins = sorted({f"asvs:finding:{a}" for a in audited} 
                         # Findings other scanners wrote to memory, by origin prefix.
                         | {f"{o.strip()}:finding:{a}" for a in [repo, *audited]
                            for o in (os.environ.get("ASVS_OTHER_FINDING_ORIGINS") or "").split(",") if o.strip()})
        decided = await mem.search(None, domain="*", origins=origins, include_inactive=True,
                                   disposition="any", limit=1000)

        # Decisions held out for evaluation (Triage: decision.holdout) stay
        # out of the digest until seen again in ASVS_HOLDOUT_SHOWN_AFTER
        # later runs (default 3). Same rule as the orchestrator's.
        def _held_out(h):
            _d = h.get("decision") if isinstance(h.get("decision"), dict) else {}
            if not (h.get("holdout") or _d.get("holdout")):
                return False
            _seen = h.get("seen_in_runs")
            _n = len(_seen) if isinstance(_seen, (list, tuple, set)) else int(_seen or 0)
            try:
                _after = int(os.environ.get("ASVS_HOLDOUT_SHOWN_AFTER") or 3)
            except ValueError:
                _after = 3
            return _n < _after

        decided = [h for h in decided if not _held_out(h)]
        label = {"fp_wrong": "false positive: the finding is wrong",
                 "fp_context": "false positive: the scanner lacked context",
                 "duplicate": "duplicate", "by_design": "by design", "valid": "valid"}
        for h in decided:
            if h.get("disposition") == "valid":
                continue
            f = ((h.get("evidence") or {}).get("finding") or {})
            records[h["id"]] = {"id": h["id"], "kind": label.get(h["disposition"], h["disposition"]),
                                "disposition": h["disposition"],
                                "title": h.get("title") or h.get("summary"),
                                "text": " ".join(str(h.get("why") or "").split())[:600],
                                "paths": [f["file"]] if f.get("file") else [],
                                "cwe": f.get("cwe")}
        for ns in legacy_ns:
            try:
                store = data_store.use_namespace(ns)
                for k in store.list_keys() or []:
                    v = store.get(k)
                    rid = f"{ns}::{k}"
                    records[rid] = {"id": rid, "kind": "legacy guidance file", "title": k,
                                    "text": (v if isinstance(v, str) else json.dumps(v))[:2000], "paths": []}
            except Exception as e:
                print(f"[digest] WARN: could not read {ns} ({type(e).__name__}: {e})", flush=True)
        if not records:
            return {"outputText": json.dumps({"repo": repo, "written": None,
                                              "note": "nothing decided for this repo yet"})}
        print(f"[digest] {repo}: {len(records)} record(s) "
              f"({sum(1 for r in records.values() if r.get('disposition'))} dispositions)", flush=True)

        # ----- One model call: cluster into rules -------------------------
        prompt = (
            "You turn a security project's triage decisions into audit guidance for the next scan "
            f"of {repo}. Each record below is a decision a person made or guidance they wrote, "
            "with its id.\n\n"
            "Group the records by the component or path, the weakness (CWE or ASVS area) and the "
            "reason, and write one rule per group: what a scan should know, why, and the paths it "
            "covers. Sections: design (decisions the project made), context (facts about the code "
            "a scanner lacks), patterns (recurring false positives). A rule is only as wide as its "
            "records: never name a path no cited record names. Cite every record a rule rests on "
            "by its id, and only ids given here. Leave out a record that supports no rule.\n\n"
            "Return ONLY JSON: {\"rules\": [{\"section\": \"design|context|patterns\", "
            "\"rule\": \"one or two sentences\", \"why\": \"one sentence\", "
            "\"paths\": [\"...\"], \"cites\": [\"record id\"]}]}\n\nRECORDS:\n"
            + "\n".join(json.dumps(r, default=str) for r in records.values()))
        # The answer is a small JSON object. A model that spends its whole
        # output budget reasoning returns nothing at all, and an empty answer
        # parsed as "no rules" used to be written as a version 0-rule draft
        # waiting for acceptance. So: one retry with less reasoning and the
        # same ceiling, and if the answer is still unusable, write nothing.
        def _parse_rules(raw):
            m = re.search(r"\{[\s\S]*\}", raw or "")
            if not m:
                return None
            try:
                got = json.loads(m.group()).get("rules")
            except Exception:
                return None
            return got if isinstance(got, list) else None

        attempts = [("as configured", LLM["params"])]
        if str(LLM["params"].get("reasoning_effort") or "").lower() not in ("low", "minimal"):
            attempts.append(("reasoning low", {**LLM["params"], "reasoning_effort": "low"}))
        rules, why_none = None, ""
        for label, prm in attempts:
            try:
                raw, _ = await call_llm(provider=LLM["provider"], model=LLM["model"],
                                        messages=[{"role": "user", "content": prompt}],
                                        parameters=prm, timeout=LLM["timeout"], **_stream_kw(LLM))
            except Exception as e:
                raw, why_none = "", f"{type(e).__name__}: {e}"
            rules = _parse_rules(raw)
            if rules is not None:
                break
            why_none = why_none or ("empty answer" if not (raw or "").strip() else "no JSON rules in the answer")
            print(f"[digest] {label}: {why_none}" + ("; retrying" if label != attempts[-1][0] else ""),
                  flush=True)
        if rules is None:
            return _err(f"no digest drafted: the model gave no usable answer ({why_none}); "
                        f"nothing written. Raise ASVS_DIGEST_MAX_TOKENS or lower ASVS_MEDIUM_REASONING.")

        # ----- What code enforces -----------------------------------------
        kept, one_offs, dropped = [], [], 0
        for r in rules:
            if not isinstance(r, dict) or not str(r.get("rule") or "").strip():
                dropped += 1
                continue
            cites = [c for c in (r.get("cites") or []) if c in records]
            if not cites:
                dropped += 1
                continue
            allowed = {p for c in cites for p in records[c]["paths"]}
            paths = [p for p in (r.get("paths") or []) if any(
                p == a or a.startswith(p.rstrip("/") + "/") or p.startswith(a) for a in allowed)
                     or any(p in records[c]["text"] for c in cites)]
            section = r.get("section") if r.get("section") in ("design", "context", "patterns") else "context"
            wrong = [c for c in cites if records[c].get("disposition") == "fp_wrong"]
            if len(cites) == 1 and wrong:
                one_offs.append(records[cites[0]])
                continue
            if section == "patterns" and len(cites) < 2:
                section = "context"
            kept.append({"section": section, "rule": " ".join(str(r["rule"]).split()),
                         "why": " ".join(str(r.get("why") or "").split()), "paths": paths, "cites": cites})
        if dropped:
            print(f"[digest] dropped {dropped} rule(s) citing nothing it was given", flush=True)

        # ----- Render, and write a new version if the rules changed -------
        def _rules_md(kept, one_offs):
            out = []
            for sec, title in (("design", "Design decisions"), ("context", "Context the scanner lacks"),
                               ("patterns", "Known false-positive patterns")):
                rows = [k for k in kept if k["section"] == sec]
                if not rows:
                    continue
                out += [f"## {title}", ""]
                for k in rows:
                    line = f"- {k['rule']}"
                    if k["why"]:
                        line += f" {k['why']}"
                    if k["paths"]:
                        line += f" Paths: {', '.join(k['paths'])}."
                    out.append(line + f" [{', '.join(k['cites'])}]")
                out.append("")
            if one_offs:
                out += ["## Known false positives", ""]
                for r in one_offs:
                    out.append(f"- {r['title']}" + (f" (`{r['paths'][0]}`)" if r["paths"] else "")
                               + f": {r['text']} [{r['id']}]")
                out.append("")
            return "\n".join(out).rstrip() + "\n"

        if not kept and not one_offs:
            return _err(f"no digest drafted: {len(rules)} rule(s) came back and none cited "
                        f"a record it was given; nothing written")
        rules_md = _rules_md(kept, one_offs)
        cur_body = (current or {}).get("body") or ""
        cur_rules = cur_body.split("\n\n", 2)[-1] if cur_body else ""
        if cur_body and cur_rules.strip() == rules_md.strip():
            print("[digest] the rules are the same as the accepted digest; nothing written", flush=True)
            return {"outputText": json.dumps({"repo": repo, "written": None, "unchanged": True,
                                              "rules": len(kept)})}
        # Nor a second draft identical to one still waiting.
        try:
            for h in await mem.search(None, origins=[f"guidance:digest:{repo}"], limit=50):
                if h.get("trust_tier") == "raw" and (not current or h["id"] != current["id"]):
                    d = await mem.get(h["id"])
                    if d and d["body"].split("\n\n", 2)[-1].strip() == rules_md.strip():
                        print(f"[digest] {h['id']} already drafts these rules; nothing written", flush=True)
                        return {"outputText": json.dumps({"repo": repo, "written": None,
                                                          "waiting": h["id"], "rules": len(kept)})}
        except Exception as e:
            print(f"[digest] WARN: could not check waiting drafts ({type(e).__name__})", flush=True)
        vm = re.search(r"Version (\d+)", cur_body)
        version = int(vm.group(1)) + 1 if vm else 1
        body = (f"# Audit guidance digest: {repo}\n\n"
                f"Version {version} · from {len(records)} records · drafted by {AGENT_NAME}\n\n"
                + rules_md)
        eid = await mem.write(
            summary=f"Audit guidance digest for {repo}, version {version}: {len(kept)} rules",
            body=body, type="convention", title=f"Audit guidance digest: {repo}",
            source=sorted({c for k in kept for c in k["cites"]} | {r["id"] for r in one_offs})[:200],
            origin=f"guidance:digest:{repo}", model=LLM["model"])
        print(f"[digest] wrote version {version} as {eid}: {len(kept)} rule(s), "
              f"{len(one_offs)} known false positive(s); waiting for a person to accept it", flush=True)
        return {"outputText": json.dumps({"repo": repo, "written": eid, "version": version,
                                          "rules": len(kept), "known_false_positives": len(one_offs),
                                          "dropped": dropped})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
