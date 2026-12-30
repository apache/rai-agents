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

# asvs_guidance_propose
#
# Turns guidance kept outside memory into proposals in triage (scans that
# remember): each file of a legacy audit_guidance: namespace, and any text
# you paste (a past run's _suggested_audit_guidance.md, say). Nothing
# reaches a scan until a person accepts a proposal on the Memory page's
# Triage tab, where it becomes guidance written by them. That way imported
# guidance comes in by the one path every guidance entry uses, and nothing
# is half-imported.
#
# A proposal names where it came from in its source ("<namespace>::<key>"),
# so the orchestrator, with guidanceSource=both, skips a memory entry whose
# file it already loads from the data store. A file proposed before (any
# proposal or guidance with the same source or summary, rejected ones
# included) is not proposed again.
#
# Proposals are written to the run's memory domain, so run it for the
# project whose scans should get the guidance. Private guidance stays where
# it is until who may read memory is settled.
#
# Inputs (inputText = JSON object):
#   repo        (required) owner/repo the guidance is for
#   namespaces  (optional) audit_guidance: namespaces to propose, a file each
#   texts       (optional) [{"name": "...", "content": "..."}], one proposal each
#
# No model is called.


async def run(input_dict, tools):
    import json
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
        namespaces = [n.strip() for n in (params.get("namespaces") or []) if str(n).strip()]
        bad = [n for n in namespaces if not n.startswith("audit_guidance:")]
        if bad:
            return _err(f"only audit_guidance: namespaces: {bad}")
        texts = [t for t in (params.get("texts") or []) if isinstance(t, dict) and t.get("content")]
        mem = globals().get("memory")
        if mem is None or not getattr(mem, "enabled", False):
            return _err("memory is off on this gofannon (MEMORY_ENABLED)")
        if not getattr(mem, "can_write", False):
            return _err("this run may not write memory")

        # Where the guidance would come from, and its first line.
        items = []
        for ns in namespaces:
            store = data_store.use_namespace(ns)
            for key in sorted(store.list_keys() or []):
                v = store.get(key)
                text = v if isinstance(v, str) else json.dumps(v, indent=2, default=str)
                if text and text.strip():
                    items.append({"source": f"{ns}::{key}", "name": key, "text": text})
        for t in texts:
            items.append({"source": f"pasted::{t.get('name') or 'text'}", "name": t.get("name") or "text",
                          "text": str(t["content"])})
        if not items:
            return _err("nothing to propose: give namespaces or texts")

        def _first_line(text):
            for line in text.splitlines():
                line = line.strip().lstrip("#").strip()
                if line:
                    return line
            return ""

        have = await mem.search(None, domain="*", include_inactive=True, limit=1000,
                                origins=[f"proposal:guidance:{repo}", f"guidance:{repo}",
                                         f"guidance:asvs:{repo}"])
        have_summaries = {h.get("summary") for h in have}
        have_sources = set()
        for h in have:
            for s in h.get("source") or []:
                have_sources.add(s)

        written, skipped = [], []
        for it in items:
            summary = " ".join(f"{repo}: {it['name']}: {_first_line(it['text'])}".split())[:300]
            if it["source"] in have_sources or summary in have_summaries:
                skipped.append(it["source"])
                continue
            eid = await mem.write(summary=summary, body=it["text"].rstrip() + "\n", type="convention",
                                  title=f"{it['name']} (imported)", source=[it["source"]],
                                  origin=f"proposal:guidance:{repo}")
            written.append({"id": eid, "source": it["source"]})
            have_summaries.add(summary)
        print(f"[propose] {repo}: {len(written)} proposal(s) written, {len(skipped)} proposed before",
              flush=True)
        return {"outputText": json.dumps({"repo": repo, "written": written, "skipped": skipped})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")
