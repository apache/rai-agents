#!/usr/bin/env python3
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

"""Drive the HEAVY oversize path in asvs_bundle.py / asvs_audit.py.

This does NOT copy the logic -- it extracts the real block from the agent
source, dedents it into an async function, and runs it against stub
call_llm / token counters. So the thing under test is the code that ships.

What must hold:
  1. a prompt that fits is sent once, unsplit
  2. too much CODE is halved, recursively, until each part fits
  3. a prefix that alone exceeds the ceiling makes splitting pointless, so
     the inventory is dropped instead of the code
  4. one file that still will not fit is truncated, with a note saying so
  5. one failed sibling does not take a working sibling down with it, and a
     batch containing any failure is NOT written to the analysis cache

(3) and (5) are the two that bit on a Rust project, run 451bc73.
"""

import asyncio
import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
START = "# MAKE IT FIT, AND SAY WHAT WAS GIVEN UP."
END = "                return combined\n"


def extract(agent_path):
    src = agent_path.read_text()
    a = src.index(START)
    a = src.rindex("\n", 0, a) + 1
    b = src.index(END, a) + len(END)
    block = textwrap.dedent(src[a:b])
    return "async def _entry():\n" + textwrap.indent(block, "    ")


class Store:
    def __init__(self):
        self.written = {}

    def set(self, k, v):
        self.written[k] = v


class Harness:
    """Tokens are chars/4. Everything else is as small as it can be and
    still exercise the branch."""

    def __init__(self, files, inventory_chars, limit_tokens, fail_labels=()):
        self.calls = []                       # (label-ish, prefix_kind, chars)
        self.fail_labels = set(fail_labels)
        self.store = Store()
        self.system = "SYSTEM PROMPT. " * 20          # 300 chars -> 75 tok
        self.inventory = "inv/path/file.rs\n" * (inventory_chars // 17)
        self.prefix = self.system + "\n\n" + self.inventory
        self.user_template = "## Source Code Files\n\n"
        self.batch = {
            p: f"\n### File: `{p}`\n```\n{c}\n```\n" for p, c in files
        }
        self.limit = limit_tokens
        self.logs = []

    def est_msg_tokens(self, messages, provider, model):
        n = 0
        for m in messages:
            c = m.get("content")
            n += len(c) if isinstance(c, str) else 0
        return n // 4

    def est_tokens(self, text, provider, model):
        return len(str(text)) // 4

    async def call_llm(self, provider, model, messages, parameters,
                       timeout=None, cache_prefix=None):
        body = messages[0]["content"]
        kind = "slim" if cache_prefix == self.system else "full"
        self.calls.append({
            "prefix": kind,
            "chars": len(cache_prefix or "") + len(body),
            "body": body,
            "truncated": "[TRUNCATED:" in body,
        })
        if len(self.calls) in self.fail_labels:
            raise RuntimeError("stub gateway 503")
        return f"FINDINGS from {len(body)} chars", None

    def log(self, *a, **k):
        self.logs.append(" ".join(str(x) for x in a))

    def run(self, source):
        ns = {
            "est_msg_tokens": self.est_msg_tokens,
            "est_tokens": self.est_tokens,
            "call_llm": self.call_llm,
            "user_template": self.user_template,
            "user_template_tokens": len(self.user_template) // 4,
            "analysis_system_prompt": self.system,
            "heavy_cache_prefix": self.prefix,
            "limit": self.limit,
            "_req_tail": "",
            # Features of asvs_bundle that this test leaves off.
            "_called_on": False, "_heavy_json": False, "_ver_on": False,
            "_req_names": {}, "_unit_kind": {}, "_unit_path": {}, "_fill_files": {}, "asvs_sections": ["1.1.1"],
            "relevant_files": {}, "json": __import__("json"),
            "_heavy_out": {"calls": 0, "answer": 0, "reasoning": 0},
            "HEAVY_PROMPT_CEILING": self.limit,
            "HEAVY": {"provider": "llmao", "model": "qwen3.8-27b",
                      "params": {"max_tokens": 32000}, "timeout": 2700},
            "batch": self.batch,
            "i": 0,
            "_hlog": "[test] Heavy",
            "analysis_cache_ns": self.store,
            "cache_key": "batch-deadbeef-cafe",
            "print": self.log,
            # Streaming (agents-0001) passes **_stream_kw(cfg) on every
            # call_llm; the stub takes no stream argument, so pass nothing.
            "_stream_kw": lambda cfg: {},
        }
        ns["msg_tokens"] = self.est_msg_tokens(
            [{"role": "user",
              "content": self.prefix + "\n\n" + self.user_template
              + "".join(self.batch.values())}], "llmao", "q")
        exec(compile(source, "heavy_fit", "exec"), ns)
        return asyncio.run(ns["_entry"]())


def check(label, ok, detail=""):
    print(f"  {'OK  ' if ok else 'FAIL'} {label}" + (f"  [{detail}]" if detail and not ok else ""))
    return 0 if ok else 1


def scenarios(agent):
    src = extract(AGENTS / agent)
    fails = 0

    # ---- 1. fits: one call, full prefix, no split
    h = Harness([("a.rs", "x" * 400), ("b.rs", "y" * 400)],
                inventory_chars=680, limit_tokens=2000)
    out = h.run(src)
    fails += check("fits -> exactly one call", len(h.calls) == 1, str(len(h.calls)))
    fails += check("fits -> full prefix kept", h.calls and h.calls[0]["prefix"] == "full")
    fails += check("fits -> cached", h.store.written.get("batch-deadbeef-cafe") == out)

    # ---- 2. too much code, small prefix: recursive halving
    h = Harness([(f"f{n}.rs", "z" * 4000) for n in range(8)],
                inventory_chars=680, limit_tokens=1500)
    h.run(src)
    over = [c for c in h.calls if c["chars"] // 4 > h.limit]
    fails += check("too much code -> splits into several calls", len(h.calls) >= 4,
                   str(len(h.calls)))
    fails += check("every sub-call is under the ceiling", not over,
                   f"{len(over)} over")
    fails += check("no sub-call had to drop the inventory",
                   all(c["prefix"] == "full" for c in h.calls))

    # ---- 3. prefix alone over the ceiling: drop context, not code
    #        (the a Rust project shape: halving files cannot help)
    h = Harness([("a.rs", "x" * 400), ("b.rs", "y" * 400)],
                inventory_chars=40000, limit_tokens=2000)
    h.run(src)
    fails += check("oversize prefix -> falls back to the slim prefix",
                   any(c["prefix"] == "slim" for c in h.calls))
    fails += check("oversize prefix -> does NOT split the files first",
                   len(h.calls) == 1, f"{len(h.calls)} calls")
    fails += check("oversize prefix -> says so in the log",
                   any("without the" in m and "inventory" in m for m in h.logs))

    # ---- 4. one file too big even slim: truncate and say where
    h = Harness([("huge.rs", "q" * 60000)], inventory_chars=680,
                limit_tokens=1200)
    h.run(src)
    fails += check("single huge file -> truncated", h.calls[-1]["truncated"])
    fails += check("truncated call is under the ceiling",
                   h.calls[-1]["chars"] // 4 <= h.limit,
                   f"{h.calls[-1]['chars']//4} vs {h.limit}")
    fails += check("truncation logged as WARN",
                   any("WARN" in m and "truncated" in m for m in h.logs))

    # ---- 5. one sibling fails: the other survives, nothing is cached
    h = Harness([(f"f{n}.rs", "z" * 4000) for n in range(4)],
                inventory_chars=680, limit_tokens=1500, fail_labels={1})
    out = h.run(src)
    fails += check("a failed sibling does not hide the working one",
                   "FINDINGS from" in out)
    fails += check("the failure is still reported in the text",
                   "[Analysis failed" in out)
    fails += check("the sentinel is not first (post-gather filter uses "
                   "startswith)",
                   not out.startswith("[Analysis failed"))
    fails += check("a batch with any failure is NOT cached",
                   h.store.written == {}, str(list(h.store.written)))
    fails += check("not-cached is logged",
                   any("not cached" in m for m in h.logs))
    return fails


def main():
    total = 0
    for agent in ("asvs_bundle.py", "asvs_audit.py"):
        print(f"=== {agent} ===")
        total += scenarios(agent)
        print()
    print("Key properties:")
    print("  - re-measure after every split; the old code split once and")
    print("    re-sent the same prefix, so a prefix-driven overflow failed")
    print("    both halves identically")
    print("  - drop the inventory before dropping code")
    print("  - truncating a file is a loss of coverage, so it is a WARN")
    print("  - a failure is never written to the analysis cache")
    print("\n" + ("ALL PASS" if total == 0 else f"{total} FAILURE(S)"))
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main())
