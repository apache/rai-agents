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

"""One transient provider error must not cost a whole bundle.

Run 07aacba, two bundles:

    [bundle 4.1.3] Heavy batch 1 FAILED: litellm.InternalServerError:
        InternalServerError: OpenAIException - Connection error.
    [bundle 4.1.3] ALL HEAVY BATCHES FAILED (attempted=1); returning error envelope

attempted=1 is the whole story: the batch was tried once. Twelve ASVS
requirements -- 3.7.2-3.7.5, 4.1.1-4.1.5, 4.2.1-4.2.3 -- were never analysed,
and nine of them reached the published report as "Fail" with no finding behind
them.

llm_service holds a five-attempt backoff budget, but it only opens for errors
its classifier recognises, and it did not recognise that one. Fixing the
classifier is the primary repair; this retry is the backstop for the next
string it does not know.

The loop below is extracted from asvs_bundle.py and asvs_audit.py rather than
copied, and driven with a fake analyze_batch, so the real control flow is what
runs -- including the cache interaction, which is the part most likely to be
wrong: a retry must re-run a failure without re-sending a sibling that already
succeeded.
"""

import asyncio
import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SENTINEL = "[Analysis failed for batch {}: {}]"


def extract(agent, raw_name):
    """Pull the retry block out of an agent and wrap it in a driver."""
    src = (AGENTS / agent).read_text()
    a = src.index("        _batch_retries = int(os.environ.get")
    end_marker = f"            {raw_name} = _res\n"
    b = src.index(end_marker) + len(end_marker)
    return textwrap.dedent(src[a:b])


async def run_loop(agent, raw_name, results, behaviour, retries="2",
                   bundle_label="4.1.3"):
    """Execute the agent's real retry block.

    `behaviour[i]` is a list of outcomes for batch i on successive calls:
    a string result, or an Exception to turn into a sentinel.
    """
    calls = []
    cache = {}

    async def analyze_batch(i, batch):
        calls.append(i)
        # Mirror analyze_batch: a cached success short-circuits; a failure is
        # never cached, so it genuinely re-runs.
        if i in cache:
            return cache[i]
        seq = behaviour[i]
        out = seq.pop(0) if seq else seq_default
        if isinstance(out, Exception):
            return SENTINEL.format(i + 1, str(out)[:200])
        cache[i] = out
        return out

    seq_default = "ok (late)"

    async def _answers(**kw):   # the one-word probe before a retry
        return "ok", None
    ns = {
        "os": type("os", (), {"environ": {"ASVS_BATCH_RETRIES": retries}})(),
        "asyncio": asyncio, "print": lambda *a, **k: None,
        "analyze_batch": analyze_batch,
        "opus_batches": [{"f": "x"} for _ in results],
        "attempted": len(results),
        "bundle_label": bundle_label,
        raw_name: list(results),
        "call_llm": _answers,
        "HEAVY": {"provider": "llmao", "model": "qwen3.8-27b"},
        "enumerate": enumerate, "zip": zip, "list": list, "len": len,
        "range": range, "min": min, "int": int, "any": any,
    }
    # asyncio.sleep would make the test slow; the delays are asserted
    # separately from the recorded values.
    slept = []

    async def _sleep(d):
        slept.append(d)
    ns["asyncio"] = type("a", (), {
        "sleep": staticmethod(_sleep),
        "gather": staticmethod(asyncio.gather)})()
    code = extract(agent, raw_name)
    # The block assigns to raw_name, which would make it a local of the
    # wrapper and shadow the value we seeded; in the agent it is a closure
    # variable of run(), so `global` reproduces the agent's scoping.
    exec(compile("async def _drv():\n"
                 + f"    global {raw_name}\n"
                 + textwrap.indent(code, "    ")
                 + f"    return {raw_name}\n", "retry", "exec"), ns)
    out = await ns["_drv"]()
    return out, calls, slept


def main():
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}"
              + (f"  [{detail}]" if detail and not ok else ""))

    CONN = Exception("litellm.InternalServerError: InternalServerError: "
                     "OpenAIException - Connection error.")
    CTX = Exception("litellm.ContextWindowExceededError: prompt is 99073 tokens")

    for agent, raw in (("asvs_bundle.py", "analysis_results"),
                       ("asvs_audit.py", "analysis_results_raw")):
        print(f"\n===== {agent} =====")

        print("--- the run-07aacba case: one batch, one connection error ---")
        # asvs_bundle waits long enough for a model to restart.
        _waits = [60.0, 120.0] if "bundle" in str(agent) else [5.0, 10.0]
        res, calls, slept = asyncio.run(run_loop(
            agent, raw,
            [SENTINEL.format(1, str(CONN))],
            {0: ["recovered analysis"]}))
        check("the failed batch is retried", len(calls) == 1, f"calls={calls}")
        check("and the bundle now has a result",
              res[0] == "recovered analysis", str(res))
        check("  so it no longer returns the error envelope",
              not res[0].startswith("[Analysis failed"))
        check("it backed off before retrying", slept == [_waits[0]], str(slept))

        print("--- a batch that keeps failing gives up after the budget ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw, [SENTINEL.format(1, str(CONN))],
            {0: [CONN, CONN, CONN]}))
        check("retried exactly ASVS_BATCH_RETRIES times", len(calls) == 2,
              f"calls={calls}")
        check("still a sentinel, so the caller still reports failure",
              res[0].startswith("[Analysis failed"))
        check("backoff grew between rounds", slept == _waits, str(slept))

        print("--- a successful sibling is never re-sent ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw,
            ["good analysis", SENTINEL.format(2, str(CONN))],
            {0: [], 1: ["recovered"]}))
        check("only the failed index was called", calls == [1], f"calls={calls}")
        check("the good result is untouched", res[0] == "good analysis")
        check("the failed one recovered", res[1] == "recovered")

        print("--- terminal errors are not retried ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw, [SENTINEL.format(1, str(CTX))], {0: ["would succeed"]}))
        check("a context-window failure is left alone", calls == [],
              f"calls={calls}")
        check("  and no time was wasted sleeping", slept == [], str(slept))
        check("  it stays a sentinel", res[0].startswith("[Analysis failed"))

        print("--- nothing to do ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw, ["a", "b"], {0: [], 1: []}))
        check("all-good input triggers no calls and no sleeps",
              calls == [] and slept == [])
        check("results pass through unchanged", res == ["a", "b"], str(res))

        print("--- the retry can be switched off ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw, [SENTINEL.format(1, str(CONN))], {0: ["x"]},
            retries="0"))
        check("ASVS_BATCH_RETRIES=0 restores the old behaviour", calls == [])

        print("--- partial recovery across rounds ---")
        res, calls, slept = asyncio.run(run_loop(
            agent, raw,
            [SENTINEL.format(1, str(CONN)), SENTINEL.format(2, str(CONN))],
            {0: [CONN, "late win"], 1: ["early win"]}))
        check("batch 1 recovers on round 2", res[0] == "late win", str(res))
        check("batch 2 recovers on round 1", res[1] == "early win", str(res))
        check("round 2 retried only the one still failing",
              calls == [0, 1, 0], f"calls={calls}")

    print("\nKey properties:")
    print("  - a bundle whose only batch hits a transient error now gets a")
    print("    second and third chance instead of losing every section")
    print("  - a successful batch is never re-sent, so the retry costs one")
    print("    call per actual failure and nothing else")
    print("  - terminal errors (context window, auth, bad request) skip the")
    print("    retry entirely, keeping the fit-and-split ladder fast")
    print("  - the loop still ends in a sentinel when the error is real, so")
    print("    the ERROR-stub and partial-coverage paths are unchanged")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
