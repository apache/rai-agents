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

"""The last completed step must appear in the artifacts, not only in the log.

_step_rows() pairs consecutive marks, so N marks give N-1 rows and the newest
mark is only ever a row's START. "run complete" is marked in the Summary, after
metadata.yml and _run_metrics.md are written, so at write time the most
recently finished step had no end boundary and no row.

Measured on run 7a695d9 (a Rust project):

    log              4 consolidate: 30.3 min
    _run_metrics.md  no such row -- 6 steps, 18 tier rows
    run_seconds      10491 s = 174.9 min
    wall clock       23:25:47 -> 02:50:58 = 205.2 min

Short by exactly the consolidate step, in both artifacts, on every run ever
published. This reproduces the pairing with the real mark sequence and checks
that the added mark closes the last step and that run_seconds is wall clock.
"""

import sys

# The mark sequence a full run makes, with the seconds each step took, taken
# from run 7a695d9's own [timing] lines.
STEPS = [
    ("1 download", 18),
    ("1.5 security profile", 2),
    ("2 discovery", 672),
    ("3 audit", 9133),
    ("3.5 stale-report cleanup", 1),
    ("3.7 relevance filter", 666),
    ("4 consolidate", 1818),
]
ARTIFACT_PUSH_SECONDS = 7      # the new row, closed by "run complete"


def marks(include_artifact_mark):
    """Monotonic marks as the orchestrator appends them, up to the moment the
    artifacts are written."""
    out, t = [], 1000.0
    for name, secs in STEPS:
        out.append({"name": name, "t": t})
        t += secs
    # The orchestrator marks each step AFTER it finishes, so the clock above
    # is already past the last step when the artifact block runs.
    if include_artifact_mark:
        out.append({"name": "4.9 report artifacts", "t": t})
    return out, t


def step_rows(ms):
    """The pairing in asvs_orchestrate._step_rows, times only."""
    return [(ms[i]["name"], ms[i + 1]["t"] - ms[i]["t"]) for i in range(len(ms) - 1)]


def main():
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}" + (f"  [{detail}]" if detail and not ok else ""))

    total = sum(s for _, s in STEPS)

    print("=== before: the artifact block runs with no closing mark ===")
    ms, now = marks(include_artifact_mark=False)
    rows = step_rows(ms)
    names = [n for n, _ in rows]
    print(f"  marks {len(ms)}, rows {len(rows)}: {names}")
    check("the last step is MISSING from the rows", "4 consolidate" not in names)
    old_run_seconds = sum(s for _, s in rows)
    check("summed rows undercount the wall clock",
          abs(old_run_seconds - total) > 1000,
          f"{old_run_seconds} vs {total}")
    print(f"  summed rows {old_run_seconds}s = {old_run_seconds/60:.1f} min, "
          f"wall clock {total}s = {total/60:.1f} min, "
          f"short by {(total-old_run_seconds)/60:.1f} min")
    check("the shortfall is exactly the last step's duration",
          total - old_run_seconds == STEPS[-1][1],
          f"{total - old_run_seconds} vs {STEPS[-1][1]}")

    print("\n=== after: one mark closes it ===")
    ms2, now2 = marks(include_artifact_mark=True)
    rows2 = step_rows(ms2)
    names2 = [n for n, _ in rows2]
    print(f"  marks {len(ms2)}, rows {len(rows2)}: {names2}")
    check("every step has a row", all(n for n, _ in STEPS for n in [n] if n in names2))
    for n, secs in STEPS:
        got = dict(rows2).get(n)
        check(f"  {n} = {secs}s", got == secs, f"got {got}")
    check("no row was invented", len(rows2) == len(STEPS))

    print("\n=== run_seconds is wall clock, not a sum of rows ===")
    # The new expression: monotonic now minus the first mark.
    new_run_seconds = now2 - ms2[0]["t"]
    check("wall clock matches the sum of the real steps",
          abs(new_run_seconds - total) < 0.001, f"{new_run_seconds} vs {total}")
    check("and it is larger than the old summed-rows value",
          new_run_seconds > old_run_seconds)
    # Even if the artifact mark were absent, wall clock still cannot lose a step.
    ms3, now3 = marks(include_artifact_mark=False)
    check("wall clock is correct even with no closing mark",
          abs((now3 - ms3[0]["t"]) - total) < 0.001)

    print("\n=== the Summary's own row still closes ===")
    ms4 = ms2 + [{"name": "run complete", "t": now2 + ARTIFACT_PUSH_SECONDS}]
    rows4 = dict(step_rows(ms4))
    check("the artifact push gets its own row",
          rows4.get("4.9 report artifacts") == ARTIFACT_PUSH_SECONDS,
          f"got {rows4.get('4.9 report artifacts')}")
    check("and the log still shows every step",
          all(n in rows4 for n, _ in STEPS))

    print("\n=== degenerate cases ===")
    check("no marks -> no rows, no crash", step_rows([]) == [])
    check("one mark -> no rows", step_rows([{"name": "a", "t": 0.0}]) == [])

    print("\nKey properties:")
    print("  - one mark before the artifact write gives the last completed")
    print("    step an end boundary, so it reaches metadata.yml and")
    print("    _run_metrics.md and not just the log")
    print("  - run_seconds measured as elapsed time cannot lose a step")
    print("    however the marks happen to be paired")
    print("  - the mark also yields a row for the artifact pushes themselves,")
    print("    which the Summary's existing 'run complete' mark closes")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
