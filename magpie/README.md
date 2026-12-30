<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# Magpie skills in Governor

One agent, `magpie_skill`, that runs [Apache Magpie skills](https://github.com/apache/magpie/tree/main/skills) against a public GitHub repository. Nothing about Magpie is fixed here: each run reads the skill, and what Magpie says about it, from GitHub at the branch, tag or commit the workload names. A new or changed skill needs no change to the agent.

It returns a report and **proposals**: comments, labels, closes and the like. It posts nothing itself. Governor shows them under the run's report and on the project's Findings page, and posts what the project's PMC approves.

Which skills it runs: [SKILLS.md](SKILLS.md), a snapshot the agent wrote. Run it with skill `list` for the answer at any version. Only `issue-triage` has been tried with a live model so far.

## How it decides what runs

The agent names no skill. For the version being run it reads:

- each skill's `family` and `mode`, from its `SKILL.md`;
- the operations Magpie grants each skill, from Magpie's own `tools/vetted-ops/.../caller_grants.toml`.

A skill runs unless its family or mode is held back, it is held by name, or Magpie grants it git operations (it works in a checkout, which waits for Governor's sandbox). The three hold lists are settings in `agents/env/magpie_skill.env`, and `MAGPIE_RUN_SKILLS` there overrides them: it runs `pr-management-code-review`, which can read a diff through GitHub. A skill added to Magpie tomorrow is sorted by the same rules with no change here.

The names held as shipped are a judgment, not something Magpie states: skills that assess named people for committership, and audits that run programs over a checkout or need admin-only settings. Edit `MAGPIE_HOLD_SKILLS` to change them.

### Why the rest are held

At Magpie `c58a27a`, 69 of 91 are held:

| Skills | Number | Why | What would let them run |
|---|---|---|---|
| Security | 16 | Most read or write private reports. A run's result is visible to project members, and runs can't yet be held to approved models. | A private result and a model rule |
| Setup | 12 | They install or repair Magpie on a person's own machine. | Nothing: no job for them here |
| Need a checkout | 11 | They edit code, run tests or a reporter's code, or scan files on disk. | The sandbox (ISSUE-023) |
| Release management | 10 | Most use mail archives, Subversion or signing keys, or open pull requests. | Mail and Subversion access; signing stays with a person |
| Maintain or list Magpie | 8 | They work on Magpie's own skills, files a person has locally, or an install. | Nothing |
| About named people | 7 | They profile contributors for committership or onboard them. | A private result, and a PMC's decision |
| Work live with one person | 5 | They ask questions one at a time, or review unpushed work. | A chat, not a workload |

Holding whole families and modes is this deployment's choice, so a few that might work are held with the rest.

## Install

1. **Use a recent Governor**: commit [`040b5e1`](https://github.com/apache/rai-governor/commit/040b5e1) or later, with its images rebuilt (`make build-all`).
2. **Import this folder** from Governor's home page. Untick **Label this copy**, leave **Deploy every agent** ticked. It deploys as `magpie_skill`.
3. **Check `agents/env/magpie_skill.env`**: the model, the limits on one run, whose repositories it may read, and what is held back.
4. **Publish a workload** for the `magpie_skill` deployment with the settings below (`workload.json` holds the same). Offer it to one project first.
5. **To post what is approved**, tick **Its runs propose actions on GitHub** on the same form. Each project's PMC then saves its own token on its Workloads page, under **Set up posting to GitHub**: one per repository, fine-grained, limited to that repository, with read and write access to issues and pull requests. Without one everything works except posting, so read some drafts first.

| Input | Who sets it | Setting |
|---|---|---|
| `skill` | Members | Choice, from `workload.json`. It also follows `apache/magpie/skills@main`, minus the held ones |
| `repo` | Members | Repository, required |
| `request` | Members | Text, not required. Must match `[A-Za-z0-9 #,.:/@_'"()<>=+*-]{1,300}` |
| `githubToken` | Fixed | A **read-only** token for public repositories. The agent never gets the posting ones |
| `ref` | Fixed | `main` to follow Magpie, or a Magpie tag or commit to hold it still, which is safer on a schedule |

## Settings

None are needed. Magpie skills expect a project to commit its settings in `.apache-magpie-overrides/`; for each file a skill requires and the repository doesn't have, the agent fills in defaults and the report says so:

- `project.md` and `issue-tracker-config.md`: from the repository's name, ASF naming, its `.asf.yaml`, and its labels.
- `reviewer-roster.md`: `CODEOWNERS`, then whoever recently worked on the files.
- The rest: Magpie's own templates, which come with default values.

A file the project does commit is used instead. A repository that doesn't use GitHub issues can't run the issue skills: the agent can't read JIRA.

## Use

Pick a skill and a repository. In `request`, say what to work on as you would to the skill: `issue 123`, `--limit 10`, `label kind:bug`. Blank uses the skill's default, which for a sweep is the project's configured pool.

Then, on the run's page or under Findings, someone on the PMC approves, edits, skips or sets aside each one.

**Sweeps that judge items one by one** (`issue-triage`, `issue-stale-sweep`, `good-first-issue-sweep`, `pr-stale-sweep`, `pr-management-triage`) work through every match. The agent lists them itself and gives the model 5 at a time in a fresh conversation, so a small context window is enough and the model can't stop early. For each item the model hands in its class, what it says, why, and the next step, and is sent back twice for any it left out; `issue-triage` also needs a draft comment for each, or a reason for none. The agent builds the report from these, grouped by class, and says how many were covered and which weren't. The limits are `MAGPIE_BATCH` and `MAGPIE_MAX_ITEMS` (100 a run).

## On a schedule

The project's PMC sets a schedule on the workload, daily or weekly. The agent is built to be run again and again:

- A proposal has a stable key (repository, number, action), so Governor updates what is waiting and adds no copies.
- One that was posted or skipped isn't proposed again for 30 days, however the run words it.
- Each run records the skill's commit and reports what changed in the skill since that repository's last run.

Sweeps with a blank `request` are the ones to schedule. Skills that need an issue number or a question are for a person to start.

## Magpie's own programs

Magpie's skills now do their reads through its `vetted-op-read` dispatcher and hand the results to Python programs in its `tools/` folder, which apply the project's rules exactly. **This is off as shipped**: it is new, not sandboxed, and hasn't run on a live server. With Python 3.14 in the API image and `MAGPIE_TOOLS=vetted-ops,pr-management`, the agent does the same:

- **Programs** (`uv run --project <framework>/tools/pr-management ...` in a skill): the agent downloads Magpie at the run's commit, keeps `tools/` per commit, and runs the program with Python 3.14 in a folder made for the run and deleted after it.
- **Reads** (`vetted-op-read ...` in a skill): Magpie's dispatcher checks the read against a policy and builds the `gh` command without running it. The agent writes that policy for each run: this repository, the reads Magpie grants this skill, no writes, no tracker. The project's own lists (labels, states) are copied from its `.apache-magpie-overrides/tools/vetted-ops/config.toml` if it has one. The agent checks the command again and runs `gh` itself.

Other programs in `tools/` can be added to `MAGPIE_TOOLS`; ones that import packages need them in `MAGPIE_PYDEPS`.

Not carried over: Magpie's dispatcher adds trust notes to some reads when it runs them itself, and the agent's route skips that. Reads that aren't `gh` commands (OSV, mail archives) are refused.

## What it can't do

- Steps that run a project's code or tests, write to git, or read mail, JIRA or Subversion are skipped and listed in the result. There is no checkout.
- Merging, rebasing and re-running CI are never proposed for posting; a skill that wants one says so as text.
- With the programs off, or without Python 3.14, skills that call Magpie's programs run in part: the model follows the written rules instead, and the result says so.
- Held skills are refused before any model call, with the reason. `MAGPIE_RUN_ANY=true` lifts that for a site admin's experiments.

## Safety

The limits are in code, not in the instructions to the model.

**The agent:**
- Its own requests are all GETs, to one public repository plus `apache/magpie`. It has no tool that posts and no token that could.
- A `gh` command built by Magpie is run only if it is a read of that repository: a GET, or a GraphQL query from one of Magpie's query files. `gh` is the only program given the read token.
- Repository security alerts, secrets, hooks and collaborators can't be read, even if the token could.
- A bare commit id for `ref` must already be in Magpie's `main`. GitHub also serves commits from forks under the same address.
- Proposals are checked: the issues, commits and people in them must have come up in the run. Issues that mention security terms are triaged like the rest, because they are already public; this departs from `issue-triage`'s own rule to stop at them. Their draft comments must be neutral (one that confirms, rates or explains the problem is refused), are flagged for whoever approves them, and closing one is never proposed. These checks match words, so they miss things and flag harmless ones.

**Governor** (`docs/proposals.md` there):
- Posts only the listed actions, only on the project's repositories, only what someone on the PMC approved.
- Reads the issue again first, and holds back if it changed or closed.
- Says in each comment what drafted it and who approved it.

**Magpie's programs:**
- Only code already in Magpie's `main` or a tag is run, at the exact commit of the run. No code from the project being worked on is run.
- Each runs as a separate process with a bare environment: no GitHub token, no API credentials.
- They are **not sandboxed**. They run as the API's user and could read its files or use the network. That is the trade accepted until ISSUE-023 exists; an empty `MAGPIE_TOOLS`, as shipped, keeps them off.

Like every Governor agent, the agent itself runs inside the API process (ISSUE-023).

## Tests

```
GOVERNOR_API=<governor>/webapp/packages/api/user-service \
MAGPIE_CLONE=<clone of apache/magpie> \
MAGPIE_PY314=<a python 3.14> MAGPIE_TEST_PYDEPS=<folder with the packaging package> \
pytest tests/ -q -p no:cacheprovider -o asyncio_mode=auto
```

The model is scripted and GitHub is a stub, so these check the machinery, not the quality of what a model proposes. `test_end_to_end.py` runs the whole path, by hand and on a schedule. `test_magpie_programs.py` runs Magpie's real programs against a stand-in `gh`, and is skipped without the last two variables.

To change which skills run, edit the hold lists in `agents/env/magpie_skill.env`. Then `python3 tools/make_skills_md.py > SKILLS.md` and copy `--workload`'s output into `workload.json`; both are snapshots, and a test fails when they are stale.
