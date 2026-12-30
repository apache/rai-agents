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

# Run a workload

A workload is a pipeline someone has already set up for Apache projects. You fill in a short form and read a report. There is nothing to install and no model account to set up.

This page uses the **Magpie skill** workload, which sorts your open GitHub issues and drafts a reply to each. The others work the same way.

## Who can do what

| Action | Committer | PMC member |
|---|---|---|
| Run a workload | Yes | Yes |
| Read reports | For runs they started | For every run of the project |
| Save the project's GitHub token | No | Yes |
| Approve, edit or skip what a run proposes | No | Yes |
| Schedule runs | No | Yes |

## Steps

1. **Log in** at [gov.apache.org](https://gov.apache.org) with your Apache ID. You land on the Workloads page.
2. **Choose your project** in the drop-down menu beside the Governor logo. **Me** is your own space, not a project. If a project is missing, log out and in again, then ask the RAI team.
3. **Fill in the form.** For Magpie skill:
   - **Skill:** `issue-triage`
   - **Repository:** the full name, such as `apache/mahout`. It must be public, belong to your project and use GitHub issues, not JIRA.
   - **What to work on:** `--limit 5` for a first try, `issue 123` for one issue, or blank for all open issues, up to 100.
4. **Click Run.** The run is on the server, so you can close the page and find it later under **Recent runs**. Apache Mahout's 64 issues took five minutes.
5. **Read the report.** It starts with how much was covered. "Covered 64 of the 64 items" means nothing was missed.

If the workload isn't on your project's page, a PMC member can put it there with **Add a workload**.

Each project's page has its own address you can bookmark: `gov.apache.org/projects/<project>/workloads`.

## Approve what it proposes

A run never posts anything. Its drafts are listed under the report as **Proposed actions**, and on the project's **Findings** page. For each one, someone on the PMC chooses:

| Button | What happens |
|---|---|
| **Approve and post** | It is posted to GitHub straight away |
| **Edit** | You change the text first |
| **Skip** | Nothing is posted, and the same draft doesn't come back for 30 days |
| **Later** | It is set aside and stays in the list |

Before you approve one, check three things:

- **Is it true?** The agent reads code but runs nothing. If the draft says "I've verified", open the file and confirm it. The reply speaks for your project in public.
- **Does it add anything?** Edit or skip a draft that only repeats the report.
- **Has the discussion moved on?** Read the latest comments. Governor holds a reply if the issue changed after the draft was written.

Start with two or three replies and see how people respond. High confidence is the model's opinion of its own answer, not proof.

## Let Governor post for your project

A PMC member does this once per repository. You don't need it to run workloads or read results.

1. Open a ticket in ASF Jira's **INFRA** project asking for a fine-grained personal access token:

   | Setting | Value |
   |---|---|
   | Resource owner | `apache` |
   | Repository access | Only your repository |
   | Issues | Read and write |
   | Pull requests | Read and write |
   | Metadata | Read-only |
   | Everything else | No access |

   Ask Infra which account the replies will appear under and when the token expires, and to send the token to you privately.

2. On your project's Workloads page, click **Set up posting to GitHub** on the workload, paste the token and click **Save token**.

Never put a token in a ticket: INFRA tickets are public. If one is exposed, ask Infra to revoke it at once. A saved token can be replaced or removed but not shown again, and the agent never receives it.

## Run it on a schedule

A PMC member can use **Add a schedule** to run a workload every day or every week. A new run updates the drafts that are waiting and adds no copies.

## If something goes wrong

| What you see | What to do |
|---|---|
| "No token to post to…" | Save a token for that repository |
| A reply shows as "Not posted" | Read the reason beside it. If GitHub refused, check that the token hasn't expired and has the permissions above |
| The report finds no open items | Check the repository name, and that it uses GitHub issues |
| A result looks wrong | Skip the draft. **Ask about this run**, on the run's page, helps you find out how it got there |
