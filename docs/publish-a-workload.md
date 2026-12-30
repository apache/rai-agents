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

# Publish a workload

A workload puts a deployed pipeline on projects' Workloads pages, as a form their members can fill in. Publishing one takes a site admin.

## Before you start

- Import the pipeline into the **stable** copy, with **Deploy every agent** ticked.
- Run it once from the agent's page and read the result.
- Decide who sets each input. Anything a member shouldn't choose or see, such as a token or an output repository, is fixed by you.

## Publish it

Open **Admin**, **Workload catalog**, and publish a workload.

1. **Deployed agent:** the pipeline's entry agent.
2. **Name**, **What it does**, **What it produces**, **Typical run:** what a member reads before running it.
3. **Inputs:** for each one, choose who sets it.

   | Choice | Use it for |
   |---|---|
   | Members set it | What the run works on. Kinds: **Repository** (only the project's own), **Choice** (from your list) and **Text** |
   | A site admin fixes it | Tokens, output repositories, limits. Tick **Secret** for a token: it can't be shown again, and it is scrubbed from every run's log, result and error |
   | Not used | Inputs the agent has a default for |

   A text input takes only letters, digits and `. _ / + @ : = -` unless you give a pattern in **Must match**. Keep the pattern tight. Agents build web addresses and configuration lines from inputs, with your tokens.

4. **Posting to GitHub:** tick **Its runs propose actions on GitHub** if the agent returns `proposals`. Each PMC then saves its own token. The agent never gets one that can write.
5. **Who may add it:** start with one project, and widen it once you have read a few of its reports.

Some folders have a `workload.json` holding these settings. It is a reference to copy from: Governor doesn't read it. Put the tokens in the form, never in the file.

## Give it a token that can only read

A run sees every input it is given. For an agent that reads public repositories, use a fine-grained token with read-only access to public repositories and nothing else.

## After you publish

- An unlabelled import updates the stable copy in place, so the workload picks up the new version. To try a change first, import it with a label and run that copy from its agent page.
- An import sets environment variables back to the values in the pipeline's folder. If this server needs different ones, set them again after each import.
- Importing doesn't interrupt a run. Restarting Governor does.
