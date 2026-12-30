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

# Audit guidance

Guidance is a short document that tells the scan what your project has already decided. It is the best way to get fewer false findings.

A model reading your code doesn't know that rate limiting happens in the web server, that an unusual token format is deliberate, or that a parser only ever sees input an earlier step has checked. So it reports them. Guidance answers these once, for every later scan.

## What to write

One Markdown file per topic, or one file with headings. For each decision, say:

- **what the pattern is** and where it is in the code
- **why it is acceptable**
- **what would be a real problem** instead
- **which files or functions** show it, by name

Be specific. This helps:

> Rate limiting is set in `server.py` by `quart-rate-limiter`, at 100 requests a minute per key. A route without its own limit is covered by that default. A route that turns the limiter off would be a finding.

This doesn't:

> Rate limiting is handled correctly.

Don't use guidance to hide a problem you mean to fix later.

## Where to put it

| Place | Good for |
|---|---|
| `AGENTS.md` in your repository, under a heading such as "Security Model" | Most projects. Other tools read it too |
| `AUDIT_GUIDANCE.md` in your repository | When `AGENTS.md` would get too long |
| Comments beside the code | One surprising line |
| The data store | Guidance you can't publish |

The scan also reads your security policy: `SECURITY.md`, a threat model, or a file named `security-model`. If yours is somewhere else, give its address in `securityModelUrl`.

Anything in your repository is public. If guidance would tell an attacker where to look, keep it in the data store.

## Load guidance into the data store

- **From text:** run `asvs_guidance_upload`, with `inputText` set to `{"repo": "airflow", "filename": "deployment.md"}` and `fileContents` set to the document.
- **From a file in a GitHub repository:** run `asvs_guidance_ingest` with `repo` and `filename`, and `token` if the repository is private.

Then name it in the scan's `supplementalData`: `audit_guidance:airflow`.

A project's guidance is used only for that project's repositories. Naming another project's is refused, and the log says so.

## Guidance from your decisions

When someone on the PMC marks a finding **Not an issue** on Governor's **Findings** page and gives the reason, they can tick a box to use that reason as guidance. Later scans read it, and don't raise the same finding again unless the code changed.

This needs memory turned on in Governor and `ASVS_MEMORY=true`.

## Check that it worked

Findings dropped because of guidance are listed in `_filter_drop_log.md`, each with the document it relied on. If one was dropped wrongly, the guidance is too broad: narrow it. `_suggested_audit_guidance.md` lists patterns worth writing down.
