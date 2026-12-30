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

# Agent pipelines for Governor

Ready-to-run agent pipelines for [Governor](https://github.com/apache/rai-governor), the ASF's agent workbench at [gov.apache.org](https://gov.apache.org), and a guide to building your own.

A pipeline is a folder: a `pipeline.yaml` that names the agents and how they call each other, and one Python file per agent. Governor imports the folder from GitHub.

## What's here

| Folder | What it does | Writes to GitHub? | Status |
|---|---|---|---|
| [magpie](magpie/) | Runs [Apache Magpie](https://github.com/apache/magpie) skills, such as issue triage, on a project's repository | No. It proposes; your PMC approves | In use |
| [ASVS](ASVS/) | Audits a repository against the OWASP ASVS 5.0 security standard | Reports only, to a repository you choose | In use |
| [gha-review](gha-review/) | Checks an organization's GitHub Actions workflows for supply-chain risks | Reports only, to a repository you choose | In use |
| [allowlist-review](allowlist-review/) | Reviews pull requests to the ASF's GitHub Actions allow list | Reports only, to a private repository | In use |
| [gh-helper](gh-helper/) | Comments on open issues with code references and suggested patches | **Yes, when you turn dry run off** | Experimental |

## I want to

- **Run one for my Apache project.** You need nothing from this repository. Log in at [gov.apache.org](https://gov.apache.org), choose your project and pick a workload: [Run a workload](docs/run-a-workload.md).
- **Build an agent or a pipeline.** [Build an agent](docs/build-agents.md) goes from an empty file to a pipeline Governor can import.
- **Offer a pipeline to projects.** [Publish a workload](docs/publish-a-workload.md), for site admins.
- **Install one of these on my own Governor.** See below.

## Install a pipeline

You need a Governor where you may write agents. At gov.apache.org that is site admins and people they add, because agent code runs inside the server. To try things out, [run Governor on your own machine](https://github.com/apache/rai-governor/blob/main/docs/quickstart/README.md).

1. On Governor's **Dashboard** (under **Build**), click **Import** on the Agents card.
2. Choose **GitHub** and give `apache/rai-agents`, a branch or commit, and the pipeline's folder, such as `magpie`.
3. Click **Preview** and check what would be created.
4. Leave **Label this copy** ticked to try it beside a copy you already run. Untick it to install or update the stable copy.
5. Leave **Deploy every agent** ticked and click **Import**.
6. Open the entry agent and check its environment variables. The model settings are there, and an import sets them back to the values in the folder.

Each folder's README says what to set and which inputs to give.

## Before you trust a result

These pipelines are run by language models. They miss things, and they report things that aren't there. Treat a finding as a lead to check, and a drafted reply as a colleague's first pass. **Don't report a scan's findings to a project as vulnerabilities until a person has confirmed them**, and take confirmed ones to the project's security contact, not a public issue.

Scan reports don't belong in this repository.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the [Apache License 2.0](LICENSE).
