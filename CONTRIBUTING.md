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

# Contributing

Fixes, tests, documentation and new pipelines are welcome.

## Before you start

For anything bigger than a small fix, open an issue first so we can agree on the approach.

## A new pipeline

Start with [Build an agent](docs/build-agents.md). A pipeline needs:

- its own folder, with a `pipeline.yaml` that Governor can import
- a README: what it does, what it reads and writes, its inputs, its settings, and what it gets wrong
- tests for the parts that don't need a model
- proposals, not direct posting, for anything it would write to a project's issues or pull requests

## Don't commit

- **Tokens or passwords**, including in env files and test data.
- **Scan reports or findings about a project**, including in comments, tests and commit messages. A finding may be a real vulnerability nobody has fixed yet.
- **Addresses of model servers** or other internal hosts.

If you find a vulnerability in a pipeline here, follow the [ASF security process](https://www.apache.org/security/). Don't open a public issue.

## Pull requests

1. Fork the repository and make a branch.
2. Run `sh run-tests.sh`. It needs `httpx`, and says how to set that up if it is missing. magpie's tests also need a Governor checkout: [how](magpie/README.md#tests).
3. Say in the pull request what changed and why, and what you ran it on. Don't name what it found.
4. If you changed a prompt, say how you compared the results before and after.

Write commit subjects as an instruction, in 50 to 72 characters: "Fix the sort order of release candidates".

## Licensing

Contributions are licensed under the [Apache License 2.0](LICENSE). For a significant contribution you may be asked to sign the [Individual Contributor License Agreement](https://www.apache.org/licenses/contributor-agreements.html#clas). Third-party code must have a [compatible license](https://www.apache.org/legal/resolved.html).

If a language model wrote part of your contribution, say so in the pull request, as the [ASF's guidance on generative tooling](https://www.apache.org/legal/generative-tooling.html) asks.

Everyone taking part follows the [ASF Code of Conduct](https://www.apache.org/foundation/policies/conduct.html).
