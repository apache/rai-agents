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

# Build an agent

An agent in Governor is one Python file with one function, `run`. A pipeline is several agents that call each other. This page builds a small one, then covers what a production pipeline needs.

**Who can do this.** Agent code runs inside Governor's server, so writing and running it is limited to site admins and people they add. If you don't see a **Build** menu, run [Governor on your own machine](https://github.com/apache/rai-governor/blob/main/docs/quickstart/README.md), build there, and send a pull request here. To use an agent someone else built, see [Run a workload](run-a-workload.md).

## 1. Write an agent

```python
async def run(input_dict, tools):
    repo = (input_dict.get("repo") or "").strip()
    if not repo:
        return {"outputText": "Error: `repo` is required, as owner/name."}

    r = await http_client.get(f"https://api.github.com/repos/{repo}/readme",
                              headers={"Accept": "application/vnd.github.raw+json"})
    if r.status_code != 200:
        return {"outputText": f"Error: GitHub answered {r.status_code} for {repo}."}

    content, _thoughts = await call_llm(
        provider="llmao",
        model="gemma4-26b",
        messages=[{"role": "user", "content": f"Summarize this README in three bullets:\n\n{r.text[:20000]}"}],
        parameters={"max_tokens": 1000, "temperature": 0.3},
    )
    return {"outputText": f"# {repo}\n\n{content}"}
```

- `input_dict` holds the form's values. They usually arrive as text, and a blank field arrives as `""`, so set defaults with `or` and read true/false as words, never with `bool()`: `bool("false")` is `True`.
- Return a dictionary. `outputText` is the report: Governor shows it as Markdown on the run's page.
- Return a clear error message for bad input. An exception shows as a failed run.

### In the browser

1. **Build**, **New agent**. Give it a name and a description.
2. Paste your code into **Agent Code**, or click **Generate Code** to have a model write a first version from the description.
3. Set the input and output schema: field names and types.
4. Save it, then click **Run** and try it on real input.

Generated code is a starting point. Read it before you run it.

### Everything goes inside `run`

Governor runs your file, then calls `run` without the file's other names. **A function, constant or import at the top level of the file isn't visible inside `run`** and fails with a `NameError` when it is used. Put helpers, constants and imports inside:

```python
async def run(input_dict, tools):
    import os
    LIMIT = 20

    def short(text):
        return text[:LIMIT]

    return {"outputText": short(input_dict.get("text") or "")}
```

For the same reason one agent can't import another. Call it instead (step 3).

## 2. What an agent can use

These are there without an import:

| Name | What it does |
|---|---|
| `await call_llm(provider, model, messages, parameters, timeout=…)` | Calls a model. Returns the text and the model's thinking |
| `get_input_budget(provider, model, max_tokens=…)` | How many tokens of prompt fit, once the answer's share is taken out |
| `get_context_window(provider, model)` | The model's window |
| `get_max_output_tokens(provider, model)` | The most output one call may ask for |
| `count_tokens(text, provider, model)`, `count_message_tokens(messages, …)` | Token counts. Close, but not exact for self-hosted models |
| `data_store` | Storage that lasts between runs |
| `await gofannon_client.call(name, inputs)` | Runs another agent and returns its result. The name is from Governor's earlier life as Gofannon |
| `http_client` | An `httpx` client that follows redirects |
| `memory` | What earlier runs and people recorded. Check `memory.enabled` first |
| `asyncio`, `httpx`, `json`, `re` | Modules |

### Models

Name the provider and model in settings, not in code (step 4). At gov.apache.org, models come through the ASF's own gateway, `llmao`.

Size a prompt with `get_input_budget`, never by counting characters: code has far more tokens per character than prose. When the input doesn't fit, split it into batches, and say in the report what was left out.

### Storage

```python
files = data_store.use_namespace(f"files:{repo}")
files.set("README.md", text)
files.set_many({"a.py": a, "b.py": b})   # many at once: use this for more than a few
text = files.get("README.md")            # None if it isn't there
everything = files.get_all()
```

These calls take no `await`. Records belong to whoever the run is for: you, or the project when it runs for one. Two projects never see each other's data, so data you load in your own space isn't there for a project's run.

### Memory

```python
if memory.enabled:
    brief = await memory.recall("what is known about the login flow?")
```

See [Governor's memory guide](https://github.com/apache/rai-governor/blob/main/docs/memory.md) before writing to it.

## 3. Make a pipeline

Split an agent when one part is worth running, testing or reusing alone. The usual shape is one **orchestrator** that takes the inputs, calls the others in order and makes no model calls itself.

```
readme-check/
├── pipeline.yaml
└── agents/
    ├── readme_check.py
    ├── readme_fetch.py
    └── env/
        └── readme_check.env
```

`pipeline.yaml`:

```yaml
pipeline: readme-check
description: Summarizes a repository's README.
entry: readme_check
agents:
  - name: readme_check
    code: agents/readme_check.py
    friendly_name: readme_check
    description: Checks one repository's README
    input_schema:
      repo: string
    output_schema:
      outputText: string
    calls: [readme_fetch]
    env_file: agents/env/readme_check.env
  - name: readme_fetch
    code: agents/readme_fetch.py
    friendly_name: readme_fetch
    input_schema:
      repo: string
    output_schema:
      text: string
      error: string
```

`agents/readme_check.py`:

```python
async def run(input_dict, tools):
    import os
    repo = (input_dict.get("repo") or "").strip()
    if not repo:
        return {"outputText": "Error: `repo` is required, as owner/name."}

    fetched = await gofannon_client.call("readme_fetch", {"repo": repo})
    if fetched.get("error"):
        return {"outputText": f"Error: {fetched['error']}"}

    provider, model = os.environ["README_PROVIDER"], os.environ["README_MODEL"]
    print(f"[readme] {repo}: {count_tokens(fetched['text'], provider, model)} tokens", flush=True)
    content, _ = await call_llm(
        provider=provider, model=model,
        messages=[{"role": "user", "content": f"Summarize in three bullets:\n\n{fetched['text']}"}],
        parameters={"max_tokens": 1000, "temperature": 0.3})
    return {"outputText": f"# {repo}\n\n{content}"}
```

`agents/readme_fetch.py`:

```python
async def run(input_dict, tools):
    r = await http_client.get(f"https://api.github.com/repos/{input_dict['repo']}/readme",
                              headers={"Accept": "application/vnd.github.raw+json"})
    if r.status_code != 200:
        return {"text": "", "error": f"GitHub answered {r.status_code}"}
    return {"text": r.text[:20000], "error": ""}
```

`agents/env/readme_check.env`:

```
README_PROVIDER=llmao
README_MODEL=gemma4-26b
```

An agent can call only the ones listed in its `calls`. The full format is in [Governor's pipeline guide](https://github.com/apache/rai-governor/blob/main/docs/pipelines.md).

**Already built it in the browser?** Open the entry agent and click **Export pipeline**. You get this folder as a zip.

## 4. Settings

Put model names, limits and switches in the entry agent's env file and read them with `os.environ`. The agents it calls inherit them. An agent's own value wins over its caller's.

- **Fail at the start** if a required setting is missing, and name all the missing ones. An hour into a run is a bad time to find out.
- **Never put a token in an env file.** They are plain text, and they are in git. Take tokens as inputs, which a workload can hide.
- Set `GOFANNON_IGNORE_LLM_SETTINGS=true` if your agent chooses its own `max_tokens` and reasoning for each call. Otherwise settings a user saved for that model replace them.

## 5. Propose, don't post

If your agent would comment, label or close something on GitHub, return it as a proposal. Someone on the project's PMC approves it and Governor posts it, so your agent never needs a token that can write.

```python
return {
    "outputText": report,
    "proposals": [{
        "op": "comment",
        "repo": "apache/example",
        "number": 12,
        "body": "Which version is this on?",
        "key": "apache/example#12:comment",           # the same on every run
        "why": "No version given.",                   # shown to the approver, not posted
        "item_updated_at": issue["updated_at"],       # Governor holds it if the issue changed since
    }],
}
```

Keep `key` the same from run to run, so a scheduled run updates a waiting draft and doesn't add another. [All the actions and fields](https://github.com/apache/rai-governor/blob/main/docs/proposals.md).

Text your agent reads, such as issues and code, can contain instructions meant for the model. Put limits in code, not in the prompt: which repositories it may read, which actions it may propose, how many calls it may make.

## 6. Test it

- **Outside Governor:** load the file, give `run` stand-ins for `call_llm`, `data_store` and `http_client`, and check what it returns. Do this for the parts that parse, count and decide. [`ASVS/tests`](../ASVS/tests/), [`allowlist-review/tests`](../allowlist-review/tests/) and [`magpie/tests`](../magpie/tests/) all work this way.
- **In Governor:** import the folder with **Label this copy** ticked. It lands beside your working version as `<name>@<label>`, and your code still calls the plain names.
- **On something small first:** one issue, or one small repository. Read the log on the run's **Details** tab.

## 7. What long pipelines have taught us

- **Print what you are working on, with names:** "batch 3 of 8: `auth.py`, `session.py`", not "batch 3 of 8". The log is how you find out why a run went wrong. Use `flush=True`.
- **Report what wasn't done.** If a batch failed or files didn't fit, say so in the report. "No findings" from files nobody read is worse than no report.
- **Do in code what code can do.** Counting, sorting, merging tables and copying facts from one place to another shouldn't go through a model: it will change some of them.
- **Retry only what might change.** A busy server is worth another try. The same prompt that ran out of output space will run out again, so change something first.
- **Go easy on the gateway.** Run a few calls at a time, with `asyncio.Semaphore`, and wait when told to slow down.
- **Cache expensive steps** in `data_store`, under a key built from everything the answer depends on: the content, the prompt and the model.
- **Check a model's claims against the source** before reporting them. Make it quote the lines, and check in code that they are there.

## 8. Share it

Send a pull request adding your folder here, with a README that says what it does, what it reads and writes, its inputs and its settings. See [CONTRIBUTING.md](../CONTRIBUTING.md).

To put it in front of projects, a site admin [publishes it as a workload](publish-a-workload.md).
