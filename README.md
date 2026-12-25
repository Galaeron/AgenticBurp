# AgenticBurp

**An AI assistant for web security testing with Burp Suite.** You send it traffic from Burp. AI models
that can run on your own computer look for weaknesses, and separate, coded checks then try to prove each one.

> **Use it only on systems you own or have written permission to test.**
>
> This is a research prototype. How well it finds real bugs on an unfamiliar app has not been measured,
> so check every result yourself. See [what it can't do yet](docs/LIMITATIONS.md).

(Older documents and code call the project *AgenticVibe*, or "the harness".)

## How it works

```mermaid
flowchart TD
    B["Burp Suite or web page"] -->|captured traffic| S["Harness server<br/>on your computer"]
    S -->|"What looks weak?"| M["AI model"]
    S -->|"Can we prove it?"| V["Coded checks"]
    V -.->|"only if you allow it"| T["Target app"]
    S --> R["Findings"]
```

1. **You capture** traffic in Burp and send a request to the harness.
2. **The AI suggests** what could be wrong.
3. **Coded checks test** each suggestion. The AI's word alone never makes a finding "confirmed".
4. **You get findings** in Burp or the web page, as a Markdown report, or as SARIF for other tools.

| Folder | What's in it |
|---|---|
| `harness/` | The server, AI agents, coded checks and web page (Python) |
| `burp-extension/` | The Burp Suite extension (Java) |
| `testing/` | Practice targets that are **vulnerable on purpose**, and scoring tools |
| `docs/` | Guides and reference |

More detail: [how it works](docs/HOW_IT_WORKS.md) · [who owns what in the code](docs/ARCHITECTURE.md) · [HTTP API](docs/API.md)

## Choose a mode

It starts in the safest mode. Each step up can do more, and needs a setting you turn on yourself.

| Mode | What it does | Can it change data on the target? |
|---|---|---|
| **1. Passive** (default) | Reviews only the traffic you send it | No, it sends the target nothing |
| **2. Active** | Also explores the target and sends test requests | Not meant to, but it can happen, for example where opening a link changes something |
| **3. Active with writes** | Also repeats requests that create or change things | **Yes** |
| **4. Unsafe agent** (experimental) | An AI agent chooses its own next steps, within limits you set | **Yes** |

**Turning a mode on.** Put your settings in `harness/config.local.yaml`. Git ignores this file, so they stay on
your computer. Never change `harness/config.yaml`, which holds the safe defaults.

```yaml
server:
  allowed_hosts: ["127.0.0.1"]    # your targets
validators:
  active_enabled: true            # mode 2
  # allow_mutating_replay: true   # mode 3
```

Restart the server afterwards. With no target list, active testing refuses to run. To go back to looking
only, add `operating_profile: "passive-only"`: it overrides these settings.

Mode 4 has [its own setup guide](docs/UNSAFE_MODE_GUIDE.md) and is best kept to practice targets.

## What you need

| | Needed for |
|---|---|
| **Python 3.14** (recommended) | Everything. The core works with Python 3.11 or newer, but the tested package list needs at least 3.12. |
| **[Ollama](https://ollama.com)** and a model, such as `qwen3:8b` | The AI part. A graphics card helps a lot. |
| **Burp Suite**, Community or Professional | Capturing traffic and sending it from Burp |
| **JDK 17** (optional) | Building the Burp extension |
| **Docker** (optional) | SQL injection checks with sqlmap, and the unsafe agent's shell |

## Quick Start

Run these from the project folder. The [user manual](docs/USER_MANUAL.md) explains each step.

**1. Python.** Check your version with `python --version`.

**2. Install from the lock**, the exact package versions the project is tested with:

```bash
pip install -r harness/requirements.lock
pip install -e . --no-deps
python -m harness.lock_preflight    # optional: checks the installed versions
```

**3. Model and context settings.** Download the model with `ollama pull qwen3:8b`, then create
`harness/config.local.yaml` with:

```yaml
ollama:
  num_ctx: 16384    # room for long prompts; too little and answers are thrown away
```

**4. Build the Burp extension** (optional, needs JDK 17):

```bash
cd burp-extension
./gradlew shadowJar     # on Windows: gradlew.bat shadowJar
```

This uses the included Gradle 8.7. In Burp, open **Extensions** and add the `-all.jar` file from
`burp-extension/build/libs`. Rebuild it whenever you update the project.

**5. Start the server and pair.** Go back to the project folder, then:

```bash
python -m harness.server
```

It runs at `http://127.0.0.1:8787`, reachable only from your computer. A new token is saved in
`harness/.harness_token.lock` at each start. Paste it into the **Pairing token** field in Burp's
**LLM Harness** tab, or on the **Connection** tab of the web page at `http://127.0.0.1:8787/ui`.
To keep the same token, set `HARNESS_BEARER_TOKEN` yourself.

**6. A first `/analyze`.** In Burp, right-click a request and choose **Send to LLM Harness**. It can take
minutes on an ordinary computer. No Burp? The manual shows
[the same call from the command line](docs/USER_MANUAL.md#6-a-first-analyze).

These steps are still **unverified** by a newcomer on a clean computer; the goal is a 30-minute setup.

## If something looks wrong

| You see | Try this |
|---|---|
| Almost no findings | Normal in passive mode. Also check that the model is running (next row). |
| `degraded: true` in a result | The AI didn't answer. Run `ollama list`, and check `num_ctx` in step 3. |
| "active operations are disabled" | You're in passive mode. See [Choose a mode](#choose-a-mode). |
| The server won't start and names a setting | A name is misspelt, or a section appears twice in `config.local.yaml`. The message says which. |
| Burp can't connect | The token changes at every start. Paste the new one. |

## Your data

- **Your traffic stays local by default.** The model runs on your computer. Ollama's cloud models and
  model servers elsewhere are refused unless you turn on `allow_cloud_models`.
- **Software names are looked up online.** To find known vulnerabilities, it sends the names and versions of
  software it spots to public databases. Set `privacy.external_lookups: false` to stop that.
- **Hiding secrets isn't perfect.** Known password and token fields are hidden from the model, but personal
  data isn't. Read [data handling](docs/USER_MANUAL.md#5-data-handling-important-for-client-engagements)
  before you use client traffic.

## Testing

```bash
python -m harness.suite smoke    # quick check
python -m harness.suite full     # everything
```

## Learn more

[User manual](docs/USER_MANUAL.md) · [All documentation](docs/README.md) · [Changes](CHANGELOG.md) ·
[Report a security problem](SECURITY.md) · [Licence (MIT)](LICENSE)
