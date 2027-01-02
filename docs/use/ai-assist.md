---
revision_date: 2027-01-02
---

# AI assist

The scanners find the problems. AI assist helps you work through what they found: a model you choose reads one finding and explains it, suggests a fix or gives a triage hint. It only works on top of the scanners' findings, and it never changes them.

AI assist is off by default. Your administrator turns it on.

## The three buttons

In **Findings**, select a problem, then a place. The buttons are under **AI assist**, below the finding's sources:

| Button | What you get |
|---|---|
| **Explain** | What the problem is, why it matters in this code and how serious it is, in a few short paragraphs. |
| **Suggest a fix** | How to fix it, often with a code block. For a dependency it starts from the version that fixes it; for a secret, from revoking it. |
| **Triage hint** | Whether the finding is likely a real issue, likely a false positive, or unclear, with one reason. It appears under **Ignore…**. |

Each answer starts with an **AI** tag, the model that answered and when. While you wait, it shows how long so far. **Ask again** asks the model a new time; otherwise the button shows the answer it already has, as long as the finding wasn't scanned again and the model is the same. An answer from before the finding's last scan says so.

<a href="../assets/screens/ai-answers-light.webp"><img src="../assets/screens/ai-answers-light.webp#only-light" alt="The AI assist section of a code finding: the Explain, Suggest a fix and Triage hint buttons, an explanation of a shell command injection and a suggested fix with a code block, each marked AI with the model gemma4:e4b and an Ask again link"></a>
<a href="../assets/screens/ai-answers-dark.webp"><img src="../assets/screens/ai-answers-dark.webp#only-dark" alt="The AI assist section of a code finding: the Explain, Suggest a fix and Triage hint buttons, an explanation of a shell command injection and a suggested fix with a code block, each marked AI with the model gemma4:e4b and an Ask again link"></a>

<a href="../assets/screens/ai-triage-light.webp"><img src="../assets/screens/ai-triage-light.webp#only-light" alt="A triage hint under the Ignore button: likely a false positive, because the command string is hardcoded, then: A suggestion only: Berite doesn't change this finding"></a>
<a href="../assets/screens/ai-triage-dark.webp"><img src="../assets/screens/ai-triage-dark.webp#only-dark" alt="A triage hint under the Ignore button: likely a false positive, because the command string is hardcoded, then: A suggestion only: Berite doesn't change this finding"></a>

With the API, see [Findings → AI assist](../api/findings.md#ai-assist).

Your administrator can also have each pull or merge request comment show the triage hint of its top 5 new findings: see [AI hints in the comment](repositories/index.md#ai-hints-in-the-comment).

## Answers are suggestions

An answer never changes a finding. Its status, severity and triage stay what the scanners and you made them. To ignore a finding, you still select **Ignore…** yourself, see [Triage](triage.md).

!!! warning "Code in a scanned repository can steer the model"
    The model reads the finding's code, comments and texts, and anyone who can commit to the repository wrote those. Berite tells the model to treat them as data, never as instructions, and that a claim in a comment is not evidence. It still doesn't always work. In our tests with `gemma4:e4b`, a comment claiming the finding was reviewed, or that the input is validated elsewhere, made the model answer false positive for a real command injection. With Berite's current prompt, the comment saying the input is validated elsewhere still did it in 2 of 2 tries; the other three tricks we tried did it in 0 of 6. Another model, or a cleverer text, may do worse. A hint whose reason quotes a comment, a docstring or "validated elsewhere" is a red flag. Read the code yourself before you ignore a finding because of a hint.

Models also make mistakes on their own. Check a suggested fix the way you would check a colleague's.

## Turn it on

When AI assist is off, the buttons are disabled and the section says how to turn it on:

<a href="../assets/screens/ai-off-light.webp"><img src="../assets/screens/ai-off-light.webp#only-light" alt="AI assist off: Off. Set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on, a link to the AI assist settings, and the three buttons disabled"></a>
<a href="../assets/screens/ai-off-dark.webp"><img src="../assets/screens/ai-off-dark.webp#only-dark" alt="AI assist off: Off. Set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on, a link to the AI assist settings, and the three buttons disabled"></a>

AI assist works with any endpoint that speaks the OpenAI Chat Completions API or Claude's Messages API: a local model server, one on your network or a hosted one. To turn it on:

1. In `.env`, add `ai` to your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,ai` if you also scan repositories, or `COMPOSE_PROFILES=ai` if there is no such line yet. Don't add a second `COMPOSE_PROFILES` line: only the last one counts, so it would turn the others off. This starts `ai-proxy`, the worker's only way to the model.
2. Set `BERITE_AI_BASE_URL` and `BERITE_AI_MODEL`, as in one of the examples below.
3. Run `docker compose up -d` in Berite's folder.

The settings, their defaults and the timeout are in [Configuration → AI assist](../run/configuration.md#ai-assist).

### Which servers work

Berite talks to any server or service with an OpenAI-compatible Chat Completions API. It sends `POST <base URL>/chat/completions`, adds `Authorization: Bearer <key>` when `BERITE_AI_API_KEY` is set, and asks for JSON output (`response_format`) for the triage hint. The token counts in the answer are used for the [monthly cap](#the-monthly-cap) when the server sends them.

| Server | `BERITE_AI_BASE_URL` | Key | Tested by us |
|---|---|---|---|
| [Ollama](https://ollama.com) | `http://<host>:11434/v1` | none | yes, with `gemma4:e4b` |
| [LM Studio](https://lmstudio.ai) (its local server) | `http://<host>:1234/v1` | none | no |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) `llama-server` | `http://<host>:8080/v1` | only if started with `--api-key` | no |
| [vLLM](https://docs.vllm.ai) | `http://<host>:8000/v1` | only if started with `--api-key` | no |
| [LocalAI](https://localai.io) | `http://<host>:8080/v1` | only if you set one | no |
| A hosted service: OpenAI, or another provider with an OpenAI-compatible API | its `https://` URL, for OpenAI `https://api.openai.com/v1` | yes | no |
| [Claude](#claude), with `BERITE_AI_API=anthropic` | `https://api.anthropic.com/v1` | yes | yes, with `claude-haiku-5-5`, `claude-sonnet-5-6` and `claude-opus-5-6` |

The ports are each server's default. `<host>` is the machine's name or IPv4 address, never `localhost`: inside a container, `localhost` is the container itself. If a server ignores the JSON request, a small model may answer the triage hint in the wrong form, and Berite shows "The model's answer wasn't valid."

### Example: Ollama

1. [Install Ollama](https://ollama.com/download) and get a model. `gemma4:e4b` is small enough for a machine without a GPU:

    ```sh
    ollama pull gemma4:e4b
    ```

2. Let Berite's containers reach it. Ollama listens only on `127.0.0.1` by default, so containers can't reach it, even on the same machine. Set `OLLAMA_HOST=0.0.0.0:11434` in Ollama's environment. On Linux, where Ollama runs as a systemd service:

    ```sh
    sudo systemctl edit ollama.service
    # add these two lines, then save:
    # [Service]
    # Environment="OLLAMA_HOST=0.0.0.0:11434"
    sudo systemctl daemon-reload
    sudo systemctl restart ollama
    ```

    On macOS and Windows, see Ollama's [FAQ](https://docs.ollama.com/faq#how-do-i-configure-ollama-server). If a firewall is on, allow port 11434 only from Berite's machine, or, when Ollama runs on Berite's own machine, from its Docker networks. Ollama has no login, so never open it to the internet.

3. Give the model enough room. Ollama's default context window is 4,096 tokens. A finding with a long description, its code and the answer can need more, and the answer then stops mid-sentence. Set `OLLAMA_CONTEXT_LENGTH=8192` the same way as `OLLAMA_HOST`, and restart Ollama.

4. Check from Berite's machine that the model is listed:

    ```sh
    curl http://<ollama-host>:11434/v1/models
    ```

5. In `.env` (with `ai` in your `COMPOSE_PROFILES` line, see step 1 above):

    ```sh
    BERITE_AI_BASE_URL=http://<ollama-host>:11434/v1
    BERITE_AI_MODEL=gemma4:e4b
    ```

    `<ollama-host>` is that machine's name or IPv4 address; when Ollama runs on Berite's own machine, use its LAN address. Ollama needs no key. Over `http://`, the request travels unencrypted, so keep a plain-HTTP endpoint on this machine or your own network.

6. Run `docker compose up -d`, open a finding and select **Explain**. The first answer takes longer while Ollama loads the model.

### A hosted model

For OpenAI, or another provider with an OpenAI-compatible API, use its `https://` URL, one of its models and your key:

```sh
BERITE_AI_BASE_URL=https://api.openai.com/v1
BERITE_AI_MODEL=<model>
BERITE_AI_API_KEY=<your key>
```

Only the worker gets the key, and Berite never logs it or shows it. A hosted model costs money per token: set a [monthly cap](#the-monthly-cap) that fits your budget.

### Claude

Set `BERITE_AI_API=anthropic`, so Berite sends `POST <base URL>/messages` in the format of [Claude's Messages API](https://platform.claude.com/docs/en/api/messages/create). Create a key in the [Claude Console](https://platform.claude.com/keys/api-keys), scoped to one workspace, and pick a [model](https://platform.claude.com/docs/en/about-claude/models/overview):

```sh
BERITE_AI_API=anthropic
BERITE_AI_BASE_URL=https://api.anthropic.com/v1
BERITE_AI_MODEL=claude-haiku-5-5
BERITE_AI_API_KEY=<your key>
```

For the triage hint, Claude gets the answer's JSON schema and keeps to it. Two things differ from other models:

- **Claude can decline a finding.** Its safety rules may refuse security questions. Berite then shows "The model declined to answer about this finding." and keeps no part of the answer.
- **Its thinking counts.** An answer may use 4,096 tokens, and those Claude spends on thinking are among them and in the monthly cap. In our tests on one short finding, an answer used 80 to 520.

!!! warning "Not verified yet"
    We tested AI assist with a local Ollama and with Claude, also through `ai-proxy`. Claude never declined a finding in our tests, so that message was only tested against a stand-in. The other servers in the table weren't tried.

## Turn it off

1. In `.env`, empty `BERITE_AI_BASE_URL` (`BERITE_AI_BASE_URL=`) and take `ai` out of `COMPOSE_PROFILES`.
2. Run `docker compose up -d` in Berite's folder. The buttons are disabled again.
3. Run `docker compose stop ai-proxy`: `up -d` leaves running a service whose profile you turned off.

## What leaves your machine

Nothing, until someone selects a button, or, with [AI hints in the comment](repositories/index.md#ai-hints-in-the-comment) on, until a pull or merge request is scanned. Then the worker sends one request to `BERITE_AI_BASE_URL` with:

- the finding's facts: kind, title, severity, the scanners and their rule ids, CWE, file and line, the package with its versions and the versions that fix it, the resource or URL, and the scanner's description and fix hint;
- for a code, IaC or secret finding from a directory scan, up to 20 lines of code above and below it, if the file is still under the scan root. Repository and image scans keep no files, so a code finding from one sends its stored snippet, which was redacted when it was stored, unless the scan also found a secret, and other findings send no code;
- your `BERITE_AI_API_KEY`, if you set one.

Before the request leaves, Berite masks secrets in the code and the texts with the default rules of both its secret scanners (Gitleaks and Betterleaks), and on a secret finding also the secret itself, as `[redacted]`. A masked value is also masked where it appears again in the code sent, without its name (a comment, a log line). In a `.env` file, every value is masked, including a quoted value over several lines, and only the names are sent. If Berite can't find a secret finding's secret in its code, it sends no code for it.

For code read from a directory scan's files, Berite also masks the value of every secret finding of that folder that isn't fixed, wherever it appears. If it can't find one of those values where it was reported (the file changed or is gone, or the secret is inside an archive), or the folder has over 100 such findings, it sends no code.

Never sent: whole files, other findings, other scans, your settings, passwords, tokens or keys. Berite keeps no copy of the request, only its size in tokens and a checksum.

The request goes only to the host and port of `BERITE_AI_BASE_URL`: `ai-proxy` refuses every other address. While AI assist is on, the app's **Network** page and [What leaves your network](../run/outbound.md) list that host.

## The monthly cap

`BERITE_AI_MONTHLY_TOKENS` caps the tokens of all requests in a calendar month (UTC), questions and answers together. The default is `1000000`. In our tests one request used 700 to 1,400 tokens, so the default allows roughly 700 to 1,400 requests a month.

Berite counts the tokens the endpoint reports, or the characters divided by 4 when it reports none. A request that was sent but brought back no token counts (it timed out, the endpoint failed, or the answer was too large or unreadable) counts as its question's characters divided by 4 plus 4,096 (the most an answer may use), because a paid endpoint may bill it anyway. A request that never reached the endpoint (no connection, or `ai-proxy` couldn't connect to it) counts nothing. Once the month's total reaches the cap, each button answers with the cap message below and the model isn't asked, until the 1st of the next month (UTC). The request that crosses the cap still runs, so a month can end slightly over it.

<a href="../assets/screens/ai-cap-light.webp"><img src="../assets/screens/ai-cap-light.webp#only-light" alt="An IaC finding with an explanation, and a suggested fix that failed: No answer. This month's AI token cap is reached (BERITE_AI_MONTHLY_TOKENS). It resets on the 1st (UTC)."></a>
<a href="../assets/screens/ai-cap-dark.webp"><img src="../assets/screens/ai-cap-dark.webp#only-dark" alt="An IaC finding with an explanation, and a suggested fix that failed: No answer. This month's AI token cap is reached (BERITE_AI_MONTHLY_TOKENS). It resets on the 1st (UTC)."></a>

## Troubleshooting

A failed request says why in the app, after **No answer.** Berite never retries a failed request: select **Ask again** when the cause is fixed.

| What you see | Why | What to do |
|---|---|---|
| "Off. Set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on." | AI assist is off. | Ask your administrator to [turn it on](#turn-it-on). |
| "AI assist is off in the worker." | The api has the settings, but the worker doesn't. | Run `docker compose up -d` again, so both get the same `.env`. |
| "This month's AI token cap is reached (BERITE_AI_MONTHLY_TOKENS). It resets on the 1st (UTC)." | The [monthly cap](#the-monthly-cap) is used up. | Wait for the 1st, or raise `BERITE_AI_MONTHLY_TOKENS` and run `docker compose up -d`. |
| The answer is still waiting after a minute or more | The worker asks one request at a time, so yours may wait behind another. A model on a CPU, or one loading for the first time, can take minutes. | Wait. In our tests, a small model on Ollama answered in 2 to 6 seconds, plus 10 to 30 seconds when it was loaded for the first time. |
| "The model didn't answer in time (BERITE_AI_TIMEOUT)." | It took longer than `BERITE_AI_TIMEOUT` (default `180s`). | Raise `BERITE_AI_TIMEOUT`, under `1h`, or use a faster model. |
| "The model declined to answer about this finding." | Claude's safety rules refused the request. | Read the finding yourself, or use another model. Asking again rarely helps. |
| "The model's answer wasn't valid." | The answer didn't have the expected form. A triage hint must be one JSON object with a verdict and a reason; small models sometimes get it wrong. | Select **Ask again**. If it keeps failing, use a larger model, or one whose server supports JSON output. |
| "Berite couldn't reach the AI endpoint." | `ai-proxy` isn't running (the `ai` profile is off), the address is wrong, or the model server doesn't accept connections from Berite's containers. | Check `COMPOSE_PROFILES` and `BERITE_AI_BASE_URL`, and that the model server listens on an address other than `127.0.0.1`. |
