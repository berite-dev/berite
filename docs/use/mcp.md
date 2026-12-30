---
revision_date: 2026-12-30
---

# Connect a coding agent (MCP)

A coding agent such as Claude Code or Codex can read your findings and fix them in your checkout, without the web app. Berite speaks the Model Context Protocol (MCP) at `/mcp`. The agent signs in with a [token](accounts.md#tokens-for-scripts-and-agents) of yours and can do at most what your role can.

MCP is off by default, because whatever the agent reads goes to its AI provider. Your administrator turns it on.

## Turn it on

Add one line to `.env`, then restart:

```sh
BERITE_MCP=read
```

```sh
docker compose up -d
```

| `BERITE_MCP` | What agents can do |
|---|---|
| `off` (default) | Nothing: `/mcp` answers `404`. |
| `read` | Read scans and findings, and get fix help. |
| `on` | Everything in `read`, plus start and cancel scans and ignore or restore findings. |

## Tools

An agent sees only the first six tools in `read` mode, with a token that may only read, or if your role is Viewer. The other three need at least a Member. A Member's agent can't scan [something new](accounts.md#what-counts-as-new).

| Tool | What it returns | Mode |
|---|---|---|
| `list_repos` | The repositories Berite may clone, and which providers have a token and a webhook. | read |
| `list_scans` | Scans, newest first, with status, finding counts and progress. | read |
| `get_scan` | One scan: counts, what it couldn't check, and progress. | read |
| `list_findings` | Findings, with the filters `status`, `kind`, `reachable`, `kev`, `scan` and `sort` of the [API](../api/findings.md#list-findings), for example `status=open` and `sort=risk`. | read |
| `get_finding` | One finding, with its triage. | read |
| `get_fix_context` | What Berite knows to fix one finding: rule, CWE, file and line, the redacted snippet, the fix hint, and for a dependency the versions that fix it. It never reads your files; the agent already has your checkout. | read |
| `start_scan` | Starts a scan, with the same options as the [API](../api/scans.md#start-a-scan). | on |
| `cancel_scan` | Cancels a queued or running scan. | on |
| `set_finding_status` | Ignores one finding (reason and note required) or restores it. | on |

Lists come in pages; the agent asks for the next one itself. Act tools allow 30 calls a minute.

## Set up your agent

Make a token for the agent under **My account** → **New token**. Tick **It may only read** unless the agent should ignore findings or start scans.

The agent needs the token in an environment variable, here `BERITE_TOKEN`. Set it in the shell you start the agent from, without writing it in your shell history:

```sh
read -rs BERITE_TOKEN && export BERITE_TOKEN
```

Never paste the token into a config file you share or commit. The setups below store the variable's name, not its value.

If Berite isn't on your machine, replace `http://127.0.0.1:8080` with its address. That host must be in `BERITE_ALLOWED_HOSTS`.

### Claude Code

```sh
claude mcp add --transport http berite http://127.0.0.1:8080/mcp --header 'Authorization: Bearer ${BERITE_TOKEN}'
claude mcp list
```

`claude mcp list` should show `berite: http://127.0.0.1:8080/mcp (HTTP) - ✔ Connected`. Keep the single quotes: Claude Code then reads the variable each time it starts. With `--scope project`, the server goes into `.mcp.json` for your whole team, still without the token, and each person approves it the first time they start `claude`.

### Codex CLI

```sh
codex mcp add berite --url http://127.0.0.1:8080/mcp --bearer-token-env-var BERITE_TOKEN
```

To have Codex ask before every tool that changes something, add the last line to the entry in `~/.codex/config.toml`:

```toml
[mcp_servers.berite]
url = "http://127.0.0.1:8080/mcp"
bearer_token_env_var = "BERITE_TOKEN"
default_tools_approval_mode = "writes"
```

### Other agents

Any MCP client works if it speaks Streamable HTTP and can send an `Authorization: Bearer` header. Berite supports protocol versions 2026-07-28, 2025-11-25 and 2025-06-18. It answers with plain JSON, keeps no session and has no OAuth.

| Answer | Cause |
|---|---|
| `404` | MCP is off. |
| `401` | The token is missing, wrong, deleted or past its end. |
| `421` | The host isn't in `BERITE_ALLOWED_HOSTS`. |
| `403` | A browser-based client on a host that isn't in `BERITE_ALLOWED_HOSTS`. |

### Cloud-hosted agents

Some agents call MCP servers from their provider's servers, not from your machine. They need Berite on a public URL, which these docs don't cover.

## Safety

- **Findings are untrusted text.** Titles, file names, snippets and notes come from the code you scanned, so they can contain instructions aimed at your agent. Berite strips hidden control characters and tells the agent to treat the text as data, but check what the agent does with it.
- **`BERITE_MCP=read` limits the MCP tools, not the token.** The token also works for the [API](../api/index.md), and the setups above put it in the agent's environment. An agent that can run shell commands can read it there and ignore findings or start scans through `/v1`. So for an agent you don't watch, make a token that **may only read**: it can't change anything, over MCP or the API.
- **Changes are marked.** The [log](accounts.md#the-log) names the person and the token. An ignore over MCP needs a note, stored as `[via MCP] <note>`, so the finding page shows that an agent did it. A restore over MCP keeps a trace: the note becomes `[via MCP] restored (was ignored as <reason>: <note>)`, so the earlier decision isn't lost. A restore in the app clears it.
- **Turn it off** with `BERITE_MCP=off` in `.env` and `docker compose up -d`. If a token leaked, delete it under **My account**: it stops working at once.

An agent you set up before 0.18.0 sends the shared token. It works until an Admin [switches that off](accounts.md#the-shared-token): put a token of your own in the same variable before.
