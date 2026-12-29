---
revision_date: 2026-12-29
---

# Chat alerts and commands

Hear about new problems where your team talks, and ask Berite from there. Berite works with one [Mattermost](https://mattermost.com) or [Zulip](https://zulip.com) server, or one [Matrix](https://matrix.org) homeserver, that you run yourself:

- **[Alerts](#alerts):** when a scan finds new critical or high findings, Berite posts one message in a channel (on Matrix, a room) you pick.
- **[Commands](#commands):** people in the channels or rooms you list can ask for a scan's state, and the people you list can start a scan of a registered repository.

Both are off until your administrator [sets them up](#set-it-up). They work with the free editions, Mattermost Team Edition and Zulip Server, and with a Matrix homeserver such as Synapse, with no plan, account or plugin.

This page covers what every chat server shares. Each one's page has its setup, settings, key rotation and troubleshooting: [Mattermost](mattermost.md), [Zulip](zulip.md) and [Matrix](matrix.md).

## Alerts

A scan that ends **done** with at least one new critical or high finding posts one alert. "New" means first seen in that scan, or fixed before and back in it (marked "back").

<a href="../../assets/screens/chat-mattermost-alert-light.webp"><img src="../../assets/screens/chat-mattermost-alert-light.webp#only-light" alt="Mattermost's Berite alerts channel: a post by berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>
<a href="../../assets/screens/chat-mattermost-alert-dark.webp"><img src="../../assets/screens/chat-mattermost-alert-dark.webp#only-dark" alt="Mattermost's Berite alerts channel: a post by berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>

Here on Mattermost. The message is the same on all three servers:

- `[Berite scan <id>]`, how many new critical or high findings there are, and what was scanned: the repository and its branch, the folder, the image, the web app or the cloud provider.
- A table of the first 5: critical before high. Each row has the severity, the finding's title (with the package for a dependency) and where it is: `file:line`, the method and URL of a web app finding, or the cloud resource.
- "and N more." when there are more than 5.
- **Open scan N in Berite**, a link to `<BERITE_PUBLIC_URL>/app/#/scans/<id>`. Without `BERITE_PUBLIC_URL` it reads "Scan N in Berite", with no link.

On Mattermost the alert comes from the user who made the webhook, in the webhook's channel. On Zulip it comes from the bot, in the channel you set, under the topic **Berite alerts**. On Matrix it comes from the bot, in the room you set, as a [silent notice](matrix.md#on-matrix).

Which scans alert:

- Every kind of scan: a folder, a repository branch, an image, a web app, a cloud account, a SARIF or SBOM import, and [scheduled rescans](../rescans.md). A rescan alerts when a vulnerability published since the last scan matches.
- **Not** pull or merge request scans: their [check and comment](../repositories/index.md#pull-and-merge-request-checks) already report them.
- Not failed or cancelled scans, and not a scan with nothing new. Ignored findings never count.

The **Network** page shows whether alerts are on and how the last one went. [Integrations](../integrations.md) says the same in one state, with the steps to set chat up or fix it:

<a href="../../assets/screens/chat-panel-light.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/chat-panel-mobile-light.webp 1.5x"><img src="../../assets/screens/chat-panel-light.webp#only-light" alt="The Chat panel of the Network page: Server Mattermost at mm.berite.test:8065, Alerts On, Last alert Sent for scan 1, Commands On from 1 channel, 1 user may start scans, anyone there may ask for a status"></picture></a>
<a href="../../assets/screens/chat-panel-dark.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/chat-panel-mobile-dark.webp 1.5x"><img src="../../assets/screens/chat-panel-dark.webp#only-dark" alt="The Chat panel of the Network page: Server Mattermost at mm.berite.test:8065, Alerts On, Last alert Sent for scan 1, Commands On from 1 channel, 1 user may start scans, anyone there may ask for a status"></picture></a>

If the chat server doesn't answer, the worker tries twice more, 30 and 60 seconds later. A refusal (a wrong key, a deleted webhook, an untrusted certificate, an encrypted Matrix room) isn't retried. If the chat server got the message but its answer was lost, the next try posts it again on Mattermost and Zulip: the `[Berite scan <id>]` at the start shows it is the same scan. A Matrix homeserver knows the retry and keeps one message.

## Commands

On Mattermost, type `/berite` and a command in a listed channel. On Zulip, mention the bot in a listed channel, for example `@**Berite** status 1`, or send it a direct message. On Matrix, type `!berite` and a command in a listed room, for example `!berite status 1`, in upper or lower case.

| Command | What it does | Who may |
|---|---|---|
| `status <scan id>` | The state of a repository scan: repository, branch, state, open and new findings per severity (open counts are exact for the repository's last scan), start and end, and a link. | Anyone in a listed channel or room. On Zulip, in a direct message, the listed users only. |
| `status <repo>` | The same for the repository's last scan that isn't a pull or merge request's. | The same. |
| `scan <repo>` | Scans the repository's default branch now, as a push would. | The users in `BERITE_CHAT_USERS`, in a listed channel or room, or (Zulip) a direct message. |
| `help` | The list of commands. | Anyone in a listed channel or room. |

`<repo>` is a registered repository's id, such as `1`, or the path of its URL, such as `acme/payments-api` (upper or lower case). Never a URL, a branch, a folder or another target: `scan` can only start scans of repositories someone already [registered](../repositories/index.md). It reuses a scan of the same repository that is still waiting, and refuses when the repository already has 5 waiting.

On Mattermost, only you see the reply. On Zulip and Matrix, the bot answers in the channel or room, so everyone there sees the question and the answer.

A `scan` answers "Scan 2 of `https://git.example.org/acme/payments-api` queued." with a link, and the scan shows up in **Scans** like any other.

Berite takes at most 10 commands a minute from one person, one `scan` a minute from one person, and 60 commands a minute from the whole chat server. Each api process (on Matrix, the worker) counts on its own, from its start.

!!! warning "A listed channel or room sees every repository's status"
    Anyone in a channel or room in `BERITE_CHAT_CHANNELS` can ask `status` for any repository scan: its URL, branch and counts. List only channels and rooms whose members may see that for every registered repository.

## What's sent

Only to `BERITE_CHAT_URL`, and only what the alert and the replies above show: scan ids, what was scanned, the severity, title and location of at most 5 findings, counts, dates and links to Berite.

**Never sent:** code snippets, web app evidence (requests and responses), the scanner's description and fix advice, references, your triage notes, fingerprints, VEX statements. A secret finding sends its rule and `file:line`, never the secret. `status` answers only for repository scans, so folder paths, images, web apps and cloud accounts stay out of chat.

Titles, file names and package names come from the code or image Berite scanned, so anyone who can commit to a scanned repository wrote them. Berite sends each one as inline code, so the chat server shows it as text: it can't mention or notify anyone (`@channel`, `@**all**`, `@room`), become a link or an image, or make the chat server fetch a URL. We checked this on all three servers with titles built to break out. On Matrix, the scanned text is only in the message's HTML, each value inside `<code>`. Its plain-text version, which notifications, bridges and text-only clients show, has `[…]` in their place and no table: only Berite's own words, counts and link.

The tokens stay with the part of Berite that needs them: the alert key with the worker, the command token with the api. On Matrix one token, the bot's access token, does both, and only the worker has it. None is stored, logged or returned by the API.

## Set it up

You need to be an administrator of your Mattermost, Zulip or Matrix homeserver, and have access to Berite's `.env` and, for Mattermost and Zulip, its reverse proxy. Set up alerts, commands, or both: each half works alone.

<span id="matrix"></span>Follow the page of your chat server, which uses the two sections below: [Mattermost](mattermost.md), [Zulip](zulip.md) or [Matrix](matrix.md).

On Mattermost and Zulip, commands come in like [webhooks](../../api/webhooks.md): the chat server posts each one to Berite through your TLS reverse proxy, so the chat server must reach Berite's public address, and that address must be in `BERITE_ALLOWED_HOSTS`. On Matrix nothing comes in: the worker keeps a request open to the homeserver, renewed every 30 seconds, and gets each new message as it is sent. Alerts, and on Matrix everything, go out through `git-api-proxy`, which lets the worker reach `BERITE_CHAT_URL`'s host and port and nothing else.

### Only the chat server may reach the hook

Mattermost and Zulip only: Matrix has no hook. For Zulip this is required, for Mattermost recommended.

In Caddy, give each chat hook its own matcher with `remote_ip`, next to the [webhooks](../../api/webhooks.md#set-it-up) you already publish, and keep the chat hooks out of the general `@hooks` list:

```
berite.example.org {
	@zulip {
		method POST
		path /v1/hooks/zulip
		remote_ip 203.0.113.7
	}
	handle @zulip {
		reverse_proxy 127.0.0.1:8080
	}
	@mattermost {
		method POST
		path /v1/hooks/mattermost
		remote_ip 203.0.113.8
	}
	handle @mattermost {
		reverse_proxy 127.0.0.1:8080
	}
	@hooks {
		method POST
		path /v1/hooks/github /v1/hooks/gitlab /v1/hooks/gitea
	}
	handle @hooks {
		reverse_proxy 127.0.0.1:8080
	}
	handle {
		respond 404
	}
}
```

- `203.0.113.7` stands for the address your Zulip's outgoing requests come from. That is the address your reverse proxy sees, which may or may not be the Zulip container's own: send `@**Berite** help` once and read it from the reverse proxy's log. While it is wrong, Zulip answers "Failure! Third party responded with 404".
- Use `remote_ip`, not `client_ip`: `client_ip` trusts the `X-Forwarded-For` header, which anyone can send, unless you set `trusted_proxies` for a proxy in front of Caddy.
- On Kubernetes, an Ingress allow-list works only if the ingress controller sees the client's address, for example with `externalTrafficPolicy: Local` on its Service or with the PROXY protocol. Otherwise it sees a node's address, and the allow-list either blocks your chat server or lets everyone in.

### Berite's settings

1. In `.env`, add `chat` to your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,chat`, or `COMPOSE_PROFILES=chat` if there is no such line yet. Don't add a second line: only the last one counts. This starts `git-api-proxy`, the worker's only way to the chat server; `git` and `openproject` start it too.
2. Set the server and what you collected: the block for [Mattermost](mattermost.md#6-berites-settings), [Zulip](zulip.md#6-berites-settings) or [Matrix](matrix.md#5-berites-settings).

    `BERITE_CHAT_URL` is `https://` with the chat server's host and, if it isn't 443, its port, with no path. Leave out the alert settings for commands only, or the command settings for alerts only. With `BERITE_CHAT_USERS` empty, nobody may start scans, and `status` still works.
3. Set `BERITE_PUBLIC_URL` to the address your team opens Berite at, for the links. For Mattermost and Zulip, add the host name the chat server calls to `BERITE_ALLOWED_HOSTS`.
4. If the chat server's certificate comes from your own certificate authority, or is self-signed, put that CA's certificate in a PEM file on the server and set its absolute path:

    ```sh
    BERITE_CHAT_CA_FILE=/etc/berite/chat-ca.pem
    ```

5. Run `docker compose up -d` in Berite's folder. The **Network** page's **Chat** panel shows the server, and **On** for alerts and commands. **On** means that the settings are there, not that they work: [cause an alert](../integrations.md#cause-an-alert) to test them.

All the settings are in [Configuration → Chat](../../run/configuration.md#chat).

## What each state means

The **Chat** panel on the **Network** page:

| The panel shows | Why | What to do |
|---|---|---|
| "Off. Set BERITE_CHAT and BERITE_CHAT_URL to post alerts to Mattermost, Zulip or Matrix and take commands from there." | `BERITE_CHAT` is empty. | [Set it up](#set-it-up). |
| Alerts: "The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d." | The api has the chat settings, the worker has no alert key. | Set `BERITE_CHAT_ALERT_TOKEN` (and for Zulip the bot and channel), run `docker compose up -d`. |
| Alerts: "No worker has reported yet, so it isn't known whether BERITE_CHAT_ALERT_TOKEN is set." | The worker hasn't started since chat was turned on. | Check that the worker runs: `docker compose ps`. |
| Last alert: "None yet." | Alerts are on, and no scan has had anything new since. | Wait for a scan with new critical or high findings. |
| Last alert: "Sent for scan N at …" | The last alert went out. | Nothing. |
| Last alert: "Failed for scan N at …" and a reason | The last alert didn't go out. | See [Troubleshooting](#troubleshooting). |
| Commands: "The api has no BERITE_CHAT_COMMAND_TOKEN." | Commands are off. | Set the command settings for your server, run `docker compose up -d`. |
| Commands: "From N channels. Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status." | No user is listed. | Add user ids to `BERITE_CHAT_USERS` if someone should start scans. |

On Matrix the panel has more states: see [Matrix](matrix.md#what-each-state-means).

## Limits

- One chat server per install: Mattermost, Zulip or Matrix, not two.
- At most one alert per scan, with the first 5 findings. A finding whose severity rises on a rescan (medium to high) doesn't alert.
- A chat server down for more than about a minute and a half loses that scan's alert. The panel shows the failure.
- `scan` starts the default branch of a registered repository only. `status` answers for repository scans only.
- The command limits count per api process (on Matrix, the worker) and start again when it restarts.
- `https://` only for `BERITE_CHAT_URL`, and the chat server must be at the root of its host.
- Matrix has [limits of its own](matrix.md#limits).

## Turn it off

1. In `.env`, empty `BERITE_CHAT` and every `BERITE_CHAT_*` setting, and take `chat` out of `COMPOSE_PROFILES`.
2. Run `docker compose up -d`. The panel says "Off", and `/v1/hooks/mattermost` and `/v1/hooks/zulip` answer `404`.
3. If neither `git` nor `openproject` is in `COMPOSE_PROFILES` either, run `docker compose stop git-api-proxy`: `up -d` leaves running a service whose profile you turned off.
4. In the chat server, delete the webhook and the slash command, or deactivate the two bots. On Matrix, log the bot's token out (as in [Rotate the token](matrix.md#rotate-the-token)), or deactivate the bot.

## Troubleshooting

A failed alert shows on the panel as "Failed for scan N at …", the reason, and the chat server's own words when it sent some. Berite hides its key in them. With the API, the reason is `alerts.last.error` in `GET /v1/chat` ([API](../../api/meta.md#chat)).

| The panel says | `error` | Why | What to do |
|---|---|---|---|
| "The chat server didn't accept the alert: the key or the bot is wrong, or the webhook is locked to another channel." | `chat_auth` | The chat server answered 401 or 403. Zulip adds "Invalid API key". | Copy the key again ([Mattermost](mattermost.md#2-alerts-an-incoming-webhook), [Zulip](zulip.md#2-alerts-an-incoming-webhook-bot)), and for Zulip the bot's email. Run `docker compose up -d`. |
| "The chat server refused the alert: the webhook was deleted, or the stream doesn't exist." | `chat_rejected` | 400 or 404. Mattermost adds "Failed to handle the payload … for incoming webhook [redacted]", Zulip "Channel '…' does not exist". | Make a new webhook, or fix `BERITE_CHAT_ALERT_CHANNEL`: the channel's name, exactly. |
| "The chat server's certificate isn't trusted." with "the chat server's certificate isn't trusted: set BERITE_CHAT_CA_FILE" | `chat_cert` | The certificate is from a CA the worker doesn't trust. | Set `BERITE_CHAT_CA_FILE` to that CA's certificate, run `docker compose up -d`. |
| "Berite can't reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES." | `chat_unreachable` | The host name doesn't resolve, nothing answers, or `git-api-proxy` isn't running. The message names the cause. | Check `BERITE_CHAT_URL`, and that `COMPOSE_PROFILES` has `chat` (or `git` or `openproject`). |
| "The chat server answered with an error. The next alert tries again." | `chat_error` | A 5xx, or an answer Berite didn't expect. | Read the chat server's log. |

On Matrix, some reasons read differently: see [Matrix](matrix.md#troubleshooting).

A command answers with a reason instead of a result:

| Reply | Why | What to do |
|---|---|---|
| "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS." | Mattermost, Zulip: the channel isn't listed. | Add its id, or use a listed channel. |
| "Only the users in BERITE_CHAT_USERS may start scans." | You aren't listed. | Ask your administrator to add your user id. |
| "One scan a minute: try again in N s." | You started a scan less than a minute ago. | Wait. |
| "Slow down: at most 10 commands a minute." | You sent 10 commands in the last minute. | Wait a minute. |
| "Slow down: Berite takes at most 60 chat commands a minute in total." | The whole chat server sent 60 in the last minute. | Wait a minute. If it happens without that many people asking, someone may be using a leaked command token: rotate it and check the [address limit](#only-the-chat-server-may-reach-the-hook). |
| "No registered repository matches …" | No repository has that id or path. | Check **Repositories**, or [register it](../repositories/index.md). |
| "More than one registered repository has that path: use the id, one of 3, 9." | Two hosts have the same path. | Use the id. |
| "`<repo>` already has 5 queued scans: try again later." | Five scans of it are waiting, not counting pull or merge request scans. | Wait for them. |
| "Scan N isn't a repository scan." / "No such scan." | `status` answers for repository scans only. | Open the scan in Berite. |

Nothing comes back at all, on Mattermost or Zulip:

| What you see | Why | What to do |
|---|---|---|
| The hook answers `401 {"error":"bad token"}` | The token in `BERITE_CHAT_COMMAND_TOKEN` isn't the chat server's. | Copy it again; for Zulip, the `token=` line, not the API key. |
| The hook answers `421` | The host name the chat server calls isn't in `BERITE_ALLOWED_HOSTS`. | Add it. |
| The hook answers `404` | Chat or its commands are off, or `BERITE_CHAT` names the other server. | Set the command settings. |

More causes for each server: [Mattermost](mattermost.md#troubleshooting), [Zulip](zulip.md#troubleshooting) and [Matrix](matrix.md#troubleshooting).

If the worker or the api doesn't start after you set these, the message names the setting: see [Troubleshooting → The worker or api doesn't start](../../run/troubleshooting.md#the-worker-or-api-doesnt-start).
