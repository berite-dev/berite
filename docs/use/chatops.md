---
revision_date: 2026-12-19
---

# Chat alerts and commands

Hear about new problems where your team talks, and ask Berite from there. Berite works with one [Mattermost](https://mattermost.com) or [Zulip](https://zulip.com) server you run yourself:

- **[Alerts](#alerts):** when a scan finds new critical or high findings, Berite posts one message in a channel you pick.
- **[Commands](#commands):** people in the channels you list can ask for a scan's state, and the people you list can start a scan of a registered repository.

Both are off until your administrator [sets them up](#set-it-up). They work with Mattermost Team Edition and with Zulip Server, the free editions, with no plan, account or plugin.

## Alerts

A scan that ends **done** with at least one new critical or high finding posts one alert. "New" means first seen in that scan, or fixed before and back in it (marked "back").

<a href="../assets/screens/chat-mattermost-alert-light.webp"><img src="../assets/screens/chat-mattermost-alert-light.webp#only-light" alt="Mattermost's Berite alerts channel: a post by berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>
<a href="../assets/screens/chat-mattermost-alert-dark.webp"><img src="../assets/screens/chat-mattermost-alert-dark.webp#only-dark" alt="Mattermost's Berite alerts channel: a post by berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>

The message is the same on both servers:

- `[Berite scan <id>]`, how many new critical or high findings there are, and what was scanned: the repository and its branch, the folder, the image, the web app or the cloud provider.
- A table of the first 5: critical before high. Each row has the severity, the finding's title (with the package for a dependency) and where it is: `file:line`, the method and URL of a web app finding, or the cloud resource.
- "and N more." when there are more than 5.
- **Open scan N in Berite**, a link to `<BERITE_PUBLIC_URL>/app/#/scans/<id>`. Without `BERITE_PUBLIC_URL` it reads "Scan N in Berite", with no link.

On Mattermost the alert comes from the user who made the webhook, in the webhook's channel. On Zulip it comes from the bot, in the channel you set, under the topic **Berite alerts**.

Which scans alert:

- Every kind of scan: a folder, a repository branch, an image, a web app, a cloud account, a SARIF or SBOM import, and [scheduled rescans](rescans.md). A rescan alerts when a vulnerability published since the last scan matches.
- **Not** pull or merge request scans: their [check and comment](repositories/index.md#pull-and-merge-request-checks) already report them.
- Not failed or cancelled scans, and not a scan with nothing new. Ignored findings never count.

The **Network** page shows whether alerts are on and how the last one went:

<a href="../assets/screens/chat-panel-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/chat-panel-mobile-light.webp 1.5x"><img src="../assets/screens/chat-panel-light.webp#only-light" alt="The Chat panel of the Network page: Server Mattermost at mm.berite.test:8065, Alerts On, Last alert Sent for scan 1, Commands On from 1 channel, 1 user may start scans, anyone there may ask for a status"></picture></a>
<a href="../assets/screens/chat-panel-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/chat-panel-mobile-dark.webp 1.5x"><img src="../assets/screens/chat-panel-dark.webp#only-dark" alt="The Chat panel of the Network page: Server Mattermost at mm.berite.test:8065, Alerts On, Last alert Sent for scan 1, Commands On from 1 channel, 1 user may start scans, anyone there may ask for a status"></picture></a>

If the chat server doesn't answer, the worker tries twice more, 30 and 60 seconds later. A refusal (a wrong key, a deleted webhook, an untrusted certificate) isn't retried. If the chat server got the message but its answer was lost, the next try posts it again: the `[Berite scan <id>]` at the start shows it is the same scan.

## Commands

On Mattermost, type `/berite` and a command in a listed channel. On Zulip, mention the bot in a listed channel, for example `@**Berite** status 1`, or send it a direct message.

| Command | What it does | Who may |
|---|---|---|
| `status <scan id>` | The state of a repository scan: repository, branch, state, open and new findings per severity (open counts are exact for the repository's last scan), start and end, and a link. | Anyone in a listed channel. On Zulip, in a direct message, the listed users only. |
| `status <repo>` | The same for the repository's last scan that isn't a pull or merge request's. | The same. |
| `scan <repo>` | Scans the repository's default branch now, as a push would. | The users in `BERITE_CHAT_USERS`, in a listed channel or (Zulip) a direct message. |
| `help` | The list of commands. | Anyone in a listed channel. |

`<repo>` is a registered repository's id, such as `1`, or the path of its URL, such as `acme/payments-api` (upper or lower case). Never a URL, a branch, a folder or another target: `scan` can only start scans of repositories someone already [registered](repositories/index.md). It reuses a scan of the same repository that is still waiting, and refuses when the repository already has 5 waiting.

On Mattermost, only you see the reply:

<a href="../assets/screens/chat-mattermost-reply-light.webp"><img src="../assets/screens/chat-mattermost-reply-light.webp#only-light" alt="Below the alert, a reply only alice can see: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 10:42 UTC, and Open scan 1 in Berite"></a>
<a href="../assets/screens/chat-mattermost-reply-dark.webp"><img src="../assets/screens/chat-mattermost-reply-dark.webp#only-dark" alt="Below the alert, a reply only alice can see: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 10:42 UTC, and Open scan 1 in Berite"></a>

On Zulip, the bot answers in the same topic, so everyone in the channel sees the question and the answer:

<a href="../assets/screens/chat-zulip-alert-light.webp"><img src="../assets/screens/chat-zulip-alert-light.webp#only-light" alt="Zulip's berite-alerts channel, topic Berite alerts: the alert from the Berite alerts bot, then alice asks @Berite help and the Berite bot lists the commands, then alice asks @Berite status 1 and the bot answers with scan 1's state and counts"></a>
<a href="../assets/screens/chat-zulip-alert-dark.webp"><img src="../assets/screens/chat-zulip-alert-dark.webp#only-dark" alt="Zulip's berite-alerts channel, topic Berite alerts: the alert from the Berite alerts bot, then alice asks @Berite help and the Berite bot lists the commands, then alice asks @Berite status 1 and the bot answers with scan 1's state and counts"></a>

A `scan` answers "Scan 2 of `https://git.example.org/acme/payments-api` queued." with a link, and the scan shows up in **Scans** like any other.

Berite takes at most 10 commands a minute from one person, one `scan` a minute from one person, and 60 commands a minute from the whole chat server. Each api process counts on its own, from its start.

!!! warning "A listed channel sees every repository's status"
    Anyone in a channel in `BERITE_CHAT_CHANNELS` can ask `status` for any repository scan: its URL, branch and counts. List only channels whose members may see that for every registered repository.

## What's sent

Only to `BERITE_CHAT_URL`, and only what the alert and the replies above show: scan ids, what was scanned, the severity, title and location of at most 5 findings, counts, dates and links to Berite.

**Never sent:** code snippets, web app evidence (requests and responses), the scanner's description and fix advice, references, your triage notes, fingerprints, VEX statements. A secret finding sends its rule and `file:line`, never the secret. `status` answers only for repository scans, so folder paths, images, web apps and cloud accounts stay out of chat.

Titles, file names and package names come from the code or image Berite scanned, so anyone who can commit to a scanned repository wrote them. Berite sends each one as inline code, so the chat server shows it as text: it can't mention or notify anyone (`@channel`, `@**all**`), become a link or an image, or make the chat server fetch a URL. We checked this on both servers with titles built to break out.

The tokens stay with the part of Berite that needs them: the alert key with the worker, the command token with the api. Neither is stored, logged or returned by the API.

## Set it up

You need to be an administrator of your Mattermost or Zulip, and have access to Berite's `.env` and its reverse proxy. Set up alerts, commands, or both: each half works alone.

Commands come in like [webhooks](../api/webhooks.md): the chat server posts each one to Berite through your TLS reverse proxy, so the chat server must reach Berite's public address, and that address must be in `BERITE_ALLOWED_HOSTS`. Alerts go out through `git-api-proxy`, which lets the worker reach `BERITE_CHAT_URL`'s host and port and nothing else.

### Mattermost

#### 1. A user for Berite

An alert appears as written by the user who made the webhook. Give Berite a user of its own, not a system admin:

1. Add a user named `berite` the way you add people to your Mattermost.
2. Team Edition lets only team admins and system admins add integrations. In the team's menu (the team name at the top left), select **Manage members**, find `berite`, and change **Member** to **Make Team Admin**.
3. Add `berite` to the channel the alerts go to, for example **Berite alerts**.

#### 2. Alerts: an incoming webhook

1. Sign in as `berite`. In the product menu (the grid at the top left), select **Integrations** → **Incoming Webhooks** → **Add Incoming Webhook**.
2. Fill in a **Title**, pick the **Channel**, and tick **Lock to this channel**. Select **Save**.

    <a href="../assets/screens/chat-mattermost-webhook-light.webp"><img src="../assets/screens/chat-mattermost-webhook-light.webp#only-light" alt="Mattermost's Incoming Webhooks Add form: Title Berite alerts, Description New critical and high findings, Channel Berite alerts, Lock to this channel ticked, and the Save button"></a>
    <a href="../assets/screens/chat-mattermost-webhook-dark.webp"><img src="../assets/screens/chat-mattermost-webhook-dark.webp#only-dark" alt="Mattermost's Incoming Webhooks Add form: Title Berite alerts, Description New critical and high findings, Channel Berite alerts, Lock to this channel ticked, and the Save button"></a>

3. Mattermost shows the webhook's URL, `https://chat.example.org/hooks/<key>`. The 26 letters and digits at the end are `BERITE_CHAT_ALERT_TOKEN`.

Locked, the webhook can post only into that channel. Whoever has its URL can post there, so keep it secret like a password.

#### 3. Commands: a slash command

1. Still as `berite`, select **Integrations** → **Slash Commands** → **Add Slash Command**.
2. Fill in:
    - **Title:** `Berite`
    - **Command Trigger Word:** `berite`
    - **Request URL:** `https://berite.example.org/v1/hooks/mattermost`, with your Berite's public host
    - **Request Method:** POST
    - **Autocomplete** (optional): tick it, with the hint `help | status <scan id or repo> | scan <repo>`

    <a href="../assets/screens/chat-mattermost-command-light.webp"><img src="../assets/screens/chat-mattermost-command-light.webp#only-light" alt="Mattermost's Slash Commands Add form: Title Berite, Command Trigger Word berite, Request URL https://berite.example.org/v1/hooks/mattermost, Request Method POST, Autocomplete ticked with the hint help | status scan id or repo | scan repo"></a>
    <a href="../assets/screens/chat-mattermost-command-dark.webp"><img src="../assets/screens/chat-mattermost-command-dark.webp#only-dark" alt="Mattermost's Slash Commands Add form: Title Berite, Command Trigger Word berite, Request URL https://berite.example.org/v1/hooks/mattermost, Request Method POST, Autocomplete ticked with the hint help | status scan id or repo | scan repo"></a>

3. Select **Save**. The **Token** Mattermost shows is `BERITE_CHAT_COMMAND_TOKEN`.
4. Get Mattermost's public signing key, `BERITE_CHAT_SIGNING_KEY`. Mattermost signs who sent each command with it, so a leaked command token alone can't act as one of your users:

    ```sh
    curl -s 'https://chat.example.org/api/v4/config/client?format=old' | jq -r .AsymmetricSigningPublicKey
    ```

    It prints one line of about 124 characters. It is a public key: anyone may read it.
5. Collect the ids, which never change, unlike names:
    - **Channels** commands may come from: open the channel, select the **i** at the top right, and copy the **ID:** at the bottom.
    - **Users** who may start scans: in **System Console** → **User Management** → **Users**, open the user and copy the **User ID**.

The signature proves who ran the command, in which channel and when, but not that it was this command: someone who has the command token and controls any other integration on your server could send their own text with a valid signature. So keep the token secret, and [limit the hook to your Mattermost's address](#5-only-the-chat-server-may-reach-the-hook) too.

#### 4. Let Mattermost reach a private address

Mattermost refuses to call private addresses. If your Berite's host name resolves to one, a command fails and Mattermost's log says `address forbidden, you may need to set AllowedUntrustedInternalConnections`. In **System Console** → **Environment** → **Developer**, add Berite's host name to **Allow untrusted internal connections to:** and save. If that field is read-only, it is set by an environment variable (`MM_SERVICESETTINGS_ALLOWEDUNTRUSTEDINTERNALCONNECTIONS`): add the name there instead.

Mattermost must also trust the certificate of Berite's address. A certificate from your own certificate authority needs that CA in the Mattermost server's trust store.

### Zulip

#### 1. A user that owns the bots

A bot can post to every channel its owner is in, and a leaked alert key can post as the bot to every public channel and to anyone directly. So let a user of its own own the bots:

1. Add a user, for example **Berite owner**, the way you add people to your Zulip.
2. Subscribe it to the alerts channel only, for example `berite-alerts`, and to no private channel.
3. Sign in as that user for the next steps. Zulip lets members add bots, unless your organization changed that.

#### 2. Alerts: an incoming webhook bot

1. Open the gear menu → **Personal settings** → **Bots**, and select **Add a new bot**.
2. Pick **Incoming webhook** as the **Bot type**, name it `Berite alerts`, give it a bot email such as `berite-alerts`, and select **Add**.

    <a href="../assets/screens/chat-zulip-incoming-bot-light.webp"><img src="../assets/screens/chat-zulip-incoming-bot-light.webp#only-light" alt="Zulip's Add a new bot dialog: Bot type Incoming webhook, Name Berite alerts, Bot email berite-alerts-bot@zulip.berite.test, and the Add button"></a>
    <a href="../assets/screens/chat-zulip-incoming-bot-dark.webp"><img src="../assets/screens/chat-zulip-incoming-bot-dark.webp#only-dark" alt="Zulip's Add a new bot dialog: Bot type Incoming webhook, Name Berite alerts, Bot email berite-alerts-bot@zulip.berite.test, and the Add button"></a>

3. In the bot's row, select **Manage bot** under **Actions**. Its **API key** is `BERITE_CHAT_ALERT_TOKEN`, and its email, such as `berite-alerts-bot@chat.example.org`, is `BERITE_CHAT_ALERT_BOT`.

An incoming webhook bot can post but can't read anything. Berite posts to the channel you name in `BERITE_CHAT_ALERT_CHANNEL`; the bot doesn't need to be subscribed to it.

#### 3. Commands: an outgoing webhook bot

1. Select **Add a new bot** again. Pick **Outgoing webhook**, name it `Berite` (people will write `@**Berite**`), give it a bot email such as `berite`, set the **Endpoint URL** to `https://berite.example.org/v1/hooks/zulip` with your Berite's public host, keep the **Webhook format** **Zulip**, and select **Add**.

    <a href="../assets/screens/chat-zulip-outgoing-bot-light.webp"><img src="../assets/screens/chat-zulip-outgoing-bot-light.webp#only-light" alt="Zulip's Add a new bot dialog: Bot type Outgoing webhook, Name Berite, Bot email berite-bot@zulip.berite.test, Endpoint URL https://berite.example.org/v1/hooks/zulip, Webhook format Zulip, and the Add button"></a>
    <a href="../assets/screens/chat-zulip-outgoing-bot-dark.webp"><img src="../assets/screens/chat-zulip-outgoing-bot-dark.webp#only-dark" alt="Zulip's Add a new bot dialog: Bot type Outgoing webhook, Name Berite, Bot email berite-bot@zulip.berite.test, Endpoint URL https://berite.example.org/v1/hooks/zulip, Webhook format Zulip, and the Add button"></a>

2. In its row, select **Manage bot** and download the file under **Zuliprc configuration**. Its `token=` line is `BERITE_CHAT_COMMAND_TOKEN`. That is not the bot's API key: Berite never needs that one.
3. Collect the ids, which never change, unlike names:
    - **Channels** commands may come from: in the channel's settings, **General** shows **Channel ID**.
    - **Users** who may start scans: open the user's profile; it shows the **User ID**.

Zulip's endpoint URL needs a host name with a dot, or an IP address: `http://berite-api:8080/…` is refused with `Invalid payload_url`.

#### 4. Let Zulip reach a private address

Zulip sends its outgoing webhooks through its own proxy, which refuses private addresses: a mention gets no answer, and Zulip's log has `denied by rule 'Deny: Private Range'`. Add Berite's address to `allow_addresses` in the `[http_proxy]` section of the Zulip server's `/etc/zulip/zulip.conf`. With docker-zulip, set `CONFIG_http_proxy__allow_addresses` to it; don't set it to an empty value, which stops docker-zulip 13.5's container from starting.

### 5. Only the chat server may reach the hook

!!! danger "Required for Zulip"
    Zulip doesn't sign its requests: whoever has the outgoing bot's token can send Berite any command as any user id, including the ones in `BERITE_CHAT_USERS`. Make your reverse proxy pass `/v1/hooks/zulip` only from your Zulip server's address. For Mattermost the same limit on `/v1/hooks/mattermost` is recommended.

In Caddy, give each chat hook its own matcher with `remote_ip`, next to the [webhooks](../api/webhooks.md#set-it-up) you already publish, and keep the chat hooks out of the general `@hooks` list:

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

### 6. Berite's settings

1. In `.env`, add `chat` to your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,chat`, or `COMPOSE_PROFILES=chat` if there is no such line yet. Don't add a second line: only the last one counts. This starts `git-api-proxy`, the worker's only way to the chat server; `git` and `openproject` start it too.
2. Set the server and what you collected. For Mattermost:

    ```sh
    BERITE_CHAT=mattermost
    BERITE_CHAT_URL=https://chat.example.org
    BERITE_CHAT_ALERT_TOKEN=<the webhook's 26-character key>
    BERITE_CHAT_COMMAND_TOKEN=<the slash command's token>
    BERITE_CHAT_SIGNING_KEY=<AsymmetricSigningPublicKey>
    BERITE_CHAT_CHANNELS=<channel id>,<channel id>
    BERITE_CHAT_USERS=<user id>,<user id>
    ```

    For Zulip:

    ```sh
    BERITE_CHAT=zulip
    BERITE_CHAT_URL=https://chat.example.org
    BERITE_CHAT_ALERT_TOKEN=<the incoming webhook bot's API key>
    BERITE_CHAT_ALERT_BOT=berite-alerts-bot@chat.example.org
    BERITE_CHAT_ALERT_CHANNEL=berite-alerts
    BERITE_CHAT_COMMAND_TOKEN=<the outgoing webhook bot's token>
    BERITE_CHAT_CHANNELS=<channel id>,<channel id>
    BERITE_CHAT_USERS=<user id>,<user id>
    ```

    `BERITE_CHAT_URL` is `https://` with the chat server's host and, if it isn't 443, its port, with no path. Leave out the alert settings for commands only, or the command settings for alerts only. With `BERITE_CHAT_USERS` empty, nobody may start scans, and `status` still works.
3. Add the host name the chat server calls to `BERITE_ALLOWED_HOSTS`, and set `BERITE_PUBLIC_URL` to the address your team opens Berite at, for the links.
4. If the chat server's certificate comes from your own certificate authority, or is self-signed, put that CA's certificate in a PEM file on the server and set its absolute path:

    ```sh
    BERITE_CHAT_CA_FILE=/etc/berite/chat-ca.pem
    ```

5. Run `docker compose up -d` in Berite's folder. The **Network** page's **Chat** panel shows the server, and **On** for alerts and commands.

All the settings are in [Configuration → Chat](../run/configuration.md#chat).

!!! note "Tested with"
    Mattermost Team Edition 12.1.2 and Zulip Server 13.5, each as a local container with a certificate from a private CA, set up as above in their web apps. Berite's api and worker ran as separate processes from this version, with the real `git-api-proxy` in front of the worker. Then again as a whole Compose install with the `chat` profile, set up from this page, with the Caddy rule above in front of the api.

## What each state means

The **Chat** panel on the **Network** page:

| The panel shows | Why | What to do |
|---|---|---|
| "Off. Set BERITE_CHAT and BERITE_CHAT_URL to post alerts to Mattermost or Zulip and take commands from there." | `BERITE_CHAT` is empty. | [Set it up](#set-it-up). |
| Alerts: "The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d." | The api has the chat settings, the worker has no alert key. | Set `BERITE_CHAT_ALERT_TOKEN` (and for Zulip the bot and channel), run `docker compose up -d`. |
| Alerts: "No worker has reported yet, so it isn't known whether BERITE_CHAT_ALERT_TOKEN is set." | The worker hasn't started since chat was turned on. | Check that the worker runs: `docker compose ps`. |
| Last alert: "None yet." | Alerts are on, and no scan has had anything new since. | Wait for a scan with new critical or high findings. |
| Last alert: "Sent for scan N at …" | The last alert went out. | Nothing. |
| Last alert: "Failed for scan N at …" and a reason | The last alert didn't go out. | See [Troubleshooting](#troubleshooting). |
| Commands: "The api has no BERITE_CHAT_COMMAND_TOKEN." | Commands are off. | Set the command settings for your server, run `docker compose up -d`. |
| Commands: "From N channels. Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status." | No user is listed. | Add user ids to `BERITE_CHAT_USERS` if someone should start scans. |

## Limits

- One chat server per install: Mattermost or Zulip, not both.
- At most one alert per scan, with the first 5 findings. A finding whose severity rises on a rescan (medium to high) doesn't alert.
- A chat server down for more than about a minute and a half loses that scan's alert. The panel shows the failure.
- `scan` starts the default branch of a registered repository only. `status` answers for repository scans only.
- The command limits count per api process and start again when it restarts.
- `https://` only for `BERITE_CHAT_URL`, and the chat server must be at the root of its host.

## Rotate a key or token

| What | Where | Then |
|---|---|---|
| Mattermost webhook key | **Integrations** → **Incoming Webhooks**: **Delete** the webhook and add a new one. The key is part of its URL. | New `BERITE_CHAT_ALERT_TOKEN` |
| Mattermost command token | **Integrations** → **Slash Commands**: **Regenerate Token**. | New `BERITE_CHAT_COMMAND_TOKEN` |
| Zulip alert key | **Manage bot** on the incoming webhook bot: generate a new API key. | New `BERITE_CHAT_ALERT_TOKEN` |
| Zulip command token | Deactivate the outgoing webhook bot and add a new one: a new API key keeps the old token. | New `BERITE_CHAT_COMMAND_TOKEN` and the new bot's name in mentions |

Run `docker compose up -d` after each change.

## Turn it off

1. In `.env`, empty `BERITE_CHAT` and every `BERITE_CHAT_*` setting, and take `chat` out of `COMPOSE_PROFILES`.
2. Run `docker compose up -d`. The panel says "Off", and `/v1/hooks/mattermost` and `/v1/hooks/zulip` answer `404`.
3. If neither `git` nor `openproject` is in `COMPOSE_PROFILES` either, run `docker compose stop git-api-proxy`: `up -d` leaves running a service whose profile you turned off.
4. In the chat server, delete the webhook and the slash command, or deactivate the two bots.

## Troubleshooting

A failed alert shows on the panel as "Failed for scan N at …", the reason, and the chat server's own words when it sent some. Berite hides its key in them. With the API, the reason is `alerts.last.error` in `GET /v1/chat` ([API](../api/meta.md#chat)).

| The panel says | `error` | Why | What to do |
|---|---|---|---|
| "The chat server didn't accept the alert: the key or the bot is wrong, or the webhook is locked to another channel." | `chat_auth` | The chat server answered 401 or 403. Zulip adds "Invalid API key". | Copy the key again ([Mattermost](#2-alerts-an-incoming-webhook), [Zulip](#2-alerts-an-incoming-webhook-bot)), and for Zulip the bot's email. Run `docker compose up -d`. |
| "The chat server refused the alert: the webhook was deleted, or the stream doesn't exist." | `chat_rejected` | 400 or 404. Mattermost adds "Failed to handle the payload … for incoming webhook [redacted]", Zulip "Channel '…' does not exist". | Make a new webhook, or fix `BERITE_CHAT_ALERT_CHANNEL`: the channel's name, exactly. |
| "The chat server's certificate isn't trusted." with "the chat server's certificate isn't trusted: set BERITE_CHAT_CA_FILE" | `chat_cert` | The certificate is from a CA the worker doesn't trust. | Set `BERITE_CHAT_CA_FILE` to that CA's certificate, run `docker compose up -d`. |
| "Berite can't reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES." | `chat_unreachable` | The host name doesn't resolve, nothing answers, or `git-api-proxy` isn't running. The message names the cause. | Check `BERITE_CHAT_URL`, and that `COMPOSE_PROFILES` has `chat` (or `git` or `openproject`). |
| "The chat server answered with an error. The next alert tries again." | `chat_error` | A 5xx, or an answer Berite didn't expect. | Read the chat server's log. |

A command answers with a reason instead of a result:

| Reply | Why | What to do |
|---|---|---|
| "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS." | The channel isn't listed. | Add its id, or use a listed channel. |
| "Only the users in BERITE_CHAT_USERS may start scans." | You aren't listed. | Ask your administrator to add your user id. |
| "Berite answers direct messages only from the users in BERITE_CHAT_USERS." | Zulip: a direct message from someone not listed. | Ask in a listed channel. |
| "One scan a minute: try again in N s." | You started a scan less than a minute ago. | Wait. |
| "Slow down: at most 10 commands a minute." | You sent 10 commands in the last minute. | Wait a minute. |
| "Slow down: Berite takes at most 60 chat commands a minute in total." | The whole chat server sent 60 in the last minute. | Wait a minute. If it happens without that many people asking, someone may be using a leaked command token: rotate it and check the [address limit](#5-only-the-chat-server-may-reach-the-hook). |
| "No registered repository matches …" | No repository has that id or path. | Check **Repositories**, or [register it](repositories/index.md). |
| "More than one registered repository has that path: use the id, one of 3, 9." | Two hosts have the same path. | Use the id. |
| "`<repo>` already has 5 queued scans: try again later." | Five scans of it are waiting. | Wait for them. |
| "Scan N isn't a repository scan." / "No such scan." | `status` answers for repository scans only. | Open the scan in Berite. |

Nothing comes back at all:

| What you see | Why | What to do |
|---|---|---|
| Mattermost: "Command with a trigger of 'berite' failed", and its log has `address forbidden, you may need to set AllowedUntrustedInternalConnections` | Berite's address is private. | [Allow it](#4-let-mattermost-reach-a-private-address). |
| Zulip: no answer, and its log has `denied by rule 'Deny: Private Range'` | Berite's address is private. | [Allow it](#4-let-zulip-reach-a-private-address). |
| The hook answers `401 {"error":"bad token"}` | The token in `BERITE_CHAT_COMMAND_TOKEN` isn't the chat server's. | Copy it again; for Zulip, the `token=` line, not the API key. |
| The hook answers `401 {"error":"bad trigger"}`, and the api's log has `chat command refused: trigger_id isn't Mattermost's signature for this user and channel, or is over a minute old` | `BERITE_CHAT_SIGNING_KEY` isn't this Mattermost's, or the clocks of the two servers differ by more than a minute. | Read the key again with the `curl` command in [step 3](#3-commands-a-slash-command), and sync the clocks. |
| The hook answers `421` | The host name the chat server calls isn't in `BERITE_ALLOWED_HOSTS`. | Add it. |
| The hook answers `404` | Chat or its commands are off, or `BERITE_CHAT` names the other server. | Set the command settings. |

If the worker or the api doesn't start after you set these, the message names the setting: see [Troubleshooting → The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).
