---
revision_date: 2026-12-24
---

# Mattermost

Berite posts alerts to one channel of your Mattermost, and answers `/berite` in the channels you list. [Chat alerts and commands](index.md) says what alerts and commands show, and what is sent. It works with the free Team Edition.

!!! note "Tested with"
    Mattermost Team Edition 12.1.2, as a local container with a certificate from a private CA, set up as below in its web app. Berite's api and worker ran as separate processes from this version, with the real `git-api-proxy` in front of the worker. Then again as a whole Compose install with the `chat` profile, set up from these pages, with the [Caddy rule](index.md#only-the-chat-server-may-reach-the-hook) in front of the api.

## 1. A user for Berite

An alert appears as written by the user who made the webhook. Give Berite a user of its own, not a system admin:

1. Add a user named `berite` the way you add people to your Mattermost.
2. Team Edition lets only team admins and system admins add integrations. In the team's menu (the team name at the top left), select **Manage members**, find `berite`, and change **Member** to **Make Team Admin**.
3. Add `berite` to the channel the alerts go to, for example **Berite alerts**.

## 2. Alerts: an incoming webhook

1. Sign in as `berite`. In the product menu (the grid at the top left), select **Integrations** → **Incoming Webhooks** → **Add Incoming Webhook**.
2. Fill in a **Title**, pick the **Channel**, and tick **Lock to this channel**. Select **Save**.

    <a href="../../assets/screens/chat-mattermost-webhook-light.webp"><img src="../../assets/screens/chat-mattermost-webhook-light.webp#only-light" alt="Mattermost's Incoming Webhooks Add form: Title Berite alerts, Description New critical and high findings, Channel Berite alerts, Lock to this channel ticked, and the Save button"></a>
    <a href="../../assets/screens/chat-mattermost-webhook-dark.webp"><img src="../../assets/screens/chat-mattermost-webhook-dark.webp#only-dark" alt="Mattermost's Incoming Webhooks Add form: Title Berite alerts, Description New critical and high findings, Channel Berite alerts, Lock to this channel ticked, and the Save button"></a>

3. Mattermost shows the webhook's URL, `https://chat.example.org/hooks/<key>`. The 26 letters and digits at the end are `BERITE_CHAT_ALERT_TOKEN`.

Locked, the webhook can post only into that channel. Whoever has its URL can post there, so keep it secret like a password.

## 3. Commands: a slash command

1. Still as `berite`, select **Integrations** → **Slash Commands** → **Add Slash Command**.
2. Fill in:
    - **Title:** `Berite`
    - **Command Trigger Word:** `berite`
    - **Request URL:** `https://berite.example.org/v1/hooks/mattermost`, with your Berite's public host
    - **Request Method:** POST
    - **Autocomplete** (optional): tick it, with the hint `help | status <scan id or repo> | scan <repo>`

    <a href="../../assets/screens/chat-mattermost-command-light.webp"><img src="../../assets/screens/chat-mattermost-command-light.webp#only-light" alt="Mattermost's Slash Commands Add form: Title Berite, Command Trigger Word berite, Request URL https://berite.example.org/v1/hooks/mattermost, Request Method POST, Autocomplete ticked with the hint help | status scan id or repo | scan repo"></a>
    <a href="../../assets/screens/chat-mattermost-command-dark.webp"><img src="../../assets/screens/chat-mattermost-command-dark.webp#only-dark" alt="Mattermost's Slash Commands Add form: Title Berite, Command Trigger Word berite, Request URL https://berite.example.org/v1/hooks/mattermost, Request Method POST, Autocomplete ticked with the hint help | status scan id or repo | scan repo"></a>

3. Select **Save**. The **Token** Mattermost shows is `BERITE_CHAT_COMMAND_TOKEN`.
4. Get Mattermost's public signing key, `BERITE_CHAT_SIGNING_KEY`. Mattermost signs who sent each command with it, so a leaked command token alone can't act as one of your users:

    ```sh
    curl -s 'https://chat.example.org/api/v4/config/client?format=old' | jq -r .AsymmetricSigningPublicKey
    ```

    It prints one line of about 124 characters. It is a public key: anyone may read it.
5. Collect the ids, which never change, unlike names:
    - **Channels** commands may come from: open the channel, select the **i** at the top right, and copy the **ID:** at the bottom.
    - **Users** who may start scans: in **System Console** → **User Management** → **Users**, open the user and copy the **User ID**.

The signature proves who ran the command, in which channel and when, but not that it was this command: someone who has the command token and controls any other integration on your server could send their own text with a valid signature. So keep the token secret, and [limit the hook to your Mattermost's address](index.md#only-the-chat-server-may-reach-the-hook) too.

## 4. Let Mattermost reach a private address

Mattermost refuses to call private addresses. If your Berite's host name resolves to one, a command fails and Mattermost's log says `address forbidden, you may need to set AllowedUntrustedInternalConnections`. In **System Console** → **Environment** → **Developer**, add Berite's host name to **Allow untrusted internal connections to:** and save. If that field is read-only, it is set by an environment variable (`MM_SERVICESETTINGS_ALLOWEDUNTRUSTEDINTERNALCONNECTIONS`): add the name there instead.

Mattermost must also trust the certificate of Berite's address. A certificate from your own certificate authority needs that CA in the Mattermost server's trust store.

## 5. Only your Mattermost may reach the hook

Make your reverse proxy pass `/v1/hooks/mattermost` only from your Mattermost server's address. This is recommended: [Only the chat server may reach the hook](index.md#only-the-chat-server-may-reach-the-hook) has a Caddy example.

## 6. Berite's settings

In `.env`:

```sh
BERITE_CHAT=mattermost
BERITE_CHAT_URL=https://chat.example.org
BERITE_CHAT_ALERT_TOKEN=<the webhook's 26-character key>
BERITE_CHAT_COMMAND_TOKEN=<the slash command's token>
BERITE_CHAT_SIGNING_KEY=<AsymmetricSigningPublicKey>
BERITE_CHAT_CHANNELS=<channel id>,<channel id>
BERITE_CHAT_USERS=<user id>,<user id>
```

Then turn on the `chat` profile, set the public URL and, for a private certificate, your CA, and start: [Berite's settings](index.md#berites-settings) has those steps. All the settings are in [Configuration → Chat](../../run/configuration.md#chat).

## A command and its reply

Type `/berite` and a [command](index.md#commands) in a listed channel, for example `/berite status 1`. Only you see the reply:

<a href="../../assets/screens/chat-mattermost-reply-light.webp"><img src="../../assets/screens/chat-mattermost-reply-light.webp#only-light" alt="Below the alert, a reply only alice can see: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 10:42 UTC, and Open scan 1 in Berite"></a>
<a href="../../assets/screens/chat-mattermost-reply-dark.webp"><img src="../../assets/screens/chat-mattermost-reply-dark.webp#only-dark" alt="Below the alert, a reply only alice can see: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 10:42 UTC, and Open scan 1 in Berite"></a>

## Rotate a key or token

| What | Where | Then |
|---|---|---|
| Mattermost webhook key | **Integrations** → **Incoming Webhooks**: **Delete** the webhook and add a new one. The key is part of its URL. | New `BERITE_CHAT_ALERT_TOKEN` |
| Mattermost command token | **Integrations** → **Slash Commands**: **Regenerate Token**. | New `BERITE_CHAT_COMMAND_TOKEN` |

Run `docker compose up -d` after each change.

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| "Command with a trigger of 'berite' failed", and Mattermost's log has `address forbidden, you may need to set AllowedUntrustedInternalConnections` | Berite's address is private. | [Allow it](#4-let-mattermost-reach-a-private-address). |
| The hook answers `401 {"error":"bad trigger"}`, and the api's log has `chat command refused: trigger_id isn't Mattermost's signature for this user and channel, or is over a minute old` | `BERITE_CHAT_SIGNING_KEY` isn't this Mattermost's, or the clocks of the two servers differ by more than a minute. | Read the key again with the `curl` command in [step 3](#3-commands-a-slash-command), and sync the clocks. |

Everything else, such as a failed alert or a refused command: [Troubleshooting](index.md#troubleshooting).
