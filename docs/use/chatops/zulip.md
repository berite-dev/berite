---
revision_date: 2026-12-24
---

# Zulip

Berite posts alerts to one channel of your Zulip, and answers when someone mentions its bot in the channels you list. [Chat alerts and commands](index.md) says what alerts and commands show, and what is sent. It works with the free Zulip Server.

!!! note "Tested with"
    Zulip Server 13.5, as a local container with a certificate from a private CA, set up as below in its web app. Berite's api and worker ran as separate processes from this version, with the real `git-api-proxy` in front of the worker. Then again as a whole Compose install with the `chat` profile, set up from these pages, with the [Caddy rule](index.md#only-the-chat-server-may-reach-the-hook) in front of the api.

## 1. A user that owns the bots

A bot can post to every channel its owner is in, and a leaked alert key can post as the bot to every public channel and to anyone directly. So let a user of its own own the bots:

1. Add a user, for example **Berite owner**, the way you add people to your Zulip.
2. Subscribe it to the alerts channel only, for example `berite-alerts`, and to no private channel.
3. Sign in as that user for the next steps. Zulip lets members add bots, unless your organization changed that.

## 2. Alerts: an incoming webhook bot

1. Open the gear menu → **Personal settings** → **Bots**, and select **Add a new bot**.
2. Pick **Incoming webhook** as the **Bot type**, name it `Berite alerts`, give it a bot email such as `berite-alerts`, and select **Add**.

    <a href="../../assets/screens/chat-zulip-incoming-bot-light.webp"><img src="../../assets/screens/chat-zulip-incoming-bot-light.webp#only-light" alt="Zulip's Add a new bot dialog: Bot type Incoming webhook, Name Berite alerts, Bot email berite-alerts-bot@zulip.berite.test, and the Add button"></a>
    <a href="../../assets/screens/chat-zulip-incoming-bot-dark.webp"><img src="../../assets/screens/chat-zulip-incoming-bot-dark.webp#only-dark" alt="Zulip's Add a new bot dialog: Bot type Incoming webhook, Name Berite alerts, Bot email berite-alerts-bot@zulip.berite.test, and the Add button"></a>

3. In the bot's row, select **Manage bot** under **Actions**. Its **API key** is `BERITE_CHAT_ALERT_TOKEN`, and its email, such as `berite-alerts-bot@chat.example.org`, is `BERITE_CHAT_ALERT_BOT`.

An incoming webhook bot can post but can't read anything. Berite posts to the channel you name in `BERITE_CHAT_ALERT_CHANNEL`; the bot doesn't need to be subscribed to it.

## 3. Commands: an outgoing webhook bot

1. Select **Add a new bot** again. Pick **Outgoing webhook**, name it `Berite` (people will write `@**Berite**`), give it a bot email such as `berite`, set the **Endpoint URL** to `https://berite.example.org/v1/hooks/zulip` with your Berite's public host, keep the **Webhook format** **Zulip**, and select **Add**.

    <a href="../../assets/screens/chat-zulip-outgoing-bot-light.webp"><img src="../../assets/screens/chat-zulip-outgoing-bot-light.webp#only-light" alt="Zulip's Add a new bot dialog: Bot type Outgoing webhook, Name Berite, Bot email berite-bot@zulip.berite.test, Endpoint URL https://berite.example.org/v1/hooks/zulip, Webhook format Zulip, and the Add button"></a>
    <a href="../../assets/screens/chat-zulip-outgoing-bot-dark.webp"><img src="../../assets/screens/chat-zulip-outgoing-bot-dark.webp#only-dark" alt="Zulip's Add a new bot dialog: Bot type Outgoing webhook, Name Berite, Bot email berite-bot@zulip.berite.test, Endpoint URL https://berite.example.org/v1/hooks/zulip, Webhook format Zulip, and the Add button"></a>

2. In its row, select **Manage bot** and download the file under **Zuliprc configuration**. Its `token=` line is `BERITE_CHAT_COMMAND_TOKEN`. That is not the bot's API key: Berite never needs that one.
3. Collect the ids, which never change, unlike names:
    - **Channels** commands may come from: in the channel's settings, **General** shows **Channel ID**.
    - **Users** who may start scans: open the user's profile; it shows the **User ID**.

Zulip's endpoint URL needs a host name with a dot, or an IP address: `http://berite-api:8080/…` is refused with `Invalid payload_url`.

## 4. Let Zulip reach a private address

Zulip sends its outgoing webhooks through its own proxy, which refuses private addresses: a mention gets no answer, and Zulip's log has `denied by rule 'Deny: Private Range'`. Add Berite's address to `allow_addresses` in the `[http_proxy]` section of the Zulip server's `/etc/zulip/zulip.conf`. With docker-zulip, set `CONFIG_http_proxy__allow_addresses` to it; don't set it to an empty value, which stops docker-zulip 13.5's container from starting.

## 5. Only your Zulip may reach the hook

!!! danger "Required"
    Zulip doesn't sign its requests: whoever has the outgoing bot's token can send Berite any command as any user id, including the ones in `BERITE_CHAT_USERS`. Make your reverse proxy pass `/v1/hooks/zulip` only from your Zulip server's address. [Only the chat server may reach the hook](index.md#only-the-chat-server-may-reach-the-hook) has a Caddy example.

## 6. Berite's settings

In `.env`:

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

Then turn on the `chat` profile, set the public URL and, for a private certificate, your CA, and start: [Berite's settings](index.md#berites-settings) has those steps. All the settings are in [Configuration → Chat](../../run/configuration.md#chat).

## A command and its reply

Mention the bot in a listed channel with a [command](index.md#commands), for example `@**Berite** status 1`, or send it a direct message. The bot answers in the same topic, so everyone in the channel sees the question and the answer:

<a href="../../assets/screens/chat-zulip-alert-light.webp"><img src="../../assets/screens/chat-zulip-alert-light.webp#only-light" alt="Zulip's berite-alerts channel, topic Berite alerts: the alert from the Berite alerts bot, then alice asks @Berite help and the Berite bot lists the commands, then alice asks @Berite status 1 and the bot answers with scan 1's state and counts"></a>
<a href="../../assets/screens/chat-zulip-alert-dark.webp"><img src="../../assets/screens/chat-zulip-alert-dark.webp#only-dark" alt="Zulip's berite-alerts channel, topic Berite alerts: the alert from the Berite alerts bot, then alice asks @Berite help and the Berite bot lists the commands, then alice asks @Berite status 1 and the bot answers with scan 1's state and counts"></a>

## Rotate a key or token

| What | Where | Then |
|---|---|---|
| Zulip alert key | **Manage bot** on the incoming webhook bot: generate a new API key. | New `BERITE_CHAT_ALERT_TOKEN` |
| Zulip command token | Deactivate the outgoing webhook bot and add a new one: a new API key keeps the old token. | New `BERITE_CHAT_COMMAND_TOKEN` and the new bot's name in mentions |

Run `docker compose up -d` after each change.

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| No answer, and Zulip's log has `denied by rule 'Deny: Private Range'` | Berite's address is private. | [Allow it](#4-let-zulip-reach-a-private-address). |
| "Berite answers direct messages only from the users in BERITE_CHAT_USERS." | A direct message from someone not listed. | Ask in a listed channel. |

Everything else, such as a failed alert or a refused command: [Troubleshooting](index.md#troubleshooting).
