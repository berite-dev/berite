---
revision_date: 2026-12-24
---

# Matrix

Berite posts alerts to one room of your Matrix homeserver, and answers `!berite` in the rooms you list. [Chat alerts and commands](index.md) says what alerts and commands show, and what is sent.

Berite uses one bot account, like any Matrix client: it posts alerts and replies as that account, and reads the rooms you list with its access token. It works with a homeserver that has the Client-Server API v1.7 or later; the commands below are for Synapse. Berite doesn't do end-to-end encryption, so it works only in unencrypted rooms.

!!! note "Tested with"
    Synapse 1.167.1 with federation off and a certificate from a private CA, and Element Web 1.12.38, set up as below: the commands on this page, the room made in Element. Berite's api and worker ran as separate processes from this version, with the real `git-api-proxy` in front of the worker. Then again as a whole Compose install with the `chat` profile, set up from this page.

## 1. A bot account

Give Berite a user of its own on the homeserver your people use, not a server admin. On Synapse, run this where `homeserver.yaml` is, for example in the Synapse container (`/data/homeserver.yaml` in its image):

```sh
register_new_matrix_user -c /data/homeserver.yaml -u berite --no-admin http://localhost:8008
```

It asks for a password and prints `Success!`. Keep the password for the next step. If your homeserver lets people sign up, you can make the account in Element instead.

## 2. The bot's access token

1. In bash, with `curl` and `jq`, log in as the bot. Name the session `berite-worker`, so you can tell it apart later:

    ```sh
    read -rs PW   # the bot's password: nothing shows as you type
    jq -n --arg pw "$PW" '{type:"m.login.password",identifier:{type:"m.id.user",user:"berite"},password:$pw,initial_device_display_name:"berite-worker"}' \
      | curl -s -X POST -d @- https://matrix.example.org/_matrix/client/v3/login | jq -r .access_token
    ```

    It prints the access token, about 40 characters starting with `syt_` on Synapse: that is `BERITE_CHAT_ALERT_TOKEN`. On Matrix it sends the alerts and reads the commands. Keep it as secret as a password. Run `read -rs TOKEN` and paste it, for the commands below.

2. `register_new_matrix_user` left a session of its own. List the bot's sessions:

    ```sh
    curl -s -H "Authorization: Bearer $TOKEN" https://matrix.example.org/_matrix/client/v3/devices | jq -c '.devices[] | {device_id, display_name}'
    ```

    ```
    {"device_id":"ULSXLXNDYW","display_name":"berite-worker"}
    {"device_id":"YFAVQORZCK","display_name":null}
    ```

    Remove every one but `berite-worker`, here `YFAVQORZCK`. It answers `{}`:

    ```sh
    jq -n --arg pw "$PW" '{devices:["YFAVQORZCK"],auth:{type:"m.login.password",identifier:{type:"m.id.user",user:"berite"},password:$pw}}' \
      | curl -s -X POST -H "Authorization: Bearer $TOKEN" -d @- https://matrix.example.org/_matrix/client/v3/delete_devices
    unset PW
    ```

3. Optional: give the bot the name people see on its messages. It answers `{}`:

    ```sh
    curl -s -X PUT -H "Authorization: Bearer $TOKEN" -d '{"displayname":"Berite"}' https://matrix.example.org/_matrix/client/v3/profile/@berite:example.org/displayname
    ```

On a default Synapse the token doesn't expire. Whoever has it can post as Berite in the rooms the bot is in and in public rooms, read the rooms it is in, and join public rooms. It can't change the password or remove sessions without the password. Keep Synapse's `login_via_existing_session` off, its default: with it on, the token can make more sessions for the bot.

## 3. Federation and URL previews

Keep the homeserver's federation off, or block it for Berite's room. In a federated room, the homeserver copies every message, alert titles and file paths included, to every other server with a member in the room, and Berite can't take them back. Another server's admin can also post as any user of that server.

- **Federation off:** in Synapse's `homeserver.yaml`, no listener with `federation` in its `resources`, and `federation_domain_whitelist: []` (an empty list means no other server).
- **Or, on a homeserver that federates:** create the room with federation blocked (`m.federate: false`), as in [step 4](#4-a-room-without-encryption).

Either way, keep users of other servers out of the rooms you list: Berite ignores their commands, but the homeserver still copies the room's messages to their servers. Berite takes commands only from users on the bot's own server: see `BERITE_CHAT_USERS` in [step 5](#5-berites-settings).

Keep `url_preview_enabled: false` in `homeserver.yaml`, Synapse's default. Berite's own messages never make the homeserver fetch a scanned link, but with previews on it fetches the links people type in the room so that Element can show a preview. Check it with the bot's token:

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://matrix.example.org/_matrix/client/v3/capabilities | jq -c '.capabilities["m.preview_url"]'
```

```
{"enabled":false}
```

## 4. A room without encryption

One room can take the alerts and the commands, as here, or use one room for each.

1. In Element, select **+** next to **Home**, then **New room**. Give it a name, for example `Berite`.
2. Turn **Enable end-to-end encryption** off. Element turns it on for every private room, and it can't be turned off later. In an encrypted room, Berite sends nothing and reads nothing.
3. If your homeserver federates, select **Show advanced** and turn on **Block anyone not part of example.org from ever joining this room**.

    <a href="../../assets/screens/chat-matrix-room-light.webp"><img src="../../assets/screens/chat-matrix-room-light.webp#only-light" alt="Element's Create a private room dialog: Name Berite, Topic Alerts and commands from Berite, Invite only, Enable end-to-end encryption turned off, advanced options shown with Block anyone not part of example.org from ever joining this room turned on, and the Create room button"></a>
    <a href="../../assets/screens/chat-matrix-room-dark.webp"><img src="../../assets/screens/chat-matrix-room-dark.webp#only-dark" alt="Element's Create a private room dialog: Name Berite, Topic Alerts and commands from Berite, Invite only, Enable end-to-end encryption turned off, advanced options shown with Block anyone not part of example.org from ever joining this room turned on, and the Create room button"></a>

4. Select **Create room**. Element shows "End-to-end encryption isn't enabled" at the top of the room: that's what Berite needs.
5. Select **Invite to this room** and invite the bot, `@berite:example.org`. Element may ask a second time ("Invite new contacts to this chat?"): select **Invite** again, or the bot isn't invited. The worker joins the room itself when it starts.
6. Open **Room info** (the **i** at the top right) → **Settings** → **Advanced**, and copy the **Internal room ID**, which starts with `!`. "This room is not accessible by remote Matrix servers" there means federation is blocked for it.

    <a href="../../assets/screens/chat-matrix-room-id-light.webp"><img src="../../assets/screens/chat-matrix-room-id-light.webp#only-light" alt="Element's Room Settings for Berite, Advanced tab: Internal room ID !D7I4ZGDd6rHGdVBqQnRTkfbF4PMvK9WqOhJ2ykWYHEs with a copy button, This room is not accessible by remote Matrix servers, Room version 12"></a>
    <a href="../../assets/screens/chat-matrix-room-id-dark.webp"><img src="../../assets/screens/chat-matrix-room-id-dark.webp#only-dark" alt="Element's Room Settings for Berite, Advanced tab: Internal room ID !D7I4ZGDd6rHGdVBqQnRTkfbF4PMvK9WqOhJ2ykWYHEs with a copy button, This room is not accessible by remote Matrix servers, Room version 12"></a>

7. Collect the **users** who may start scans: their full user ids, such as `@alice:example.org`, in lower case. Each one must be on the bot's own server: Berite trusts who sent a command only because its own homeserver says so.

## 5. Berite's settings

In `.env`, with the room ids from [step 4](#4-a-room-without-encryption):

```sh
BERITE_CHAT=matrix
BERITE_CHAT_URL=https://matrix.example.org
BERITE_CHAT_ALERT_TOKEN=<the bot's access token>
BERITE_CHAT_ALERT_CHANNEL=<room id>
BERITE_CHAT_CHANNELS=<room id>,<room id>
BERITE_CHAT_USERS=@alice:example.org,@bob:example.org
```

`BERITE_CHAT_URL` is the address Element and other clients connect to, not the server name after the `:` in user ids. Leave out `BERITE_CHAT_ALERT_CHANNEL` for commands only, or `BERITE_CHAT_CHANNELS` for alerts only.

Then turn on the `chat` profile, set the public URL and, for a private certificate, your CA, and start: [Berite's settings](index.md#berites-settings) has those steps. All the settings are in [Configuration → Chat](../../run/configuration.md#chat).

On the **Network** page, commands read **Listening** once the worker's first request to the homeserver has answered, within about 30 seconds:

<a href="../../assets/screens/chat-matrix-panel-light.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/chat-matrix-panel-mobile-light.webp 1.5x"><img src="../../assets/screens/chat-matrix-panel-light.webp#only-light" alt="The Chat panel of the Network page: Server Matrix at matrix.example.org:8443 with a Set up Matrix link, Alerts On, Last alert Sent for scan 1, Commands Listening from 1 room, 1 user may start scans, anyone there may ask for a status, Last sync at 2026-12-19 17:20"></picture></a>
<a href="../../assets/screens/chat-matrix-panel-dark.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/chat-matrix-panel-mobile-dark.webp 1.5x"><img src="../../assets/screens/chat-matrix-panel-dark.webp#only-dark" alt="The Chat panel of the Network page: Server Matrix at matrix.example.org:8443 with a Set up Matrix link, Alerts On, Last alert Sent for scan 1, Commands Listening from 1 room, 1 user may start scans, anyone there may ask for a status, Last sync at 2026-12-19 17:20"></picture></a>

## On Matrix

An alert comes from the bot, in the room you set:

<a href="../../assets/screens/chat-matrix-alert-light.webp"><img src="../../assets/screens/chat-matrix-alert-light.webp#only-light" alt="Element, the Berite room: a notice from the bot Berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>
<a href="../../assets/screens/chat-matrix-alert-dark.webp"><img src="../../assets/screens/chat-matrix-alert-dark.webp#only-dark" alt="Element, the Berite room: a notice from the bot Berite, [Berite scan 1] 6 new critical or high findings in https://git.example.org/acme/payments-api at main, a table of 2 critical and 3 high findings with their file and line, and 1 more, and the link Open scan 1 in Berite"></a>

Every alert and reply is a silent notice: it pings nobody and sends no push or notification, even when it names someone. People see it when they open the room.

For a [command](index.md#commands), type `!berite` in a listed room, for example `!berite status 1`, in upper or lower case. The bot answers in the room as a reply to your message, so everyone in the room sees the question and the answer. Element shows your own message, links included, as a quote above the answer: that text is yours, not Berite's. Berite reads only the rooms you list: it doesn't answer anywhere else, not even in a direct message.

<a href="../../assets/screens/chat-matrix-reply-light.webp"><img src="../../assets/screens/chat-matrix-reply-light.webp#only-light" alt="Element, the Berite room: Alice types !berite status 1, and the bot Berite replies, quoting her: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 14:18 UTC, and Open scan 1 in Berite"></a>
<a href="../../assets/screens/chat-matrix-reply-dark.webp"><img src="../../assets/screens/chat-matrix-reply-dark.webp#only-dark" alt="Element, the Berite room: Alice types !berite status 1, and the bot Berite replies, quoting her: Scan 1 of https://git.example.org/acme/payments-api at main: done. Open: critical 2, high 4, medium 0, low 1, info 0. New: the same. Started and finished 2026-12-19 14:18 UTC, and Open scan 1 in Berite"></a>

## What each state means

Besides the [states every server has](index.md#what-each-state-means), the **Chat** panel on the **Network** page shows:

| The panel shows | Why | What to do |
|---|---|---|
| Alerts: "The worker has no BERITE_CHAT_ALERT_CHANNEL, the alert room's id. Set it, then run docker compose up -d." | The worker has the token but no alert room. | For alerts, set the room's id; for commands only, nothing. |
| Commands: "Listening From N rooms. … Last sync at …" | The worker's last request to the homeserver answered less than 2 minutes ago. | Nothing. The panel doesn't refresh itself: reload the page. |
| Commands: "Not listening", then "No sync has answered yet: is the worker running?" or "No sync since …: is the worker running?" | The worker hasn't started, has stopped, or hasn't heard from the homeserver for 2 minutes. | Check that the worker runs: `docker compose ps`, and read its log for `matrix sync failed`. |
| Commands: "Not listening" and a reason | The homeserver refused the worker, or can't be reached. | See [Troubleshooting](#troubleshooting): the reasons are the same as for alerts. |
| Commands: "A listed room is encrypted: Berite can't read it. Use an unencrypted room." | A room in `BERITE_CHAT_CHANNELS` has encryption on. Berite still reads the other rooms. | [Make a room without encryption](#4-a-room-without-encryption) and list its id instead. |
| Commands: "Berite isn't in a listed room: invite the bot." | Nobody invited the bot to a listed room, or it was removed. | Invite it. Berite tries to join again every 5 minutes. |
| Commands: "BERITE_CHAT_CHANNELS lists no room." or "The worker has no BERITE_CHAT_ALERT_TOKEN, which also reads commands on Matrix." | Commands are off. | Set the room ids or the token, run `docker compose up -d`. |

## Limits

Besides the [limits every server has](index.md#limits):

- Only unencrypted rooms, and no direct messages.
- A command Berite reads more than 60 seconds after it was typed is skipped, so commands typed while the worker was down don't run when it comes back. Type them again.
- One worker reads the commands, as Compose and the Helm chart run it. Two workers would both answer.
- An alert retried after you [rotate the token](#rotate-the-token) may post twice.

## Rotate the token

Log in again as in [step 2](#2-the-bots-access-token) for a new token, set it as `BERITE_CHAT_ALERT_TOKEN` and run `docker compose up -d`. The old token keeps working until you log it out; it answers `{}`:

```sh
curl -s -X POST -H "Authorization: Bearer $OLD_TOKEN" https://matrix.example.org/_matrix/client/v3/logout
```

After that, the homeserver answers the old token with `M_UNKNOWN_TOKEN`, and the new one keeps working.

If the Matrix token leaked, end every session of the bot first, then log in again as in [step 2](#2-the-bots-access-token). A leaked token may have made sessions of its own, and `/logout` ends only one:

```sh
curl -s -X POST -H "Authorization: Bearer $OLD_TOKEN" https://matrix.example.org/_matrix/client/v3/logout/all
```

A leaked token can also have set the bot to ignore people, whose commands then get no answer. With the new token, clear that list:

```sh
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -d '{"ignored_users":{}}' \
  "https://matrix.example.org/_matrix/client/v3/user/@berite:example.org/account_data/m.ignored_user_list"
```

## Troubleshooting

A failed alert shows on the panel as described in [Troubleshooting](index.md#troubleshooting), which also has the reasons for an untrusted certificate and a server that can't be reached. The same reasons also stop the worker reading commands: the panel's **Commands** line says "Not listening" with the reason and the homeserver's words, and `sync.error` in `GET /v1/chat` has the `error`. The worker tries again after 5 seconds, doubling up to 5 minutes; after `chat_auth` or `chat_rejected`, in 5 minutes. Some reasons read differently on Matrix, and two are its own:

| The panel says | `error` | Why | What to do |
|---|---|---|---|
| "The homeserver didn't accept the bot's access token: it is wrong or was logged out." with "M_UNKNOWN_TOKEN: … access token passed." | `chat_auth` | 401: the token isn't the bot's, or was logged out. | Get a new token ([step 2](#2-the-bots-access-token)), set it, run `docker compose up -d`. |
| "The homeserver refused the request: check the room ids, and that every listed user is on the bot's server." | `chat_rejected` | 400 or 404: a room id that doesn't exist. Or, for commands, a user in `BERITE_CHAT_USERS` on another server: "BERITE_CHAT_USERS: @eve:other.example isn't on the bot's server example.org: Berite takes commands from that server's users only, whose sender it can trust". | Copy the room id again ([step 4](#4-a-room-without-encryption)), or remove that user. Run `docker compose up -d`. |
| "The alert room is encrypted: Berite sends nothing there. Use an unencrypted room." | `chat_encrypted` | The room in `BERITE_CHAT_ALERT_CHANNEL` has encryption on. Encryption can't be turned off again. | [Make a room without encryption](#4-a-room-without-encryption) and set its id. |
| "Berite isn't in the alert room and can't join it: invite the bot." with, for example, "M_FORBIDDEN: You are not invited to this room." | `chat_not_joined` | 403: nobody invited the bot, or it was removed. | Invite it. The next alert joins. |
| Commands: "The homeserver answered with an error; Berite keeps trying." | `chat_error` | A 5xx, or more messages than the homeserver allows the bot. Or a sync Berite refuses: "a /sync event list or room map over 100 items" or "the homeserver's sync position is over 1 KiB", when the homeserver ignores Berite's sync filter. | Read the homeserver's log. |

No answer to a command:

| What you see | Why | What to do |
|---|---|---|
| No answer in a room | Berite reads only the rooms in `BERITE_CHAT_CHANNELS`, and only messages that start with `!berite`. | Use a listed room, or add its id. |
| No answer, and the worker's log has `matrix command skipped: older than 60 s, typed while Berite wasn't listening` | The worker read the command more than a minute after it was typed: it was stopped or couldn't reach the homeserver. | Type it again. |
| The bot answers "This room is encrypted, so Berite can't read commands here. Use an unencrypted room." | The room has encryption on. Berite says so once a room each time the worker starts, and the worker's log has `matrix: a listed room is encrypted, Berite reads nothing there`. | [Make a room without encryption](#4-a-room-without-encryption) and list its id instead. |

In an encrypted room, Element marks Berite's answer with a red **!**, because it isn't encrypted:

<a href="../../assets/screens/chat-matrix-encrypted-light.webp"><img src="../../assets/screens/chat-matrix-encrypted-light.webp#only-light" alt="Element, an encrypted room: the bot Berite says This room is encrypted, so Berite can't read commands here. Use an unencrypted room, with a red exclamation mark before it"></a>
<a href="../../assets/screens/chat-matrix-encrypted-dark.webp"><img src="../../assets/screens/chat-matrix-encrypted-dark.webp#only-dark" alt="Element, an encrypted room: the bot Berite says This room is encrypted, so Berite can't read commands here. Use an unencrypted room, with a red exclamation mark before it"></a>

Everything else, such as a failed alert or a refused command: [Troubleshooting](index.md#troubleshooting).
