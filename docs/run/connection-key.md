---
revision_date: 2027-01-02
---

# The key for saved logins

Admins can [save the logins of Git servers in the browser](../use/repositories/index.md#connect-a-git-server). Berite locks each login in the database with one key, `BERITE_CONNECTION_KEY`. Only the `worker` has this key, so nobody can read a login back: not in the app, not through the API and not in a copy of the database.

!!! danger "Keep a copy of the key, but never beside a copy of the database"
    - **Without the key,** nobody can open the saved logins, not even with a backup of the database. You have to type in each one again.
    - **With both,** anybody can read every saved login.

    So keep the two [in two places](backups.md#the-key-in-another-place).

Without a key, Berite works as before: you set Git logins [in `.env`](../use/repositories/index.md#without-the-browser).

## Make it

=== "Docker Compose"

    1. Make a key:

        ```sh
        openssl rand -hex 32
        ```

    2. Put it into this line of `.env`. Add the line if it isn't there yet:

        ```sh
        BERITE_CONNECTION_KEY=<the key>
        ```

    3. Restart Berite:

        ```sh
        docker compose up -d
        ```

    4. Keep a copy of the key in a password manager.

=== "Helm"

    1. Add a key to the `.env` file your Secret `berite-env` is made from:

        ```sh
        echo "BERITE_CONNECTION_KEY=$(openssl rand -hex 32)" >> .env
        ```

    2. Replace the Secret and restart the worker:

        ```sh
        kubectl -n berite create secret generic berite-env --from-env-file=.env --dry-run=client -o yaml | kubectl replace -f -
        kubectl -n berite rollout restart deployment/berite-worker
        ```

    3. Keep a copy of the key in a password manager.

Use a value you use nowhere else. If it is the same as `BERITE_API_TOKEN`, `BERITE_METRICS_TOKEN`, a webhook secret or `BERITE_CHAT_COMMAND_TOKEN`, Berite refuses to save a login.

Are there Git logins in your `.env`? The worker saves them at its first start with a key: see [Upgrade to saved logins](upgrading.md#upgrade-to-saved-logins).

## Change it

1. Make a new key and write it in front of the old one, with a comma between them:

    ```sh
    BERITE_CONNECTION_KEY=<new key>,<old key>
    ```

2. Restart as in [Make it](#make-it). The worker locks every login again with the new key.
3. Open **Integrations**. While a login still needs the old key, a line at the top says so. When there is no such line, take the comma and the old key out and restart again.
4. Replace your copy of the key.

Old backups of the database still need the old key. Keep it as long as you keep them.

## If it is wrong or missing

The worker stops before it changes anything, and no scan runs. The app still opens. The worker's log says which key it needs. A key's name isn't secret:

```
BERITE_CONNECTION_KEY is the key named 7afe015d78ae, but 1 saved connection(s) need the key named 2ee0a2a01cdd: set it to <new key>,<old key>. …
```

```
BERITE_CONNECTION_KEY is missing, but 1 saved connection(s) need the key named 2ee0a2a01cdd: set it again. …
```

Put the right key back and restart. All logins are still there.

## If it is lost

**This deletes the logins that only the lost key opens.** First look for a copy of the key. Repositories, scans and findings stay.

=== "Docker Compose"

    1. Make a new key, put it into `.env` in place of the old one, and run `docker compose up -d`. The worker stops, and its log names the new key:

        ```sh
        docker compose logs worker
        ```

    2. Run the command from that message, with the name it gives:

        ```sh
        docker compose run --rm worker worker --new-key 7afe015d78ae
        ```

        ```
        Deleted: 1 login(s) that only the lost key opens. Type each in again in the app, under Integrations.
        ```

    3. Start the worker again with `docker compose up -d`.

=== "Helm"

    1. Make a new key, put it into `.env` in place of the old one, and replace the Secret as in [Make it](#make-it). The worker stops, and its log names the new key:

        ```sh
        kubectl -n berite logs deployment/berite-worker --previous
        ```

    2. Put that name into your values file, then [upgrade](helm/settings.md#change-a-value):

        ```yaml
        worker:
          newKey: 7afe015d78ae
        ```

    3. When the worker runs, take `newKey` out again and upgrade once more.

Then type the logins in again: under **Integrations**, each of these servers now says **Needs attention, its login is gone**. Select **Change the login**.

With another name, the command deletes nothing, so a typing mistake can't cost you your logins:

```
Nothing deleted: BERITE_CONNECTION_KEY is the key named 7afe015d78ae, and another name was given.
```

Give it the key's name from the log, never the key itself.

!!! warning "Not verified yet"
    We ran every step for Docker Compose on a test install. Changing the key and `worker.newKey` haven't run on a cluster: there we checked only what the chart makes of that value.

## If somebody has it

A new key doesn't help against somebody who also has an old copy of the database: the old key still opens that copy. So change the logins themselves.

1. Make a new token on each Git server, delete the old one there, and save the new one under **Integrations**.
2. [Change the key](#change-it).
3. If that person could read `.env` or a backup, go through [After a break-in](security.md#after-a-break-in).
