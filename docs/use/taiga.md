---
revision_date: 2026-12-29
---

# Send to Taiga

Track a finding where your team plans its work: **Send to Taiga** turns one finding into one issue in a [Taiga](https://taiga.io) project you pick. The issue links back to the finding in Berite, and the finding shows a link to the issue.

It is off until your administrator [sets it up](#set-it-up). It works with a self-hosted Taiga; we tested it with Taiga 6.10 (taiga-back 6.10.2, taiga-front 6.10.3). OpenProject and Taiga may both be on.

## Send a finding

1. In **Findings**, select a problem, then a place. The **Taiga** section is below the finding's sources, after **OpenProject**.
2. Pick a **Project**. The list has every project where Berite's Taiga user may add issues. Berite preselects the project the last finding from the same repository or target went to, or the only project there is.
3. Select **Send to Taiga**. The button says **Sending…** while the worker creates the issue; it took 1 to 2 seconds in our tests.

<a href="../assets/screens/taiga-ready-light.webp"><img src="../assets/screens/taiga-ready-light.webp#only-light" alt="The Taiga section of a finding: Creates one issue on taiga.berite.test:8443 with the severity, title, rule, location and a link back. Never code or evidence. Below it the Project list set to Demo app, the Send to Taiga button and a Refresh link"></a>
<a href="../assets/screens/taiga-ready-dark.webp"><img src="../assets/screens/taiga-ready-dark.webp#only-dark" alt="The Taiga section of a finding: Creates one issue on taiga.berite.test:8443 with the severity, title, rule, location and a link back. Never code or evidence. Below it the Project list set to Demo app, the Send to Taiga button and a Refresh link"></a>

<a href="../assets/screens/taiga-sending-light.webp"><img src="../assets/screens/taiga-sending-light.webp#only-light" alt="While the issue is being created: the Project list is greyed out and the button reads Sending…"></a>
<a href="../assets/screens/taiga-sending-dark.webp"><img src="../assets/screens/taiga-sending-dark.webp#only-dark" alt="While the issue is being created: the Project list is greyed out and the button reads Sending…"></a>

Once it's there, the section names the project and links the issue, which opens in a new tab:

<a href="../assets/screens/taiga-sent-light.webp"><img src="../assets/screens/taiga-sent-light.webp#only-light" alt="Sent to Demo app as issue #2 on 19 Dec 2026, a Send again link, and the hint: Only if the issue was deleted: Berite checks first and keeps the link if it's still there"></a>
<a href="../assets/screens/taiga-sent-dark.webp"><img src="../assets/screens/taiga-sent-dark.webp#only-dark" alt="Sent to Demo app as issue #2 on 19 Dec 2026, a Send again link, and the hint: Only if the issue was deleted: Berite checks first and keeps the link if it's still there"></a>

In Taiga, the issue is a **Bug** in that project, created by Berite's user, with a severity and a priority that follow the finding's severity, and the tag `berite-<finding id>`:

<a href="../assets/screens/taiga-issue.webp"><img src="../assets/screens/taiga-issue.webp" alt="The issue in Taiga: #2 [Berite 2] critical: SQL built from user input, the tag berite-2, created by Berite, type Bug, severity Critical, priority High, and a table with Severity critical, Kind sast, Title, Rule demo-checker DEMO001, Location src/users.py:12, CWE-89, Asset /srv/berite/scans/demo and a link Finding 2 in Berite"></a>

With OpenProject on too, the finding shows both sections, one under the other:

<a href="../assets/screens/taiga-both-on-light.webp"><img src="../assets/screens/taiga-both-on-light.webp#only-light" alt="A finding's whole page with OpenProject and Taiga both on: below Source, the OpenProject section with its project list and Send to OpenProject button, then the Taiga section: Sent to Demo app as issue #2, then AI assist"></a>
<a href="../assets/screens/taiga-both-on-dark.webp"><img src="../assets/screens/taiga-both-on-dark.webp#only-dark" alt="A finding's whole page with OpenProject and Taiga both on: below Source, the OpenProject section with its project list and Send to OpenProject button, then the Taiga section: Sent to Demo app as issue #2, then AI assist"></a>

### One issue per finding

A finding is sent once. Selecting the button again, from any browser, shows the same link and creates nothing.

Berite finds its own issues by their tag, `berite-<finding id>`, and by their owner, Berite's user. Before it creates one, it looks for one it already made, so a retry after a timeout or a lost answer never makes a second one.

- **Try again** (after a failed send) and **Send again** link Berite's existing issue wherever it is, even in another project than the one you picked, and the section then shows the project it is in. Only when there is none does Berite create one, in the project you picked.
- **Send again** is for an issue someone deleted. Berite checks first: if the issue is still there, it keeps the link and creates nothing; if it was deleted, it creates a new one and replaces the link. If Berite's user can no longer see it, the send fails and creates nothing.

!!! warning "Keep the `berite-<id>` tag"
    Keep the `berite-<id>` tag, and don't add `berite-` tags by hand. Berite finds its issues by it: without it, a retry in another project creates a second issue, and with it on another issue, Berite links that one.

Berite doesn't watch the issue afterwards. Closing it, or fixing the finding, changes nothing on the other side.

## What's sent

One issue per click, and nothing before someone clicks. The worker sends it to `BERITE_TAIGA_URL` only.

- **Subject:** `[Berite <finding id>] <severity>: <title>`, at most 255 characters, on one line.
- **Description:** a table with the finding's severity, kind, title (with the package URL for a dependency), scanners and rule ids, location, the versions that fix it, its first 10 vulnerability ids, CWE, asset, and a link back: `Finding <id> in Berite`, a link to `<BERITE_PUBLIC_URL>/app/#/findings?f=<id>&status=all` when `BERITE_PUBLIC_URL` is set, plain text otherwise. The location is `file:line`; for a web app finding, the method and the URL without its query or fragment, plus the parameter's name; for a cloud finding, the resource.
- **Tag:** `berite-<finding id>`, nothing else.
- **Type, severity, priority:** Berite looks them up by their English names in each project:

    | Finding | Severity | Priority |
    |---|---|---|
    | critical | Critical | High |
    | high | Important | High |
    | medium | Normal | Normal |
    | low | Minor | Low |
    | info | Wishlist | Low |

    The type is always **Bug**. If your project has renamed these values or uses another language, the issue gets the project's default; the severity is still in the subject and the table.

**Never sent:** code snippets, web app evidence (requests and responses), the scanner's description and fix advice, references, your triage notes, fingerprints, VEX statements. A secret finding sends its rule and `file:line`, never the secret.

The title, file names and other values come from the code or image Berite scanned, so anyone who can commit to a scanned repository wrote them. Berite sends each value in the description as inline code, so Taiga shows it as text: it can't mention or notify anyone, or become a link or an image. Taiga shows the subject as HTML, so Berite turns `<` and `>` in it into `‹` and `›`, and `[` and `]` into `(` and `)`.

## Set it up

You need to be a Taiga superuser, for Django admin at `<your Taiga>/admin/`, an admin of each project Berite may send to, and have access to Berite's `.env`. It takes four parts: a user, a role in each project, an application token, and Berite's settings.

### 1. A user for Berite in Taiga

A Taiga application token can do everything its user can; it has no narrower scopes. So give Berite a user of its own, not an administrator, that can only add issues where you want them, and can't create projects:

1. In Django admin, under **Users**, select **Add**. Fill in a username, for example `berite`, an e-mail address and a password, and select **Save and continue editing**.
2. Set **Full name** to `Berite`.
3. Under **Project ownerships restrictions**, set **Max number of owned private projects** and **Max number of owned public projects** to `0`, and select **Save**. Without that, Berite's user could create projects of its own.

Keep the password somewhere safe: you need it once, for the [authorize page](#3-its-application-token).

### 2. The `Berite` role in each project

Taiga's built-in roles let a user change and delete issues. Berite needs only to see a project and add issues, so give each project a role with only that:

1. Open the project and select **Settings** (bottom left) → **Permissions** → **+ New role**. Name it `Berite` and press Enter.
2. A new role can see sprints, user stories, tasks and issues. Open each group and set them like this: under **Sprints**, **User Stories** and **Tasks**, turn **View** off; under **Issues**, keep **View issues** on and turn **Add issues** on. Leave the rest off.

    <a href="../assets/screens/taiga-role.webp"><img src="../assets/screens/taiga-role.webp" alt="Taiga's Permissions settings of the project Demo app with the role Berite selected: Epics 0/5, Sprints 0/4, User Stories 0/5, Tasks 0/5, Issues 2/5 with View issues and Add issues on and Modify, Comment and Delete issues off, Wiki 0/7"></a>

3. Select **Settings** → **Members** → **+ New member**, type the e-mail address of Berite's user, select the add button next to it, choose the role **Berite** and select **Invite**. Taiga adds an existing user at once: the members list shows it as Active.

Do this in every project Berite may send to. Berite's project list has only projects where its user may add issues, with the Issues module on and the project not blocked.

### 3. Its application token

Berite signs in to Taiga with an application token. Taiga makes one in three steps: you register Berite as an Application, Berite's user authorizes it, and you exchange the code you get for the token.

1. In Django admin, under **Applications**, select **Add**. Set **Name** to `Berite` and **Next url** to an address on your Taiga that doesn't exist, for example `https://taiga.example.org/berite-token`; Taiga sends the code there. Select **Save and continue editing**, and copy the **Id** the page then shows.

    <a href="../assets/screens/taiga-application-light.webp"><img src="../assets/screens/taiga-application-light.webp#only-light" alt="Django admin's Add application form: Name Berite, empty Icon url, Web and Description, Next url https://taiga.berite.test:8443/berite-token, the Id, and the Save buttons"></a>
    <a href="../assets/screens/taiga-application-dark.webp"><img src="../assets/screens/taiga-application-dark.webp#only-dark" alt="Django admin's Add application form: Name Berite, empty Icon url, Web and Description, Next url https://taiga.berite.test:8443/berite-token, the Id, and the Save buttons"></a>

2. In a private browser window, sign in to Taiga as Berite's user and open `https://taiga.example.org/external-apps?application=<Id>&state=berite`. Taiga asks "Authorize Berite to use your Taiga account?". Check that the account shown is Berite's user, then select **Authorize app**.

    <a href="../assets/screens/taiga-authorize.webp"><img src="../assets/screens/taiga-authorize.webp" alt="Taiga's page Authorize Berite to use your Taiga account?, with the account Berite, berite@berite.test, a Login with another user link, the application Berite, the Authorize app button and Cancel"></a>

3. Taiga opens the Next url, which shows its **Not found** page. That's expected: copy the `auth_code` from the address bar, `…/berite-token?auth_code=<code>`. Close the window.
4. Exchange the code for the token. It works once, and needs no login:

    ```sh
    curl -s -X POST https://taiga.example.org/api/v1/application-tokens/validate \
      -H 'Content-Type: application/json' \
      -d '{"application":"<Id>","auth_code":"<code>","state":"berite"}'
    ```

    The answer is `{"token":"…"}`, a long string with two colons. Copy the token. The same code a second time answers `404` with `No ApplicationToken matches the given query.`

The token never expires. It stays valid until its row is deleted; see [If the token leaks](#if-the-token-leaks).

### 4. Berite's settings

1. In `.env`, add `taiga` to your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,taiga`, or `COMPOSE_PROFILES=taiga` if there is no such line yet. Don't add a second line: only the last one counts. This starts `git-api-proxy`, the worker's only way to Taiga; `git` or `openproject` starts it too.
2. Set the URL and the token:

    ```sh
    BERITE_TAIGA_URL=https://taiga.example.org
    BERITE_TAIGA_TOKEN=<the token>
    ```

    The URL is `https://` with your Taiga's host and, if it isn't 443, its port, with no path. Taiga under a sub-path, such as `https://example.org/taiga`, isn't supported.
3. If your Taiga's certificate comes from your own certificate authority, or is self-signed, put that CA's certificate in a PEM file on the server and set its absolute path:

    ```sh
    BERITE_TAIGA_CA_FILE=/etc/berite/taiga-ca.pem
    ```

4. If you set your own `DATABASE_URL` for the worker instead of the one Compose builds, give it `pool_max_conns` of at least 4.
5. Run `docker compose up -d` in Berite's folder.

The worker reads the project list when it starts. To see whether it could, open [Integrations](integrations.md): Taiga says **Connected** and how many projects it found. When you add Berite's user to another project later, select **Test** there, or **Refresh** in the Taiga section of a finding.

All the settings are in [Configuration → Taiga](../run/configuration.md#taiga). On Kubernetes, see [Change settings → Send to Taiga](../run/helm/settings.md#send-to-taiga).

## What each state means

| The section shows | Why | What to do |
|---|---|---|
| "Off. Set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN to turn it on." | `BERITE_TAIGA_URL` isn't set. | [Set it up](#set-it-up). |
| "The worker has no BERITE_TAIGA_TOKEN. Set it, then run docker compose up -d." | The URL is set, but the worker has no token. | Set `BERITE_TAIGA_TOKEN` and run `docker compose up -d`. |
| "No worker has read the project list from … yet." | The worker hasn't started since Taiga was turned on. | Check that the worker runs (`docker compose ps`), then select **Refresh**. |
| "Berite's Taiga user can't add issues in any project." | The user has the `Berite` role in no project, or it was deleted. | Give it the role in a project ([step 2](#2-the-berite-role-in-each-project)), then select **Refresh**. |
| A project list and **Send to Taiga** | Ready. | Pick a project and send. |
| **Sending…** | The worker is creating the issue. | Wait. After 90 seconds without an answer the section says so and offers **Check again**; a send the worker gave up on turns into a failure. |
| "Sent to … as issue #…" | Done. | Open the link. |
| "Not sent to …" | The send failed; the reason follows. | See [Troubleshooting](#troubleshooting), then select **Try again**. |

<a href="../assets/screens/taiga-off-light.webp"><img src="../assets/screens/taiga-off-light.webp#only-light" alt="Taiga off: Off. Set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN to turn it on, a link to the Taiga settings, and the Send to Taiga button greyed out"></a>
<a href="../assets/screens/taiga-off-dark.webp"><img src="../assets/screens/taiga-off-dark.webp#only-dark" alt="Taiga off: Off. Set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN to turn it on, a link to the Taiga settings, and the Send to Taiga button greyed out"></a>

<a href="../assets/screens/taiga-notoken-light.webp"><img src="../assets/screens/taiga-notoken-light.webp#only-light" alt="No token: The worker has no BERITE_TAIGA_TOKEN. Set it, then run docker compose up -d. The Send to Taiga button is greyed out"></a>
<a href="../assets/screens/taiga-notoken-dark.webp"><img src="../assets/screens/taiga-notoken-dark.webp#only-dark" alt="No token: The worker has no BERITE_TAIGA_TOKEN. Set it, then run docker compose up -d. The Send to Taiga button is greyed out"></a>

<a href="../assets/screens/taiga-noprojects-light.webp"><img src="../assets/screens/taiga-noprojects-light.webp#only-light" alt="No projects: Berite's Taiga user can't add issues in any project. Add it with the Berite role, then select Refresh. The send button is greyed out, next to a Refresh link"></a>
<a href="../assets/screens/taiga-noprojects-dark.webp"><img src="../assets/screens/taiga-noprojects-dark.webp#only-dark" alt="No projects: Berite's Taiga user can't add issues in any project. Add it with the Berite role, then select Refresh. The send button is greyed out, next to a Refresh link"></a>

## Limits

- One finding per click: no sending a whole list, and no automatic sending of new findings.
- One issue per finding. **Send again** makes a new one only after the old one was deleted.
- Berite doesn't update or close the issue when the finding changes or is fixed.
- At most 500 projects in the list.
- `https://` only, and Taiga must be at the root of its host, not under a path.
- The worker gives up on a send after 60 seconds, and Berite never retries one by itself: select **Try again**.

## If the token leaks

A Taiga application token never expires, and it keeps working after its user's password changes and after the user is deactivated. Only deleting the token revokes it. Whoever holds it can also change the user's e-mail address without a login, then reset the password, so act on the account too:

1. In Django admin, open **Application tokens**. Each row reads `<application>: <user's full name> - <the start of the token>`. Tick **every** row of Berite's Taiga user, not only Berite's: a leaked token can mint tokens for other Applications. Pick **Delete selected application tokens**, select **Go**, then **Yes, I'm sure**.
2. Under **Users**, open Berite's user and check its e-mail address. If it isn't yours, treat the account as taken over: untick **Active** (that ends its logins and sessions), create a new Taiga user for Berite with the `Berite` role and max 0 projects ([steps 1 and 2](#1-a-user-for-berite-in-taiga)), and make a new token ([step 3](#3-its-application-token)).
3. Otherwise set a new password (on the user's page, the **this form** link under **Password**; the **Change password** link in the top bar changes your own), make a new token and put it in `BERITE_TAIGA_TOKEN`, then run `docker compose up -d`.

After step 1, Berite's sends and refreshes fail with "Taiga didn't accept the token" until it has the new one.

Django admin also shows each token, and Taiga stores them unhashed: a Taiga superuser or a copy of Taiga's database can read them.

## Turn it off

1. In `.env`, empty `BERITE_TAIGA_URL`, `BERITE_TAIGA_TOKEN` and `BERITE_TAIGA_CA_FILE`, and take `taiga` out of `COMPOSE_PROFILES`.
2. Run `docker compose up -d`. The section says "Off" again. Berite keeps the links to issues already sent, and the API still returns them, but the app doesn't show them.
3. If neither `git` nor `openproject` is in `COMPOSE_PROFILES`, run `docker compose stop git-api-proxy`: `up -d` leaves running a service whose profile you turned off.
4. To revoke Berite's access in Taiga too, delete its application token as in [If the token leaks](#if-the-token-leaks), step 1.

## Troubleshooting

A failed send shows "Not sent to <project>.", the reason, and Taiga's own message when it sent one:

<a href="../assets/screens/taiga-failed-light.webp"><img src="../assets/screens/taiga-failed-light.webp#only-light" alt="Not sent to Website. Berite's Taiga user can't add issues in this project. Add it to the project with the Berite role, then select Refresh. You do not have permission to perform this action. Below it the project list and a Try again button"></a>
<a href="../assets/screens/taiga-failed-dark.webp"><img src="../assets/screens/taiga-failed-dark.webp#only-dark" alt="Not sent to Website. Berite's Taiga user can't add issues in this project. Add it to the project with the Berite role, then select Refresh. You do not have permission to perform this action. Below it the project list and a Try again button"></a>

The same reasons show when **Refresh** fails, after "The project list wasn't refreshed."; Berite then keeps the last list. With the API, the reason is the `error` field ([Findings → Send to Taiga](../api/findings.md#send-to-taiga)).

| What you see | `error` | Why | What to do |
|---|---|---|---|
| "The worker has no BERITE_TAIGA_TOKEN." | `taiga_off` | The worker has no token. | Set `BERITE_TAIGA_TOKEN`, run `docker compose up -d`. |
| "Taiga didn't accept the token: the application token is wrong or was deleted." Taiga adds "Invalid token". | `taiga_auth` | Taiga answered 401. | [Make a new token](#3-its-application-token) as Berite's user, then update `.env` and run `docker compose up -d`. |
| "Berite's Taiga user can't add issues in this project. Add it to the project with the Berite role, then select Refresh." Taiga adds, for example, "You do not have permission to perform this action." | `taiga_forbidden` | Berite's user isn't a member of that project (any more), its role can't add issues, the project has its Issues module off, or the project is blocked. | Give the user the `Berite` role there ([step 2](#2-the-berite-role-in-each-project)), turn Issues on, or pick another project. Select **Refresh**, then **Try again**. |
| "Taiga refused the issue." with `<field>: <error>` | `taiga_invalid` | Taiga answered 400. Its message says which field. | Fix that field's setting in the project, for example a required custom attribute. |
| "Taiga's certificate isn't trusted." with "the Taiga server's certificate isn't trusted: set BERITE_TAIGA_CA_FILE" | `taiga_cert` | The certificate is from a CA the worker doesn't trust. | Set `BERITE_TAIGA_CA_FILE` to that CA's certificate, run `docker compose up -d`. |
| "Berite can't reach Taiga: check the URL, and that taiga is in COMPOSE_PROFILES." | `taiga_unreachable` | The host name doesn't resolve, nothing answers, the call took more than 20 seconds, or `git-api-proxy` isn't running. The message names the cause, for example `GET /users/me: proxyconnect tcp: … connection refused` when the proxy isn't running. | Check `BERITE_TAIGA_URL`, and that `COMPOSE_PROFILES` has `taiga` (or `git` or `openproject`). |
| "Taiga answered with an error. Try again later." | `taiga_error` | Taiga failed (a 5xx), or answered something Berite didn't expect. | Try again later; Taiga's log says more. |
| "The worker stopped during the send." | `interrupted` | The worker was stopped or restarted before the send finished. | Select **Try again**. Berite looks for the issue first, so this never makes a second one. |

If the section says "Berite's Taiga user can't add issues in any project" although you gave it the role, check in Django admin, under **Users**, that Berite's Taiga user still exists and isn't "Deleted user": a user who cancels their account, which its token can do, keeps its row under that name, inactive and with no projects. Then [make a new user and token](#if-the-token-leaks).

If the worker or the api doesn't start after you set these, see [Troubleshooting → The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).
