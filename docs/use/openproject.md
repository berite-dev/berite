---
revision_date: 2026-12-29
---

# Send to OpenProject

Track a finding where your team plans its work: **Send to OpenProject** turns one finding into one work package in an [OpenProject](https://www.openproject.org) project you pick. The work package links back to the finding in Berite, and the finding shows a link to the work package.

It is off until your administrator [sets it up](#set-it-up). It works with OpenProject Community, the free edition; we tested it with OpenProject 18.0.2.

## Send a finding

1. In **Findings**, select a problem, then a place. The **OpenProject** section is below the finding's sources.
2. Pick a **Project**. The list has every active project where Berite's OpenProject user may add work packages. Berite preselects the project the last finding from the same repository or target went to, or the only project there is.
3. Select **Send to OpenProject**. The button says **Sending…** while the worker creates the work package; it took 1 to 3 seconds in our tests.

<a href="../assets/screens/openproject-ready-light.webp"><img src="../assets/screens/openproject-ready-light.webp#only-light" alt="The OpenProject section of a finding: Creates one work package on openproject.berite.test:8443 with the severity, title, rule, location and a link back. Never code or evidence. Below it the Project list set to Demo app, the Send to OpenProject button and a Refresh link"></a>
<a href="../assets/screens/openproject-ready-dark.webp"><img src="../assets/screens/openproject-ready-dark.webp#only-dark" alt="The OpenProject section of a finding: Creates one work package on openproject.berite.test:8443 with the severity, title, rule, location and a link back. Never code or evidence. Below it the Project list set to Demo app, the Send to OpenProject button and a Refresh link"></a>

<a href="../assets/screens/openproject-sending-light.webp"><img src="../assets/screens/openproject-sending-light.webp#only-light" alt="While the work package is being created: the Project list is greyed out and the button reads Sending…"></a>
<a href="../assets/screens/openproject-sending-dark.webp"><img src="../assets/screens/openproject-sending-dark.webp#only-dark" alt="While the work package is being created: the Project list is greyed out and the button reads Sending…"></a>

Once it's there, the section names the project and links the work package, which opens in a new tab:

<a href="../assets/screens/openproject-sent-light.webp"><img src="../assets/screens/openproject-sent-light.webp#only-light" alt="Sent to Demo app as work package #40 on 18 Dec 2026, a Send again link, and the hint: Only if the work package was deleted: Berite checks first and keeps the link if it's still there"></a>
<a href="../assets/screens/openproject-sent-dark.webp"><img src="../assets/screens/openproject-sent-dark.webp#only-dark" alt="Sent to Demo app as work package #40 on 18 Dec 2026, a Send again link, and the hint: Only if the work package was deleted: Berite checks first and keeps the link if it's still there"></a>

In OpenProject, the work package is a task in that project, created by Berite's user, with a priority that follows the severity:

<a href="../assets/screens/openproject-work-package-light.webp"><img src="../assets/screens/openproject-work-package-light.webp#only-light" alt="The work package in OpenProject: TASK [Berite 2] critical: SQL built from user input, status New, created by Berite bot, and a table with Severity critical, Kind sast, Title, Rule demo-checker DEMO001, Location src/users.py:12, CWE-89, Asset /srv/berite/scans/demo and a link Finding 2 in Berite"></a>
<a href="../assets/screens/openproject-work-package-dark.webp"><img src="../assets/screens/openproject-work-package-dark.webp#only-dark" alt="The work package in OpenProject: TASK [Berite 2] critical: SQL built from user input, status New, created by Berite bot, and a table with Severity critical, Kind sast, Title, Rule demo-checker DEMO001, Location src/users.py:12, CWE-89, Asset /srv/berite/scans/demo and a link Finding 2 in Berite"></a>

### One work package per finding

A finding is sent once. Selecting the button again, from any browser, shows the same link and creates nothing.

Berite finds its own work packages by the start of their subject, `[Berite <finding id>] `, and by their author. Before it creates one, it looks for one it already made, so a retry after a timeout or a lost answer never makes a second one.

- **Try again** (after a failed send) and **Send again** link Berite's existing work package wherever it is, even in another project than the one you picked, and the section then shows the project it is in. Only when there is none does Berite create one, in the project you picked.
- **Send again** is for a work package someone deleted. Berite checks first: if the work package is still there, it keeps the link and creates nothing; if it was deleted, it creates a new one and replaces the link.

!!! warning "Keep the `[Berite N]` prefix"
    Don't edit the `[Berite <id>]` at the start of a work package's subject. Berite finds its work packages by it, so without it a retry creates a second one.

Berite doesn't watch the work package afterwards. Closing it, or fixing the finding, changes nothing on the other side.

## What's sent

One work package per click, and nothing before someone clicks. The worker sends it to `BERITE_OPENPROJECT_URL` only.

- **Subject:** `[Berite <finding id>] <severity>: <title>`, at most 255 characters.
- **Description:** a table with the finding's severity, kind, title (with the package URL for a dependency), scanners and rule ids, location, the versions that fix it, its first 10 vulnerability ids, CWE, asset, and a link back: `Finding <id> in Berite`, a link to `<BERITE_PUBLIC_URL>/app/#/findings?f=<id>&status=all` when `BERITE_PUBLIC_URL` is set, plain text otherwise. The location is `file:line`; for a web app finding, the method and the URL without its query or fragment, plus the parameter's name; for a cloud finding, the resource.
- **Priority:** critical → Immediate, high → High, medium → Normal, low and info → Low. Berite looks these up by their English names. If your OpenProject has renamed them or uses another language, the work package gets the default priority; the severity is still in the subject and the table.
- **Type:** the project's default type, **Task** on a new OpenProject.

**Never sent:** code snippets, web app evidence (requests and responses), the scanner's description and fix advice, references, your triage notes, fingerprints, VEX statements. A secret finding sends its rule and `file:line`, never the secret.

The title, file names and other values come from the code or image Berite scanned, so anyone who can commit to a scanned repository wrote them. Berite sends each value as inline code, so OpenProject shows it as text: it can't become a link, an image or a macro. Berite also changes `user#6`, `group#6` and double quotes in it, so it can't mention or notify anyone in OpenProject.

## Set it up

You need to be an administrator in OpenProject and have access to Berite's `.env`.

### 1. A user for Berite in OpenProject

An OpenProject API token can do everything its user can; it has no narrower scopes. So give Berite a user of its own, not an administrator, that can only add work packages where you want them:

1. In OpenProject, create a user, for example `berite-bot`, under your avatar → **Administration** → **Users and permissions** → **Users**. Leave **Administrator** off.
2. For each project Berite may send to, open the project's **Members** page (in the project's menu), select **+ Member**, pick that user, give it the **Member** role and select **Add**.

<a href="../assets/screens/openproject-member-light.webp"><img src="../assets/screens/openproject-member-light.webp#only-light" alt="OpenProject's Members page of the project Website: the add member form with Berite bot chosen, the role Member and the Add button"></a>
<a href="../assets/screens/openproject-member-dark.webp"><img src="../assets/screens/openproject-member-dark.webp#only-dark" alt="OpenProject's Members page of the project Website: the add member form with Berite bot chosen, the role Member and the Add button"></a>

Berite's project list has only active projects where that user may add work packages. Public projects it isn't a member of don't count.

### 2. Its API token

1. Sign in to OpenProject as Berite's user.
2. Open your avatar → **Account settings** → **Access tokens**, and under **API** select **+ API token**.
3. Name it, for example `Berite`, pick an expiration and select **Create**. Copy the token: OpenProject shows it once. It starts with `opapi-`.

<a href="../assets/screens/openproject-token-light.webp"><img src="../assets/screens/openproject-token-light.webp#only-light" alt="OpenProject's Create new API token dialog: a warning to treat API tokens like passwords, the token name Berite, Expiration 30 days and the Create button"></a>
<a href="../assets/screens/openproject-token-dark.webp"><img src="../assets/screens/openproject-token-dark.webp#only-dark" alt="OpenProject's Create new API token dialog: a warning to treat API tokens like passwords, the token name Berite, Expiration 30 days and the Create button"></a>

OpenProject suggests 30 days. When the token expires, sends fail with "OpenProject didn't accept the token", so note the date, or pick a longer expiration if your policy allows it.

### 3. Berite's settings

1. In `.env`, add `openproject` to your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,openproject`, or `COMPOSE_PROFILES=openproject` if there is no such line yet. Don't add a second line: only the last one counts. This starts `git-api-proxy`, the worker's only way to OpenProject.
2. Set the URL and the token:

    ```sh
    BERITE_OPENPROJECT_URL=https://openproject.example.org
    BERITE_OPENPROJECT_TOKEN=opapi-…
    ```

    The URL is `https://` with your OpenProject's host and, if it isn't 443, its port, with no path. OpenProject under a sub-path, such as `https://example.org/openproject`, isn't supported.
3. If your OpenProject's certificate comes from your own certificate authority, or is self-signed, put that CA's certificate in a PEM file on the server and set its absolute path:

    ```sh
    BERITE_OPENPROJECT_CA_FILE=/etc/berite/openproject-ca.pem
    ```

4. If you set your own `DATABASE_URL` for the worker instead of the one Compose builds, raise its `pool_max_conns` to at least 4: OpenProject sends get their own worker connection.
5. Run `docker compose up -d` in Berite's folder.

The worker reads the project list when it starts. To see whether it could, open [Integrations](integrations.md): OpenProject says **Connected** and how many projects it found. When you add Berite's user to another project later, select **Test** there, or **Refresh** in the OpenProject section of a finding.

All the settings are in [Configuration → OpenProject](../run/configuration.md#openproject).

!!! note "Tested with"
    OpenProject 18.0.2, as a whole Compose install with a certificate from a private CA. Other OpenProject versions weren't tried.

## What each state means

| The section shows | Why | What to do |
|---|---|---|
| "Off. Set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN to turn it on." | `BERITE_OPENPROJECT_URL` isn't set. | [Set it up](#set-it-up). |
| "The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d." | The URL is set, but the worker has no token. | Set `BERITE_OPENPROJECT_TOKEN` and run `docker compose up -d`. |
| "No worker has read the project list from … yet." | The worker hasn't started since OpenProject was turned on. | Check that the worker runs (`docker compose ps`), then select **Refresh**. |
| "Berite's OpenProject user can't add work packages in any active project." | The user isn't a Member of any active project. | Give it the Member role in a project ([step 1](#1-a-user-for-berite-in-openproject)), then select **Refresh**. |
| A project list and **Send to OpenProject** | Ready. | Pick a project and send. |
| **Sending…** | The worker is creating the work package. | Wait. After 90 seconds without an answer the section says so and offers **Check again**; a send the worker gave up on turns into a failure. |
| "Sent to … as work package #…" | Done. | Open the link. |
| "Not sent to …" | The send failed; the reason follows. | See [Troubleshooting](#troubleshooting), then select **Try again**. |

<a href="../assets/screens/openproject-off-light.webp"><img src="../assets/screens/openproject-off-light.webp#only-light" alt="OpenProject off: Off. Set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN to turn it on, a link to the OpenProject settings, and the Send to OpenProject button greyed out"></a>
<a href="../assets/screens/openproject-off-dark.webp"><img src="../assets/screens/openproject-off-dark.webp#only-dark" alt="OpenProject off: Off. Set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN to turn it on, a link to the OpenProject settings, and the Send to OpenProject button greyed out"></a>

<a href="../assets/screens/openproject-notoken-light.webp"><img src="../assets/screens/openproject-notoken-light.webp#only-light" alt="No token: The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d. The Send to OpenProject button is greyed out"></a>
<a href="../assets/screens/openproject-notoken-dark.webp"><img src="../assets/screens/openproject-notoken-dark.webp#only-dark" alt="No token: The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d. The Send to OpenProject button is greyed out"></a>

<a href="../assets/screens/openproject-noprojects-light.webp"><img src="../assets/screens/openproject-noprojects-light.webp#only-light" alt="No projects: Berite's OpenProject user can't add work packages in any active project. Give it the Member role in a project, then select Refresh. The send button is greyed out, next to a Refresh link"></a>
<a href="../assets/screens/openproject-noprojects-dark.webp"><img src="../assets/screens/openproject-noprojects-dark.webp#only-dark" alt="No projects: Berite's OpenProject user can't add work packages in any active project. Give it the Member role in a project, then select Refresh. The send button is greyed out, next to a Refresh link"></a>

## Limits

- One finding per click: no sending a whole list, and no automatic sending of new findings.
- One work package per finding. **Send again** makes a new one only after the old one was deleted.
- Berite doesn't update or close the work package when the finding changes or is fixed.
- At most 500 projects in the list.
- `https://` only, and OpenProject must be at the root of its host, not under a path.
- The worker gives up on a send after 60 seconds, and Berite never retries one by itself: select **Try again**.

## Turn it off

1. In `.env`, empty `BERITE_OPENPROJECT_URL`, `BERITE_OPENPROJECT_TOKEN` and `BERITE_OPENPROJECT_CA_FILE`, and take `openproject` out of `COMPOSE_PROFILES`.
2. Run `docker compose up -d`. The section says "Off" again. Berite keeps the links to work packages already sent, and the API still returns them, but the app doesn't show them.
3. If `git` isn't in `COMPOSE_PROFILES` either, run `docker compose stop git-api-proxy`: `up -d` leaves running a service whose profile you turned off.

## Troubleshooting

A failed send shows "Not sent to <project>.", the reason, and OpenProject's own message when it sent one:

<a href="../assets/screens/openproject-failed-light.webp"><img src="../assets/screens/openproject-failed-light.webp#only-light" alt="Not sent to Website. Berite's OpenProject user can't add work packages in this project. Give it the Member role there, then select Refresh. You are not authorized to access this resource. Below it the project list and a Try again button"></a>
<a href="../assets/screens/openproject-failed-dark.webp"><img src="../assets/screens/openproject-failed-dark.webp#only-dark" alt="Not sent to Website. Berite's OpenProject user can't add work packages in this project. Give it the Member role there, then select Refresh. You are not authorized to access this resource. Below it the project list and a Try again button"></a>

The same reasons show when **Refresh** fails, after "The project list wasn't refreshed."; Berite then keeps the last list. With the API, the reason is the `error` field ([Findings → Send to OpenProject](../api/findings.md#send-to-openproject)).

| What you see | `error` | Why | What to do |
|---|---|---|---|
| "The worker has no BERITE_OPENPROJECT_TOKEN." | `openproject_off` | The worker has no token. | Set `BERITE_OPENPROJECT_TOKEN`, run `docker compose up -d`. |
| "OpenProject didn't accept the token: it is wrong or expired, or its user is locked." OpenProject adds "You did not provide the correct credentials." | `openproject_auth` | OpenProject answered 401. | [Make a new token](#2-its-api-token) as Berite's user, or unlock the user, then update `.env` and run `docker compose up -d`. |
| "Berite's OpenProject user can't add work packages in this project. Give it the Member role there, then select Refresh." OpenProject adds "You are not authorized to access this resource." | `openproject_forbidden` | Berite's user isn't a Member of that project (any more). | Give the user the Member role there, or pick another project. Select **Refresh**, then **Try again**. |
| "OpenProject refused the work package, for example for a required custom field." | `openproject_invalid` | OpenProject answered 422. Its message says which field. | Make the field optional for the project's default type, or give it a default value. |
| "OpenProject's certificate isn't trusted." with "the OpenProject server's certificate isn't trusted: set BERITE_OPENPROJECT_CA_FILE" | `openproject_cert` | The certificate is from a CA the worker doesn't trust. | Set `BERITE_OPENPROJECT_CA_FILE` to that CA's certificate, run `docker compose up -d`. |
| "Berite can't reach OpenProject: check the URL, and that openproject is in COMPOSE_PROFILES." | `openproject_unreachable` | The host name doesn't resolve, nothing answers, the call took more than 20 seconds, or `git-api-proxy` isn't running. The message names the cause, for example `proxyconnect tcp: … connection refused` when the proxy isn't running. | Check `BERITE_OPENPROJECT_URL`, and that `COMPOSE_PROFILES` has `openproject` (or `git`). |
| "OpenProject answered with an error. Try again later." | `openproject_error` | OpenProject failed (a 5xx), or answered something Berite didn't expect. | Try again later; OpenProject's log says more. |
| "The worker stopped during the send." | `interrupted` | The worker was stopped or restarted before the send finished. | Select **Try again**. Berite looks for the work package first, so this never makes a second one. |

If the worker or the api doesn't start after you set these, see [Troubleshooting → The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).
