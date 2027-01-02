---
revision_date: 2027-01-02
---

# Accounts, roles and tokens

Everybody signs in to Berite with a name and a password of their own. The role of an account says what its owner may do. Scripts, build servers and coding agents use tokens, and the log says who changed what.

Accounts are new in 0.18.0. If you come from an older version, start with [Upgrade to accounts](../run/upgrading.md#upgrade-to-accounts).

## Make the first Admin

A new install has no account and no default password. Whoever can run commands on the server makes the first Admin. In Berite's folder, with your own name instead of `yourname`:

```console
$ docker compose exec api /berite admin yourname
yourname is an Admin. Open this link to choose a password. It works once, until 2026-12-31 18:46 UTC:

http://berite.localhost:8080/app/#/link/<secret>
```

1. Open the link and choose a password of 15 to 200 characters. A password manager makes a good one.
2. Sign in with your name and the new password. The link alone signs nobody in.

The link starts with `BERITE_PUBLIC_URL` if you [set it](../run/security.md#reverse-proxy), else with `http://berite.localhost:8080`. If your browser doesn't find `berite.localhost`, write `127.0.0.1` in its place.

On Kubernetes, forward port 8080 first ([Open the app](../run/helm/install.md#8-open-the-app)), then run:

```sh
kubectl -n berite exec deploy/berite-api -- /berite admin yourname
```

!!! warning "Not verified yet"
    We haven't run the command for Kubernetes with this version. A trial of the same command worked on a test cluster.

**Locked out?** The same command helps. For a name that exists, it makes the account an Admin, switches it on, ends a waiting time after wrong passwords and prints a new link. The old password works until you use the link.

## What each role may do

An account has one of four roles. Each may do everything the one before it may:

| Role | What it adds |
|---|---|
| **Viewer** | Read the dashboard, scans, findings, repositories and VEX documents, and download exports. Change nothing |
| **Member** | Scan again what Berite knows, cancel scans, ignore and restore findings, send them to OpenProject or Taiga, ask the AI, upload and delete VEX documents, and import a new version of a known SBOM or SARIF file |
| **Team lead** | Import the SBOM of a new product, remove a repository, and refresh the project lists of OpenProject and Taiga |
| **Admin** | Scan something new, add a repository, [connect Git servers](repositories/index.md#connect-a-git-server), and see **Network**, **Integrations**, **Users** and **Log** |

Everybody may change their own password and make tokens for themselves. All accounts see the same scans and findings: Berite has no teams yet.

### What counts as new

Only an Admin may have Berite scan something for the first time, because a scan reads files on the server or connects to another machine. For a Member, Berite knows:

| What | Known when |
|---|---|
| Folder | This exact folder was scanned or got an import before. A folder inside it is new |
| Repository | An Admin added it. Every branch, tag and commit of it is known |
| Container image | Any tag of the image was scanned before |
| Web app | Any address on the same host and port was scanned before |
| Cloud account or cluster | The provider was scanned before |
| SBOM | The product has an import |

For anything else, the answer is "Not in one of your teams. Ask an Admin". It is the same whether the folder or image exists or not.

Two things act without an account. A [webhook](../api/webhooks.md) checks its own secret and scans only repositories an Admin added. A [chat command](chatops/index.md#commands) does the same, for the people in `BERITE_CHAT_USERS`.

## Add somebody

1. As an Admin, open **Users** and select **New account**.
2. Type a name and pick a role. A name has 1 to 64 characters and can't be changed later. `Ayse` and `ayse` are the same name.
3. Type **Your own password** and select **Make the account**.
4. Send the link to that person. Berite shows it only this once. It works once and for 24 hours.

<a href="../assets/screens/users-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/users-mobile-light.webp 1.5x"><img src="../assets/screens/users-light.webp#only-light" alt="The Users page: seven accounts with role, state, last sign-in and number of tokens, among them two Admins, the account build-server for CI and selin, who has no password yet. Below, the shared token is off. Beside the list, the New account form with the name burak, the role Member and the field Your own password"></picture></a>
<a href="../assets/screens/users-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/users-mobile-dark.webp 1.5x"><img src="../assets/screens/users-dark.webp#only-dark" alt="The Users page: seven accounts with role, state, last sign-in and number of tokens, among them two Admins, the account build-server for CI and selin, who has no password yet. Below, the shared token is off. Beside the list, the New account form with the name burak, the role Member and the field Your own password"></picture></a>

Select a name in the list to change the account:

- **Role:** counts from the next click or request of that person, also for their tokens. Making somebody an Admin needs your own password.
- **New link to choose a password:** for a forgotten password. It ends the link you made before.
- **Switch off:** signs the person out at once and deletes their tokens. What they did stays in the log. An account can't be deleted, only switched off.

The last Admin who can sign in can't be switched off or get another role.

## Passwords and signing in

- **Change it** under **My account**. This signs you out in every other browser. Your tokens keep working.
- **Sign out everywhere,** also under **My account**, signs you out in this browser and all others.
- **You stay signed in** for up to 7 days, but no longer than 12 hours without using Berite.
- **After ten wrong passwords** for a name, that name has to wait until 15 minutes after the first one. A browser that signed in with that name before has a count of its own, so a stranger can't keep you out there.

**Admins have no second factor.** So as an Admin:

- let a password manager make a long password that you use nowhere else;
- use a second account, for example a Member's, for daily work.

## Tokens for scripts and agents

A token signs a script or a [coding agent](mcp.md) in without your password. It may do what your role may, or only read.

1. Open **My account** and select **New token**.
2. Type a name that says where you will use it, and in how many days it ends: 1 to 365, or 90 if you change nothing.
3. Tick **It may only read** if it doesn't have to change anything.
4. Type **Your own password** and select **Make token**.
5. Copy the token. Berite shows it only this once.

<a href="../assets/screens/account-token-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/account-token-mobile-light.webp 1.5x"><img src="../assets/screens/account-token-light.webp#only-light" alt="The Tokens part of My account: the token laptop with its end and last use, and the form for a new one with the name nightly-report, 90 days, It may only read ticked and the field Your own password"></picture></a>
<a href="../assets/screens/account-token-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/account-token-mobile-dark.webp 1.5x"><img src="../assets/screens/account-token-dark.webp#only-dark" alt="The Tokens part of My account: the token laptop with its end and last use, and the form for a new one with the name nightly-report, 90 days, It may only read ticked and the field Your own password"></picture></a>

Tokens start with `brt_`. [API → Authentication](../api/index.md#authentication) shows how to send one. No token, not even an Admin's, can change accounts, passwords, tokens or Git servers or read the log.

**Delete** ends a token at once. A new password doesn't end your tokens.

### A build server

Give a build server an account of its own, so that its token doesn't end when a colleague leaves:

1. Under **Users**, make an account and tick **For CI: no password, only tokens**. Member is enough to scan what Berite knows. Such an account can't be an Admin.
2. Select the new account in the list, then **New token**.
3. Store the token as a secret of the build server.

## The shared token

Before 0.18.0, everybody shared one token, `BERITE_API_TOKEN` in `.env`. A new install doesn't have one. After an upgrade it keeps working for scripts and agents, but no longer opens the app.

**It goes past every role:** whoever has it can do almost everything an Admin can, except touch accounts, tokens and the log. The log then says "shared token", not who it was. While it is on, Admins see a line on every page with the time of its last use.

To replace it:

1. Find what uses it: search your scripts, build servers and agents for `BERITE_API_TOKEN`.
2. Give each one a [token of its own](#tokens-for-scripts-and-agents).
3. Wait a day and look at **Last used** in that line. If the time is new, something still uses the shared token.
4. Select **Switch it off**. From the next request on, the shared token gets `401`. No restart is needed.
5. Empty `BERITE_API_TOKEN` in `.env` and run `docker compose up -d api`. With Helm, delete the line and [replace the Secret](../run/helm/settings.md#change-a-secret).

An Admin can switch it on again under **Users**, with their own password, as long as `BERITE_API_TOKEN` is set.

## The log

**Log** shows Admins every sign-in and every change, newest first: when, who, what, and how they got in. Filter it by person or action.

<a href="../assets/screens/log-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/log-mobile-light.webp 1.5x"><img src="../assets/screens/log-light.webp#only-light" alt="The Log page with the filters Person and Action and one line per action: sign-ins, two wrong passwords for kerem, a token made by ayse, a scan started by elif, findings ignored by elif and restored by deniz, and the shared token switched off. The last column says Browser or One-time link"></picture></a>
<a href="../assets/screens/log-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/log-mobile-dark.webp 1.5x"><img src="../assets/screens/log-dark.webp#only-dark" alt="The Log page with the filters Person and Action and one line per action: sign-ins, two wrong passwords for kerem, a token made by ayse, a scan started by elif, findings ignored by elif and restored by deniz, and the shared token switched off. The last column says Browser or One-time link"></picture></a>

- **In it:** sign-ins and wrong passwords, accounts, passwords, links, tokens, scans, imports, ignored and restored findings, tickets, questions to the AI, VEX documents, repositories and Git servers. Every address Berite connects to for the first time has a line too. The [API page](../api/accounts.md#the-log) lists every action.
- **Never in it:** passwords, tokens, links, your notes on findings, and names nobody has. People sometimes type their password in the name field.
- **Wrong passwords** come as one line per account with the number of tries, 15 minutes after the first one.
- **Kept for a year.** Nobody can change or remove a line through Berite.

Each line also goes to the api's output, so a log collector can keep a copy outside Berite. This one is from `berite admin --signout`:

```console
$ docker compose logs api --no-log-prefix | grep msg=audit
time=2026-12-30T18:47:34.749Z level=INFO msg=audit who=server via=server action=session.end thing=everybody detail="{\"known_browser\":4,\"link\":1,\"session\":1,\"shared_token\":true,\"token\":2}"
```

## List everything from the server

`--list` prints all accounts, Admins first, all tokens and all Git servers, without signing in:

```console
$ docker compose exec api /berite admin --list
NAME          ROLE    STATE            LAST SIGN-IN          CREATED
yourname      Admin   on               2026-12-30 18:47 UTC  2026-12-30 18:46 UTC
ayse          viewer  no password yet  never                 2026-12-30 18:47 UTC
build-server  member  for CI           never                 2026-12-30 18:47 UTC

TOKEN    ACCOUNT       MAY                  LAST USE              ENDS
nightly  build-server  read                 never                 2027-01-29 18:47 UTC
laptop   yourname      all its account may  2026-12-30 18:47 UTC  2027-03-30 18:47 UTC

The shared token (BERITE_API_TOKEN) is on. Last use: 2026-12-30 18:47 UTC
```

If you think somebody got in, see [After a break-in](../run/security.md#after-a-break-in).
