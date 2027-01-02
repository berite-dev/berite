---
revision_date: 2027-01-02
---

# Integrations

Berite works with other tools: it scans the repositories on your git server and the images in your container registry, sends findings to your team's board, posts alerts in your chat and checks your cloud accounts. **Integrations** lists all these tools and says for each one whether Berite's login for it works.

Only [Admins](accounts.md#what-each-role-may-do) see the page. You find it in the [menu](index.md#the-menu), under **Settings**. When a tool needs attention, the menu shows how many do.

**Git servers are set up right here:** [GitHub, GitLab, Gitea and Forgejo](repositories/index.md#connect-a-git-server), several of each, without a restart.

Everything else is set on the server, and Berite reads it when it starts:

- With Docker Compose: in `.env`, see [Configuration](../run/configuration.md).
- With Helm: in the values and Secrets, see [Change settings](../run/helm/settings.md). A container registry works only with Docker Compose so far.

## What the page shows

The tools you use are on top under **In use**, broken ones first. The others are below, by what they are for: repositories, tickets, chat, cloud, container registries and AI. Find a tool by its name or a word on its card, for example `harbor`, or show only one state.

<a href="../assets/screens/integrations-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/integrations-mobile-light.webp 1.5x"><img src="../assets/screens/integrations-light.webp#only-light" alt="The Integrations page: a search box, the filter All 17, Connected 4, Needs attention 1, Not checked 3 and Not set up 9. Under In use: Taiga needs attention because its login is not accepted, GitHub, Gitea with 2 servers, OpenProject and Container registry are connected, Zulip and AWS are not checked"></picture></a>
<a href="../assets/screens/integrations-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/integrations-mobile-dark.webp 1.5x"><img src="../assets/screens/integrations-dark.webp#only-dark" alt="The Integrations page: a search box, the filter All 17, Connected 4, Needs attention 1, Not checked 3 and Not set up 9. Under In use: Taiga needs attention because its login is not accepted, GitHub, Gitea with 2 servers, OpenProject and Container registry are connected, Zulip and AWS are not checked"></picture></a>

Select a tool to open its panel, which has:

- its state, the reason for it and what to do;
- what Berite knows about it, for example its address, when a clone, an alert or a scan last worked, or that a token is set. It never shows a token, key or password;
- the steps to **Set it up**, **Fix it** or **Change it**, for Compose or Helm, with the names of the settings to copy. For a Git server, a form in their place;
- **Open the docs**, the page about that tool. Git servers, OpenProject and Taiga also have a **Test** button.

With several servers of one kind, the card shows the one that needs attention most, and the panel lists them all. [Messages of a saved Git server](../run/troubleshooting.md#messages-of-a-saved-git-server) says what to do for each message.

The page reads the states when you open it. To see newer ones, reload it.

## What each state means

| State | What it means | What to do |
|---|---|---|
| **Connected** | The login worked at least once since Berite last started, or for a saved Git login, in its last test. [What that doesn't prove](#what-connected-doesnt-prove) | Nothing |
| **Not checked** | The tool is set up, but Berite doesn't know yet whether today's login works. This isn't an error. After every restart, and so after every update, some tools are back here | See [From Not checked to Connected](#from-not-checked-to-connected) |
| **Needs attention** | The last try failed, or something is missing, such as a token or a project to send to | Select the tool. The panel says why. **Fix it** is there when a setting is wrong |
| **Not known** | Berite can't tell. Berite can't tell Forgejo from Gitea, so the state of a Forgejo server is under Gitea. Other tools show this when their state couldn't be loaded, or when no worker has started yet | Read the reason in the panel |
| **Not set up** | Its settings are empty, or its token is. Public repositories on GitHub and GitLab can still be scanned, because they need no token | **Set up**, if you want to use it |

In the filter, **Not checked** also holds **Not known**. So the four numbers add up to **All**.

After a failed alert, scan or clone, a tool still says **Needs attention** when you have fixed the setting and restarted Berite. It changes with the next alert or scan, because only that shows whether the fix worked.

## From Not checked to Connected

Each tool proves its login in its own way:

| Tool | What proves the login | What you do |
|---|---|---|
| [GitHub](repositories/github.md), [GitLab](repositories/gitlab.md), [Gitea](repositories/gitea.md) and [Forgejo](repositories/forgejo.md) | The server says that it knows the token. Berite asks when you save it and after each repository scan, and for a token in `.env` also when it starts. For Forgejo, look at Gitea | Nothing, or select **Test**. For a gitlab.com token in `.env`, add a repository from there and scan it |
| [OpenProject](openproject.md) and [Taiga](taiga.md) | Berite can read the list of projects. It does when it starts | Nothing, or select **Test** |
| [Mattermost](chatops/mattermost.md) and [Zulip](chatops/zulip.md) | An alert arrives | [Cause an alert](#cause-an-alert), or wait for the next one |
| [Matrix](chatops/matrix.md) | An alert arrives or, with commands on, the homeserver answers Berite | With commands on: nothing. For alerts only: as for Mattermost |
| [AWS, Azure, Google Cloud, Oracle Cloud](cloud-accounts.md) and [Kubernetes](kubernetes.md) | A scan of it ends as done | Start one in **Scans**. Unless your administrator changed it, a cloud account has to wait an hour between two scans |
| [Container registry](registries.md) | A scan of an image you listed ends as done | Start one in **Scans**, under **Container image** |
| [Your model server](ai-assist.md) | Nothing: it stays **Not checked** | Select **Explain** in a finding. If an answer comes, it works |
| [Coding agents (MCP)](mcp.md) | Nothing: it stays **Not checked** | Ask your agent for its list of servers, see [Set up your agent](mcp.md#set-up-your-agent) |

!!! warning "Not verified yet"
    We haven't tried the token check against github.com: it follows GitHub's documentation. We tried AWS with an emulator. Azure, Google Cloud, Oracle Cloud and Kubernetes use the same code. The steps for Helm haven't run on a cluster.

### Cause an alert

Only a new critical or high finding causes an alert, so a quiet install can say **Not checked** for weeks. To test your chat on purpose, scan a folder that has a known problem:

1. In your scan root, the folder in `BERITE_SCAN_ROOT`, make a folder that lists one old package:

    ```sh
    mkdir alert-test
    echo 'PyYAML==5.3' > alert-test/requirements.txt
    ```

2. In **Scans**, pick **Directory**, type `alert-test` and select **Start scan**.
3. When the scan is done, look in your chat for the alert, then open **Integrations** again.
4. Empty the file, then scan the folder once more. Its findings are now fixed and no longer in the list of open problems:

    ```sh
    echo > alert-test/requirements.txt
    ```

## What Connected doesn't prove

**Connected** means that one thing worked, since the last start or in the last test. It isn't a promise for everything the tool does:

- **Git servers:** the server knows the token. The token may still lack the right to read a repository, or to comment on a pull request. Only a scan of a private repository shows that Berite can read it.
- **OpenProject and Taiga:** Berite can read the projects. A project can still refuse a finding, for example because of a required field.
- **Chat:** the part that the panel names works. On Mattermost and Zulip that is the alerts: Berite can't tell whether a command has ever arrived.
- **Cloud and Kubernetes:** the last scan ended as done. What the login wasn't allowed to read is in that scan's [coverage gaps](coverage-gaps.md).
- **Container registry:** an image that Berite hasn't scanned yet can still be refused, for example because the login doesn't cover its project or organization.
- **Later changes:** a git token that expires shows after the next repository scan or start, not at once. A registry login that expires or is deleted shows after the next scan of an image there.

## Change the chat server

Berite uses one chat server at a time. When you select another one, its steps begin with the lines of the old one to empty. Don't skip that step: Berite doesn't start with an old value that the new server can't use.

## When nothing says Connected

- **"Berite has just started":** wait two minutes and reload the page.
- **"Berite's worker isn't running with these settings":** the worker does all scans and checks, so there are none until it runs. If it refuses a setting, its log names it:

    ```sh
    docker compose logs worker
    ```

    [The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start) lists the common messages. On Kubernetes, see [its troubleshooting page](../run/helm/troubleshooting.md).

## With the API

No single request returns these states. The page works them out from [`GET /v1/repos`](../api/repos.md#list-repositories), [`GET /v1/connections`](../api/connections.md), [`GET /v1/openproject`](../api/findings.md#send-to-openproject), [`GET /v1/taiga`](../api/findings.md#send-to-taiga), [`GET /v1/chat`](../api/meta.md#chat), [`GET /v1/outbound`](../api/meta.md#outbound), [`GET /v1/registry`](../api/meta.md#registry), [`GET /v1/meta`](../api/meta.md) and the list of scans.
