---
revision_date: 2027-01-02
---

# Images from a container registry

Berite can watch images in your [Harbor](https://goharbor.io), [Gitea](https://about.gitea.com) or [Forgejo](https://forgejo.org) registry. You list them in the settings. Berite downloads each one as a file, runs the checks of a [container image scan](container-images.md) on it, and can look again on a schedule. It never starts the image and never loads it into Docker.

This works only when Berite runs with **Docker Compose**. Berite on Kubernetes can't scan images from a registry yet. [AWS, Azure and Oracle](#aws-azure-and-oracle) work too, with fixed tags only.

## Name the tag you deploy

Each line you list is one thing Berite watches, and the findings belong to that line. When a scan no longer sees a finding, Berite marks it fixed. So a line must always lead to the image you run in production. For example, production runs `tools/app:stable`, and every pull request pushes a test build such as `tools/app:pr-41`:

| Your line | What happens |
|---|---|
| `tools/app:stable` | Berite scans the image you deploy. Test builds change nothing. |
| `tools/app:*` | The newest image is a test build. Berite scans that one and marks production's findings fixed, although they are still there. |

A line is `<project or owner>/<image>:<tag>`, without the registry's address. In the settings, a comma separates two lines:

| Line | Berite scans |
|---|---|
| `tools/app:stable` | The image that `stable` points to now |
| `tools/api:v2.*` | The matching tag that was pushed last, for example `v2.7`. `*` stands for any characters, `?` for one |

- **Every line names a tag or a pattern.** Berite refuses to start with `tools/app` alone, because the newest image could be a test build.
- **Use one line per release line**, for example `tools/api:v1.*` and `tools/api:v2.*`. With `tools/api:v*`, a fix pushed as `v1.9.8` after `v2.0.1` would count as the newest.
- **You can list at most 100 lines.** Berite runs one scan at a time. Scheduled scans of your lines come last, so any other scan waits for at most one of them.
- **Don't change a line later.** A changed line, or a new address for the registry, is a new thing to Berite. The old findings stay in the list, and nothing scans them again.

## 1. Create a login that can only read

=== "Harbor"

    Berite needs a robot account:

    1. Open your project, then **Robot Accounts**, and select **New Robot Account**. [Harbor's documentation](https://goharbor.io/docs/2.16.0/working-with-projects/project-configuration/create-robot-accounts/) explains each step.
    2. Give it a name, for example `berite`, and fill in **Expiration time**. The field is empty, and **Next** stays off until you do. Note the date down: from that day on every scan fails with `registry_auth`, until you renew the account.
    3. Under **Select Permissions**, tick two boxes and no others:

        | Row | Tick | Why |
        |---|---|---|
        | **Repository** | **Pull** | Download the images |
        | **Artifact** | **List** | Find the newest tag for a pattern such as `v2.*`. Lines with a fixed tag work without it |

    4. Select **Finish**, then copy the account's full name, for example `robot$tools+berite`, and its secret. Harbor shows the secret only once.

    Berite uses one login for all lines. If your lines are in more than one project, create the robot account under **Administration** instead, and tick the same two boxes for each of those projects. There, Harbor fills in 30 days as the expiry unless you change it.

=== "Gitea or Forgejo"

    Berite needs a user of its own and a token. Forgejo has the same pages and writes most labels in lower case, for example **New team**.

    1. Make a user for Berite, for example `berite-bot`, not an admin. If Berite already scans your [repositories](repositories/index.md) there, take that user.
    2. Open the organization that owns the images, then **Teams**, and select **New Team**:

        - **Team Name:** for example `image-readers`.
        - **Repository access:** keep **Specific repositories**, and add none.
        - **Allow Access to Repository Sections:** keep **Read** for **Packages**, and set every other row to **No Access**. The form starts with **Read** in all of them.

        Select **Create Team**. On the team's page, type the user's name and select **Add team member**.

    3. Sign in as that user, open **Settings → Applications** and fill in **Generate New Token** (Forgejo: **New access token**):

        - **Token Name:** for example `berite-images`.
        - **Repository and Organization Access:** **All**. With **Public only**, the token can't read the images of a private organization.
        - **package:** **Read**. Leave every other row on **No Access**.

        Select **Generate Token** and copy it: it is shown only once.

    4. Check the token, with your server's address and your organization in place of `tools`. `curl` asks for the token:

        ```console
        $ curl -s -o /dev/null -w '%{http_code}\n' -u berite-bot \
            'https://gitea.example.com/api/v1/packages/tools?type=container'
        Enter host password for user 'berite-bot':
        200
        ```

        `200` is right. `401` means that the token is wrong. `403` means that the user isn't in the team, or that the token lacks **package: Read** or was made with **Public only**. If the server has an internal certificate, add `--cacert` and the path of its CA.

    What to know about this login:

    - **It is a second token.** The registry refuses the one in `BERITE_GITEA_TOKEN`.
    - **It doesn't expire.** It works until someone deletes it, and it reads every package its user can see.
    - **Write your lines in lower case**, also when the organization's name has capitals: `big-team/app:stable` for `Big-Team`. The server keeps `V2` and `v2` as one tag, but Berite would watch them as two lines and list every finding twice.
    - **On Forgejo, use the address in its `ROOT_URL`** for `BERITE_SCAN_REGISTRY_URL`. With another one, every scan fails with `registry_unreachable`.

    Berite uses one login for all lines. If more than one organization owns your images, make such a team in each and add the same user. If a private user account owns them, only a token of that user can read them.

## 2. Fill in the settings

1. Fill in these lines in `.env`. A new `.env` already has them, empty; if yours is from an older version, add them.

    - **`BERITE_SCAN_REGISTRY_URL`:** the registry's address, for example `https://harbor.example.com`. Only `https://`, the host and, if it isn't 443, the port.
    - **`BERITE_SCAN_REGISTRY_IMAGES`:** your lines, with a comma between two, for example `tools/app:stable,tools/api:v2.*`.
    - **`BERITE_SCAN_REGISTRY_USER`:** on Harbor, the robot account's name in single quotes, for example `'robot$tools+berite'`. Without them, Compose reads `$tools` as a variable and cuts the name to `robot+berite`, and Harbor refuses the login. On Gitea and Forgejo, the user's name.
    - **`BERITE_SCAN_REGISTRY_PASSWORD`:** the robot account's secret, or the token.

    Keep each name in the file only once. Otherwise the last line counts, even when it is empty.

2. Add `registry` to the `COMPOSE_PROFILES` line in `.env`, for example `COMPOSE_PROFILES=cloud,registry`. If there is none, or only one that starts with `#`, add `COMPOSE_PROFILES=registry`.
3. On Harbor, check that the robot account's name survived. Compose prints each `$` as `$$`, so this is right:

    ```console
    $ docker compose config | grep BERITE_SCAN_REGISTRY_USER
          BERITE_SCAN_REGISTRY_USER: robot$$tools+berite
    ```

4. Restart Berite:

    ```sh
    docker compose up -d --wait
    ```

5. Check that the worker runs. This must say `Up`, not `Restarting`:

    ```sh
    docker compose ps -a worker
    ```

    If it restarts, `docker compose logs worker` names the setting that is wrong. Step 4 doesn't notice this.

Leave `BERITE_REGISTRY` at the top of `.env` as it is: it is for Berite's own images. [Configuration](../run/configuration.md#images-from-a-registry) lists every setting.

### If the registry has an internal certificate

Put the certificate of the authority (CA) that signed it on the server, in a file that `SCAN_UID` can read, and fill in its path in `.env`:

```sh
BERITE_SCAN_REGISTRY_CA_FILE=/etc/berite/registry-ca.pem
```

Berite trusts this CA only for downloads from the registry and its storage.

### If the registry stores images in S3

Harbor then sends each download on to the storage's own address, and so do Gitea and Forgejo with `SERVE_DIRECT = true`. Berite's proxy refuses every address you didn't name: the scan fails with `registry_unreachable`, and the message names the host. Do one of these:

- Fill in the storage's address in `.env`: `BERITE_SCAN_REGISTRY_STORAGE_URL=https://s3.example.com`. On AWS, the bucket's name is part of the address: `https://my-bucket.s3.eu-central-1.amazonaws.com`, or `https://my-bucket.s3.amazonaws.com` in `us-east-1`.
- Turn the redirect off, so that the registry sends the images itself. In Harbor, set `storage_service.redirect.disable` to `true` in `harbor.yml`, elsewhere `SERVE_DIRECT = false`.

### If a proxy stands in front of the registry

The proxy must pass on the `Host` header of each request. Otherwise the registry asks for the login at another address, where Berite doesn't send it, and the scan fails with `registry_unreachable`.

## 3. Start the first scan

1. In **Scans**, pick **Container image**.
2. Under **Image**, pick a line below your registry's name.
3. Select **Start scan**.

Or use the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)). The name is the registry's host, a slash and the line as you wrote it, pattern included:

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' \
  -d '{"image":"harbor.example.com/tools/api:v2.*"}' http://127.0.0.1:8080/v1/scans
```

The scan shows which image it was:

<a href="../assets/screens/scan-registry-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-registry-mobile-light.webp 1.5x"><img src="../assets/screens/scan-registry-light.webp#only-light" alt="A finished scan of harbor.example.com/tools/api:v2.*: the open findings, the Exports panel and the details with the tag v2.7, the digest, the platform, the size and when it was pushed"></picture></a>
<a href="../assets/screens/scan-registry-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-registry-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-registry-dark.webp#only-dark" alt="A finished scan of harbor.example.com/tools/api:v2.*: the open findings, the Exports panel and the details with the tag v2.7, the digest, the platform, the size and when it was pushed"></picture></a>

In the API, that is the `registry` field:

```json
"registry": {
  "tag": "v2.7",
  "size": 24125094,
  "digest": "sha256:20b79892445b48e6c790eb673174804927d892fda95dd55f839b576c4b7bc3ac",
  "platform": "linux/amd64",
  "pushed_at": "2026-12-14T08:30:00Z"
}
```

If the server's Docker has an image of the same name, Berite still scans the one in the registry. If a tag holds images for more than one platform, Berite scans the one for `linux/amd64`, or else the first one for Linux.

[Integrations](integrations.md) shows whether Berite can sign in to the registry.

To scan every line on a schedule, set `BERITE_RESCAN_INTERVAL=24h`. Lines that were never scanned then start by themselves within a minute. See [Scheduled rescans](rescans.md).

## What "same image" means

On a scheduled rescan, Berite first asks the registry which image the tag points to. If it is the one Berite already scanned, nothing is downloaded. Berite checks the stored list of packages against today's vulnerability data, so a vulnerability published this morning still shows up. Secrets, image settings and certificates stay as they were.

The scan then says "Same image as scan 1, packages checked again".

**After 7 days, Berite downloads the image again**, even if it didn't change. Only the files show what a new secret rule finds, or which certificate is about to expire.

!!! warning "On Harbor, the weekly download counts as a pull"
    Rescans without a download don't count. If a [cleanup rule](https://goharbor.io/docs/2.16.0/working-with-projects/working-with-images/create-tag-retention-rules/) in Harbor keeps the images pulled in the last days, Berite's weekly download can keep an old image alive. Use a rule that goes by the push date instead.

A scan you start by hand always downloads the image.

## Who can close findings

Whoever can push to a repository you list can close its findings: they push a clean image under the same tag, and the next scan marks the old findings fixed. Give push rights only to people and build jobs you trust. Each scan keeps the tag and the digest of its image.

## When a scan fails

A failed scan never closes a finding. With `BERITE_RESCAN_INTERVAL` set, Berite tries the line again at the next interval, whatever the error was. The scan page shows the reason below the error, and the API has it in `registry.message`.

| Error | What it means | What to do |
|---|---|---|
| `registry_auth` | The registry refused the login. Only AWS says why: the others give the same answer for an expired login, a wrong password and a missing permission | Harbor: check the expiry date first, then the two permissions, the secret and the single quotes around the name. Gitea and Forgejo: [check the token](#1-create-a-login-that-can-only-read). AWS: [do what the message says](../run/troubleshooting.md#messages-of-aws-ecr). After a change in `.env`, run `docker compose up -d` |
| `registry_unreachable` | No connection, a storage host you didn't name, a download over 10 minutes, or an answer a registry wouldn't give. Berite tries 3 times | The message names the host. Check `BERITE_SCAN_REGISTRY_URL`, [S3 storage](#if-the-registry-stores-images-in-s3) and [a proxy in front of the registry](#if-a-proxy-stands-in-front-of-the-registry). If the download took over 10 minutes, make the image smaller |
| `registry_cert` | The registry's certificate isn't trusted, or is for another name | Set [`BERITE_SCAN_REGISTRY_CA_FILE`](#if-the-registry-has-an-internal-certificate) to the CA that signed it |
| `registry_not_configured` | The line isn't in `BERITE_SCAN_REGISTRY_IMAGES`, the login is missing or isn't an access key for AWS, `COMPOSE_PROFILES` lacks `registry`, or a pattern has over 5,000 images to look through or [doesn't work on this registry](#aws-azure-and-oracle) | The message says which. If it is the pattern, name one tag instead |
| `image_missing` | The registry has no such image or tag, or no tag matches the pattern. Gitea and Forgejo: or the tag was pushed again during the download | Correct the line, or push the image. The next scan takes the new image |
| `image_too_large` | The image is over 8 GiB or 500,000 files | Make the image smaller |
| `image_unsupported` | Not a Linux container image (a Helm chart, for example), or a layer is compressed with zstd or damaged | List an image, and build it with gzip layers |

After an upgrade of Berite, start a scan of an `image_unsupported` image by hand once. The schedule repeats the old answer until the tag points to another image.

For any other error, see [Troubleshooting](../run/troubleshooting.md#a-scan-failed). If Berite doesn't start after you added the settings, see [The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).

## AWS, Azure and Oracle

All three use the settings of [step 2](#2-fill-in-the-settings), and every line must name a fixed tag. With a pattern, the scan fails with `registry_not_configured`: `Berite can't list the tags of this kind of registry: name one tag instead of the pattern v2.*`.

### AWS (ECR)

1. In the [IAM console](https://console.aws.amazon.com/iam/), open **Users** and select **Create user**. Give the user a name, for example `berite-images`, and no permissions yet. [AWS's documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/getting-started-workloads.html) explains each step.
2. Open the user. On the tab **Permissions**, select **Add permissions**, then **Create inline policy**. Choose **JSON** and paste this policy, with your region, your account ID and every repository you list:

    ```json
    {
      "Version": "2012-10-17",
      "Statement": [
        { "Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*" },
        {
          "Effect": "Allow",
          "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
          "Resource": [
            "arn:aws:ecr:eu-central-1:000000000000:repository/team/app",
            "arn:aws:ecr:eu-central-1:000000000000:repository/web"
          ]
        }
      ]
    }
    ```

    Select **Next**, name the policy and select **Create policy**. The first action gets the registry's password. AWS [can't limit it to a repository](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html#list_ecr-actions-as-permissions), so it needs the `*`. The other two download the images.

3. On the tab **Security credentials**, select **Create access key**, **Other** and **Next**, then **Create access key**. Copy the key's ID and its secret: [AWS shows the secret only once](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-keys-admin-managed.html#admin-create-access-key).
4. Fill in `.env`:

    - **`BERITE_SCAN_REGISTRY_URL`:** `https://<account ID>.dkr.ecr.<region>.amazonaws.com`, for example `https://000000000000.dkr.ecr.eu-central-1.amazonaws.com`.
    - **`BERITE_SCAN_REGISTRY_IMAGES`:** the repository and the tag, for example `team/app:stable,web:v1`.
    - **`BERITE_SCAN_REGISTRY_USER`** and **`BERITE_SCAN_REGISTRY_PASSWORD`:** the access key's ID, which starts with `AKIA`, and its secret. Berite can't use an IAM role or a temporary key.
    - Leave `BERITE_SCAN_REGISTRY_STORAGE_URL` and `BERITE_SCAN_REGISTRY_CA_FILE` empty. Berite knows where AWS stores the images.

5. Add `registry` to `COMPOSE_PROFILES`, restart Berite and check the worker: points 2, 4 and 5 of [step 2](#2-fill-in-the-settings).

What to know:

- **You don't have to renew a password.** The registry's own password [ends after 12 hours](https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html), so Berite uses the access key to get a new one before each download.
- **The access key doesn't expire**, and anyone who may use Docker on the server can read it. So give its user no other permission, and don't use it for [cloud scans](cloud-accounts.md) too.
- **Downloads to a server outside AWS, or in another region, cost money.** The account that owns the repository pays: see [AWS's prices](https://aws.amazon.com/ecr/pricing/). A scan you start by hand always downloads the image, a scheduled one only [if it changed or after 7 days](#what-same-image-means).
- **One address is one account and one region.** Berite supports addresses of the form above, but not those for China, IPv6 (`on.aws`) or FIPS, and not ECR Public.

If a scan fails, the message names the reason: see [Messages of AWS ECR](../run/troubleshooting.md#messages-of-aws-ecr).

### Azure Container Registry

1. In the Azure portal, open your registry. Under **Repository permissions**, select **Tokens**, then **+Add**. For the token, create a scope map with the repositories you list and only the permission `content/read`.
2. Select the new token, then generate a password for it. If you set an expiration date, note it down. [Microsoft's documentation](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-token-based-repository-permissions#create-token---portal) explains each step.
3. Fill in `.env`:

    - **`BERITE_SCAN_REGISTRY_URL`:** for example `https://myregistry.azurecr.io`.
    - **`BERITE_SCAN_REGISTRY_IMAGES`:** the repository and the tag. A name without a slash works too: `team/app:v1,web:v1`.
    - **`BERITE_SCAN_REGISTRY_USER`** and **`BERITE_SCAN_REGISTRY_PASSWORD`:** the token's name and the password you generated.
4. Azure sends each download on to a storage host that you can't know beforehand. Leave `BERITE_SCAN_REGISTRY_STORAGE_URL` empty and start a scan. It fails with `registry_unreachable`, and the message names the host. Fill it in, for example `https://examplestore.blob.core.windows.net`, run `docker compose up -d` and scan again.

If a later scan names another host, a Premium registry can have a fixed one: turn on [dedicated data endpoints](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-dedicated-data-endpoints) and fill in `https://<registry>.<region>.data.azurecr.io`.

### Oracle Container Registry

1. Make a user for Berite, in a group whose only policy is `Allow group <group> to read repos in tenancy`. [Oracle's list of policies](https://docs.oracle.com/en-us/iaas/Content/Registry/Concepts/registrypolicyrepoaccess.htm) also has one for single repositories.
2. Signed in as that user, open the **Profile** menu, then **User settings**. On the tab **Tokens and keys**, under **Auth tokens**, select **Generate token**. Copy it: [Oracle shows it only once](https://docs.oracle.com/en-us/iaas/Content/Registry/Tasks/registrygettingauthtoken.htm).
3. Fill in `.env`. The namespace is the **Object storage namespace** on the page of your tenancy:

    - **`BERITE_SCAN_REGISTRY_URL`:** `https://<region key>.ocir.io`, for example `https://fra.ocir.io` for Frankfurt. [Oracle lists the address of each region](https://docs.oracle.com/en-us/iaas/Content/Registry/Concepts/registryprerequisites.htm#regional-availability).
    - **`BERITE_SCAN_REGISTRY_IMAGES`:** each line starts with the namespace: `<namespace>/team/app:v1`.
    - **`BERITE_SCAN_REGISTRY_USER`:** `<namespace>/<user>`.
    - **`BERITE_SCAN_REGISTRY_PASSWORD`:** the token in single quotes. Without them, a `$` or `#` in it cuts it. If the token has a `'` in it, Compose can't read the file: generate a new token.

We haven't tried Google's registry.

!!! warning "Not verified yet"
    We tested AWS, Azure and Oracle with emulators and small stand-ins, never with a real account. The steps in their consoles and AWS's policy come from Amazon's, Microsoft's and Oracle's documentation.

## What was tested

=== "Harbor"

    We followed this page with a real Harbor 2.16.0 and Berite on Docker Compose, from the robot account to scheduled rescans. That covers one robot account for two projects, a private CA, both ways for S3 storage, and every error in the table.

    Three things were tested with a shortcut:

    - **A proxy that doesn't pass on the `Host` header, and an image for several platforms:** we ran only the download, not the whole scan.
    - **The download after 7 days:** we moved the dates of the scans back by 8 days in Berite's database instead of waiting.
    - **The cleanup rule:** we ran it only as Harbor's dry run. The rule "pulled in the last 7 days" listed an image for deletion before Berite's download and kept it after. Nothing was deleted.

    !!! warning "Not verified yet"
        S3 storage was an emulator, not AWS.

=== "Gitea or Forgejo"

    We followed step 1 on an empty Gitea 28.4.0 and an empty Forgejo 17.0.2, up to the finished token check. On both, Berite then scanned images of a private organization, with a fixed tag and with a pattern, by hand and on a schedule. We also tried a wrong token, a stopped server, and a tag that is pushed again or deleted during the download: no finding was closed. All of this ran without Docker Compose.

    With S3 storage, we ran only the download, not the whole scan. The storage was an emulator.

    !!! warning "Not verified yet"
        If your server runs under a path, such as `https://example.com/git/`, use fixed tags: by the code, patterns can't work there.
