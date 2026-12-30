---
revision_date: 2026-12-30
---

# Images from a Harbor registry

Berite can watch images in your [Harbor](https://goharbor.io) registry. You list them in the settings. Berite downloads each one as a file, runs the checks of a [container image scan](container-images.md) on it, and can look again on a schedule. It never starts the image and never loads it into Docker.

This works only when Berite runs with **Docker Compose**. Berite on Kubernetes can't scan images from a registry yet. Harbor is the only registry Berite supports.

## Name the tag you deploy

Each line you list is one thing Berite watches, and the findings belong to that line. When a scan no longer sees a finding, Berite marks it fixed. So a line must always lead to the image you run in production.

For example, production runs `tools/app:stable`, and every pull request pushes a test build such as `tools/app:pr-41`:

| Your line | What happens |
|---|---|
| `tools/app:stable` | Berite scans the image you deploy. Test builds change nothing. |
| `tools/app:*` | The newest image is a test build. Berite scans that one and marks production's findings fixed, although production still has the problems. |

A line is `<project>/<repository>:<tag>`, without Harbor's address. In the settings, a comma separates two lines:

| Line | Berite scans |
|---|---|
| `tools/app:stable` | The image that `stable` points to now |
| `tools/api:v2.*` | The matching tag that was pushed last, for example `v2.7`. `*` stands for any characters, `?` for one |

- **Every line names a tag or a pattern.** Berite refuses to start with `tools/app` alone, because the newest image could be a test build.
- **Use one line per release line**, for example `tools/api:v1.*` and `tools/api:v2.*`. With `tools/api:v*`, a fix pushed as `v1.9.8` after `v2.0.1` would count as the newest.
- **You can list at most 100 lines.** Berite runs one scan at a time, and scheduled scans of your lines wait for all other scans. So another scan waits for at most one of them, the one that is already running.
- **Don't change a line later.** A changed line, or a new address for Harbor, is a new thing to Berite. The old findings stay in the list as they are, and nothing scans them again.

## 1. Create a robot account in Harbor

Berite needs a login that can only read. In Harbor, that is a robot account:

1. Open your project, then **Robot Accounts**, and select **New Robot Account**. [Harbor's documentation](https://goharbor.io/docs/2.16.0/working-with-projects/project-configuration/create-robot-accounts/) explains each step.
2. Give it a name, for example `berite`, and fill in **Expiration time**. The field is empty, and **Next** stays off until you do. Note the date down: from that day on every scan fails with `registry_auth`, until you renew the account.
3. Under **Select Permissions**, tick two boxes and no others:

    | Row | Tick | Why |
    |---|---|---|
    | **Repository** | **Pull** | Download the images |
    | **Artifact** | **List** | Find the newest tag for a pattern such as `v2.*`. Lines with a fixed tag work without it |

4. Select **Finish**, then copy the account's full name, for example `robot$tools+berite`, and its secret. Harbor shows the secret only once.

Berite uses one login for all lines. If your lines are in more than one project, create the robot account under **Administration** instead, and tick the same two boxes for each of those projects. There, Harbor fills in 30 days as the expiry unless you change it.

## 2. Fill in the settings

1. Fill in these lines in `.env`. A new `.env` already has them, empty; if yours is from an older version, add them.

    - **`BERITE_SCAN_REGISTRY_URL`:** Harbor's address, for example `https://harbor.example.com`. Only `https://`, the host and, if it isn't 443, the port.
    - **`BERITE_SCAN_REGISTRY_IMAGES`:** your lines, with a comma between two, for example `tools/app:stable,tools/api:v2.*`.
    - **`BERITE_SCAN_REGISTRY_USER`:** the robot account's name in single quotes, for example `'robot$tools+berite'`. Without them, Compose reads `$tools` as a variable and cuts the name to `robot+berite`, and Harbor refuses the login.
    - **`BERITE_SCAN_REGISTRY_PASSWORD`:** the robot account's secret.

    Each name may be in the file only once. If it is there twice, the last line counts, even when it is empty.

2. Add `registry` to the `COMPOSE_PROFILES` line in `.env`, for example `COMPOSE_PROFILES=git,registry`. If there is none, or only one that starts with `#`, add `COMPOSE_PROFILES=registry`.
3. Check that the robot account's name survived. Compose prints each `$` as `$$`, so this is right:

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

`BERITE_REGISTRY` at the top of `.env` is a different setting: it says where Berite's own images come from, so leave it as it is. [Configuration](../run/configuration.md#images-from-harbor) lists every setting.

### If Harbor has an internal certificate

Put the certificate of the authority (CA) that signed it on the server, in a file that `SCAN_UID` can read, and fill in its path in `.env`:

```sh
BERITE_SCAN_REGISTRY_CA_FILE=/etc/berite/harbor-ca.pem
```

Berite trusts this CA only for downloads from Harbor and its storage.

### If Harbor stores images in S3

Harbor then sends each download on to the storage's own address, and Berite's proxy refuses every address you didn't name. The scan fails with `registry_unreachable`, and the message names the storage host. Do one of these:

- Fill in the storage's address in `.env`: `BERITE_SCAN_REGISTRY_STORAGE_URL=https://s3.example.com`. On AWS, the bucket's name is part of the address: `https://my-bucket.s3.eu-central-1.amazonaws.com`, or `https://my-bucket.s3.amazonaws.com` in `us-east-1`.
- Turn the redirect off in Harbor: set `storage_service.redirect.disable` to `true` in its `harbor.yml`. Harbor then sends the images itself.

### If a proxy stands in front of Harbor

The proxy must pass on the `Host` header of each request. Otherwise Harbor asks for the login at another address. Berite doesn't send it there, and the scan fails with `registry_unreachable`.

## 3. Start the first scan

1. In **Scans**, pick **Container image**.
2. Under **Image**, pick a line below your Harbor's name.
3. Select **Start scan**.

Or use the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)). The name is Harbor's host, a slash and the line as you wrote it, pattern included:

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

If the server's Docker has an image of the same name, Berite still scans the one in Harbor. If a tag holds images for more than one platform, Berite scans the one for `linux/amd64`, or else the first one for Linux.

[Integrations](integrations.md) shows whether Berite can sign in to Harbor.

To scan every line on a schedule, set `BERITE_RESCAN_INTERVAL=24h`. Lines that were never scanned then start by themselves within a minute. See [Scheduled rescans](rescans.md).

## What "same image" means

On a scheduled rescan, Berite first asks Harbor which image the tag points to. If it is the one Berite already scanned, nothing is downloaded. Berite checks the stored list of packages against today's vulnerability data, so a vulnerability published this morning still shows up. Secrets, image settings and certificates stay as they were, because the files are the same.

The scan then says "Same image as scan 1, packages checked again".

**After 7 days, Berite downloads the image again**, even if it didn't change. Only the files show what a new secret rule finds, or which certificate is about to expire.

!!! warning "The weekly download counts as a pull"
    Harbor counts each download as a pull; asking which image a tag points to doesn't count. If a [cleanup rule](https://goharbor.io/docs/2.16.0/working-with-projects/working-with-images/create-tag-retention-rules/) in Harbor keeps the images pulled in the last days, Berite's weekly download can keep an old image alive. Use a rule that goes by the push date instead.

A scan you start by hand always downloads the image.

## Who can close findings

Whoever can push to a repository you list can close its findings: they push a clean image under the same tag, and the next scan marks the old findings fixed. Give push rights only to people and build jobs you trust. Each scan keeps the tag and the digest of its image, so you can always see what was scanned.

## When a scan fails

A failed scan never closes a finding: everything that was open stays open. With `BERITE_RESCAN_INTERVAL` set, Berite tries the line again at the next interval, whatever the error was. The scan page shows the reason below the error, and the API has it in `registry.message`.

| Error | What it means | What to do |
|---|---|---|
| `registry_auth` | Harbor refused the login. It gives the same answer for an expired robot account, a wrong password and a missing permission | Check the expiry date first. Then check the two permissions, the secret and the single quotes around the name. After a change in `.env`, run `docker compose up -d` |
| `registry_unreachable` | No connection, a storage host you didn't name, a download over 10 minutes, or an answer Harbor wouldn't give. Berite tries 3 times | The message names the host. Check `BERITE_SCAN_REGISTRY_URL`, [S3 storage](#if-harbor-stores-images-in-s3) and [a proxy in front of Harbor](#if-a-proxy-stands-in-front-of-harbor). If it says that the download took over 10 minutes, the connection is too slow for this image: make the image smaller |
| `registry_cert` | Harbor's certificate isn't trusted, or is for another name | Set [`BERITE_SCAN_REGISTRY_CA_FILE`](#if-harbor-has-an-internal-certificate) to the CA that signed it |
| `registry_not_configured` | The line isn't in `BERITE_SCAN_REGISTRY_IMAGES`, the login is missing, `COMPOSE_PROFILES` lacks `registry`, or a pattern looks at a repository with over 5,000 images | The message says which. For the 5,000 images, name one tag instead of a pattern |
| `image_missing` | Harbor has no such repository or tag, or no tag matches the pattern | Correct the line, or push the image |
| `image_too_large` | The image is over 8 GiB or 500,000 files | Make the image smaller |
| `image_unsupported` | Not a Linux container image (a Helm chart, for example), or a layer is compressed with zstd or damaged | List an image, and build it with gzip layers |

After an upgrade of Berite, start a scan of an `image_unsupported` image by hand once. The schedule repeats the old answer until the tag points to another image.

Any other error is one that all scans can have: see [Troubleshooting](../run/troubleshooting.md#a-scan-failed). If Berite doesn't start after you added the settings, see [The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).

## What was tested

We followed this page with a real Harbor 2.16.0 and Berite on Docker Compose, from the robot account to scheduled rescans. That covers one robot account for two projects, a private CA, both ways for S3 storage, and every error in the table.

Three things were tested with a shortcut:

- **A proxy that doesn't pass on the `Host` header, and an image for several platforms:** we ran only the download, not the whole scan.
- **The download after 7 days:** we moved the dates of the scans back by 8 days in Berite's database instead of waiting.
- **The cleanup rule:** we ran it only as Harbor's dry run. The rule "pulled in the last 7 days" listed an image for deletion before Berite's download and kept it after. Nothing was deleted.

!!! warning "Not verified yet"
    S3 storage was an emulator, not AWS.
