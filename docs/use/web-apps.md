---
revision_date: 2027-01-02
---

# Web apps

A web app scan (DAST) looks at a running app from the outside, the way a visitor would. It is **off by default**, because it sends real requests to the app.

By default it only looks. ZAP 2.17.1 follows links for a minute with GET requests, never submits a form, and applies passive rules. Nuclei 3.11.1 runs detection templates only; templates that send attacks, log in, upload files or change state are taken out when the vulnerability data is downloaded. On a small app that is about 6,700 GET requests, roughly 2 minutes. It still asks for paths like `/.env` or admin pages, so **scan only apps you own or have written permission to test**. Two parts send attacks, and both are off until you turn them on: [Nuclei's active checks](#nucleis-active-checks) and the injection checks of an optional third scanner, [Artemis](#artemis).

## Turn it on

The app must run as a container on Berite's DAST network, `berite_dast`. That network has no route to the internet, your LAN or the server itself, so the scanners can reach only what you put there.

1. Add the app to the network, in the app's own compose file:

    ```yaml
    services:
      app:
        networks: [default, berite_dast]
    networks:
      berite_dast: { external: true }
    ```

2. In Berite's `.env`, allow-list its container name and port: `BERITE_DAST_TARGETS=http://app:8080`. Separate several with commas.
3. Run `docker compose up -d` in Berite's folder.
4. In **Scans**, pick **Web app URL** and type `http://app:8080/`.

<a href="../assets/screens/scan-start-webapp-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-webapp-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-webapp-light.webp#only-light" alt="The Start scan form with Web app URL selected and http://juice-shop:3000/ typed in the URL field"></picture></a>
<a href="../assets/screens/scan-start-webapp-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-webapp-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-webapp-dark.webp#only-dark" alt="The Start scan form with Web app URL selected and http://juice-shop:3000/ typed in the URL field"></picture></a>

With the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"target":"http://app:8080/"}' http://127.0.0.1:8080/v1/scans
```

A URL that isn't on the allow-list is refused before any request is sent. With an empty list, every web app scan gets `{"error":"DAST disabled"}`. A URL with a comma in it is refused too, with `{"error":"a comma is not allowed in the target (write it as %2C)"}`: write a comma in a path as `%2C`.

The scanners send requests only to the target's origin (scheme, host and port). When the app redirects somewhere else, another host or another port on the same host, that request is refused inside the scanner's sandbox and never sent.

## Keep the network clean

Before each scan, Berite checks the DAST network. If a running container there isn't on the allow-list, the scan fails with `dast_network`. Put only scan targets on it.

An app running directly on the server (`127.0.0.1:3000`) can't be reached, by design. Run it in a container.

## Findings

One finding per origin, URL path, parameter and issue. `/item/42` and `/item/43` count as one path, `/item/{id}`. A missing security header is one finding per origin and header, even when both scanners report it. Findings belong to the origin, whatever path a scan started from, so the web app shows one list per origin. A scan marks fixed only the findings it no longer sees that a scan of the same target (URL) saw last: a scan of `/` never asks for `/admin/.git/config`, and `/admin/` may send headers `/` doesn't, so neither closes the other's findings. When a site is too large or too slow for ZAP's one-minute crawl, the scan can't tell which pages it missed: ZAP's open findings stay open, and the scan shows a `dast` [coverage gap](coverage-gaps.md) ("ZAP did not finish its one-minute crawl"). Scheduled rescans run every target. Evidence is redacted and cut at 500 characters.

<a href="../assets/screens/finding-dast-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-light.webp 1.5x"><img src="../assets/screens/finding-dast-light.webp#only-light" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>
<a href="../assets/screens/finding-dast-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-dast-dark.webp#only-dark" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>

With the API: `GET /v1/findings?kind=dast`.

## Nuclei's active checks

With `BERITE_DAST_NUCLEI=active`, every web app scan ends with a second Nuclei run. It sends the exploit requests of about 3,800 templates for known vulnerabilities, such as path traversal, SQL injection, cross-site scripting and remote code execution, and reports the ones the app answers like a vulnerable product would. The default, `detect`, leaves this run out.

!!! danger "The active checks attack the app"
    They send exploit payloads, also with POST, PUT and DELETE requests. They can create accounts or files, and change or delete data. Use them only on a disposable test copy of an app you own.

The templates look for known flaws in known products, such as WordPress plugins, routers and admin panels. They rarely find a bug in code you wrote yourself: for that, use the [code checks](checks.md) or [Artemis](#artemis)' injection checks.

One exception is an app that reads any file it is given, for example through `?file=../../etc/passwd`: attacks written for many products then work on it. When three or more of them get the same file through one parameter on different paths, Berite reports one finding for that parameter, "Any file can be read through the parameter …", and lists the templates in it.

Berite leaves out templates that:

- are marked as denial of service, intrusive, brute force, default login, credential stuffing, file upload or fuzzing;
- need a callback server, or name another host, a public IP address or another port;
- contain a command that deletes files or database tables.

Berite finds these by the template's tags and text, so a template that hides what it does can slip through.

On OWASP Juice Shop 20.5.0 the active run took just under 2 minutes and about 7,000 requests, and the whole scan 4 minutes 42 seconds. It reported one informational finding, because Juice Shop isn't one of the products the templates know. The run adds up to one window of `BERITE_DAST_MAX_REQUESTS` / `BERITE_DAST_RATE` seconds (10 minutes by default) to a scan, so raise `BERITE_SCAN_TIMEOUT` if yours fail with `timeout`. A scan with active checks gets one attempt: if it fails, or the worker stops during it, it is not retried, so the payloads never go out twice in one scan. A scheduled rescan (`BERITE_RESCAN_INTERVAL`) does send them again.

To turn it on:

1. In Berite's `.env`, set `BERITE_DAST_NUCLEI=active`.
2. Run `docker compose up -d` in Berite's folder.
3. If the vulnerability data comes from a Berite version without this setting, run `docker compose run --rm dbupdate`. Until then, scans with active checks fail with `vulndb_stale`.

On Kubernetes, set `dast.nuclei: active` in your values file and upgrade: see [Turn on a feature](../run/helm/settings.md#turn-on-a-feature).

An active finding is one per site and template, whatever path the payload went to. Only a scan that ran the active checks can fix it: going back to `detect` leaves these findings open.

## Artemis

Artemis 4.0.0 is an optional third scanner, off by default. When it is on, every web app scan runs it after ZAP and Nuclei, from the root of the target's origin. It runs in the same kind of sandbox on the same DAST network, at the same rate (`BERITE_DAST_RATE`). Each Artemis run gets `BERITE_DAST_MAX_REQUESTS` / `BERITE_DAST_RATE` seconds, like Nuclei; past that the scan fails with `request_cap`.

`BERITE_DAST_ARTEMIS` has three values:

| Value | What Artemis checks |
|---|---|
| `off` (default) | Nothing; Artemis does not run. |
| `detect` | Exposed files (backups, SQL dumps, password and configuration files) from a list of about 400 paths, version control folders (`.git`, `.svn`, `.hg`) and directory listings. Requests are reads, like Nuclei's. |
| `inject` | Everything `detect` checks, then SQL injection, path traversal (LFI) and command injection probes on the pages it finds. |

!!! danger "The injection checks attack the app"
    With `inject`, Artemis sends SQL, path traversal and shell command payloads to every parameter it finds. They can change or delete data. Use it only on a disposable test copy of an app you own.

Artemis never scans other ports or hosts, looks up subdomains, guesses passwords or contacts a third party. Every request goes through a proxy inside its sandbox that refuses any other origin.

On our test app, the `detect` run took 30 to 50 seconds and about 420 requests, and the `inject` run 2 to 2.5 minutes and 150 to 4,300 requests: Artemis tries the pages in a random order and stops at the first hit. On OWASP Juice Shop they took 44 seconds (417 requests) and about 3 minutes (6,300 requests). Each run adds up to one window of `BERITE_DAST_MAX_REQUESTS` / `BERITE_DAST_RATE` seconds (10 minutes by default) to a scan, so raise `BERITE_SCAN_TIMEOUT` with it, for example to `40m` with `inject`. A web app scan that runs past it fails with `timeout` and is not retried. With `inject`, a scan gets one attempt: if it fails, or the worker stops during it, it is not retried, so its injection checks never run twice in one scan. A scheduled rescan (`BERITE_RESCAN_INTERVAL`) is a new scan and runs them again.

To turn it on, in Berite's `.env`:

1. Add `artemis` to `COMPOSE_PROFILES` (for example `COMPOSE_PROFILES=artemis`, or `COMPOSE_PROFILES=cloud,artemis`). Compose then downloads or builds its image.
2. Set `BERITE_DAST_ARTEMIS=detect` (or `inject`).
3. Run `docker compose up -d` in Berite's folder.

!!! warning "Not verified yet"
    These steps weren't run on our fresh test install; the Artemis runs above were.

Artemis findings are fixed only by a scan that ran Artemis. Injection and directory listing findings never turn fixed: those checks try a random sample of pages and stop at the first hit, so a scan that doesn't report one can't show it is gone. They stay open until you ignore them. An injection finding is one per page and check, whichever parameter a run names. Turning Artemis off, or going from `inject` back to `detect`, leaves their findings open.

