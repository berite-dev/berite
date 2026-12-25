---
revision_date: 2026-12-25
---

# Web apps

A web app scan (DAST) looks at a running app from the outside, the way a visitor would. It is **off by default**, because it sends real requests to the app.

It only looks. ZAP 2.17.1 follows links for a minute with GET requests, never submits a form, and applies passive rules. Nuclei 3.11.1 runs detection templates only; templates that send attacks, log in, upload files or change state are removed when the vulnerability data is downloaded. On a small app that is about 6,500 GET requests, roughly 2 minutes. It still asks for paths like `/.env` or admin pages, so **scan only apps you own or have written permission to test**. A third scanner, Artemis, is optional; its injection checks are the one part that sends attacks, see [Artemis](#artemis).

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

!!! warning "Not verified yet"
    The web app scan steps on this page weren't run on our fresh test install; only the "DAST disabled" answer was.

## Keep the network clean

Before each scan, Berite checks the DAST network. If a running container there isn't on the allow-list, the scan fails with `dast_network`. Put only scan targets on it.

An app running directly on the server (`127.0.0.1:3000`) can't be reached, by design. Run it in a container.

## Findings

One finding per origin, URL path, parameter and issue. `/item/42` and `/item/43` count as one path, `/item/{id}`. A missing security header is one finding per origin and header, even when both scanners report it. Findings belong to the origin, whatever path a scan started from, so the web app shows one list per origin. A scan marks fixed only the findings it no longer sees that a scan of the same target (URL) saw last: a scan of `/` never asks for `/admin/.git/config`, and `/admin/` may send headers `/` doesn't, so neither closes the other's findings. When a site is too large or too slow for ZAP's one-minute crawl, the scan can't tell which pages it missed: ZAP's open findings stay open, and the scan shows a `dast` [coverage gap](coverage-gaps.md) ("ZAP did not finish its one-minute crawl"). Scheduled rescans run every target. Evidence is redacted and cut at 500 characters.

<a href="../assets/screens/finding-dast-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-light.webp 1.5x"><img src="../assets/screens/finding-dast-light.webp#only-light" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>
<a href="../assets/screens/finding-dast-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-dast-dark.webp#only-dark" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>

With the API: `GET /v1/findings?kind=dast`.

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

1. Add `artemis` to `COMPOSE_PROFILES` (for example `COMPOSE_PROFILES=artemis`, or `COMPOSE_PROFILES=git,artemis`). Compose then downloads or builds its image.
2. Set `BERITE_DAST_ARTEMIS=detect` (or `inject`).
3. Run `docker compose up -d` in Berite's folder.

!!! warning "Not verified yet"
    These steps weren't run on our fresh test install; the Artemis runs above were.

Artemis findings are fixed only by a scan that ran Artemis. Injection and directory listing findings never turn fixed: those checks try a random sample of pages and stop at the first hit, so a scan that doesn't report one can't show it is gone. They stay open until you ignore them. An injection finding is one per page and check, whichever parameter a run names. Turning Artemis off, or going from `inject` back to `detect`, leaves their findings open.

