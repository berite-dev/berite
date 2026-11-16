---
revision_date: 2026-11-05
---

# Web apps

A web app scan (DAST) looks at a running app from the outside, the way a visitor would. It is **off by default**, because it sends real requests to the app.

It only looks. ZAP 2.17.0 follows links for a minute with GET requests, never submits a form, and applies passive rules. Nuclei 3.11.1 runs detection templates only; templates that send attacks, log in, upload files or change state are removed when the vulnerability data is downloaded. On a small app that is about 6,500 GET requests, roughly 2 minutes. It still asks for paths like `/.env` or admin pages, so **scan only apps you own or have written permission to test**.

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

A URL that isn't on the allow-list is refused before any request is sent. With an empty list, every web app scan gets `{"error":"DAST disabled"}`.

!!! warning "Not verified yet"
    The web app scan steps on this page weren't run on our fresh test install; only the "DAST disabled" answer was.

## Keep the network clean

Before each scan, Berite checks the DAST network. If a running container there isn't on the allow-list, the scan fails with `dast_network`. Put only scan targets on it.

An app running directly on the server (`127.0.0.1:3000`) can't be reached, by design. Run it in a container.

## Findings

One finding per origin, URL path, parameter and issue. `/item/42` and `/item/43` count as one path, `/item/{id}`. A missing security header is one finding per origin and header, even when both scanners report it. Evidence is redacted and cut at 500 characters.

<a href="../assets/screens/finding-dast-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-light.webp 1.5x"><img src="../assets/screens/finding-dast-light.webp#only-light" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>
<a href="../assets/screens/finding-dast-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-dast-dark.webp#only-dark" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>

With the API: `GET /v1/findings?kind=dast`.
