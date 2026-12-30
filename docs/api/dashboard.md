---
revision_date: 2026-12-30
---

# Dashboard

`GET /v1/dashboard` returns everything the app's [dashboard](../use/dashboard.md) shows, except the state of the integrations.

It takes one parameter: `tz`, the name of a time zone, for example `Europe/Istanbul`. It decides where a day begins. Without it, days are in UTC.

```sh
curl -s -H "$auth" 'http://127.0.0.1:8080/v1/dashboard?tz=Europe/Istanbul'
```

```json
{
  "sandbox": "docker",
  "worker": {"state": "running", "seen_at": "2026-12-30T04:06:46.204258+03:00"},
  "vulndb": {"updated_at": "2026-12-29T20:59:12+03:00", "max_age_seconds": 172800},
  "open": {
    "total": 14,
    "severity": {"critical": 5, "high": 6, "info": 0, "low": 2, "medium": 1},
    "kinds": {"cloud": 0, "crypto": 1, "dast": 0, "dependency": 8, "iac": 2, "license": 0, "sast": 2, "secret": 1}
  },
  "kev": {
    "total": 2,
    "top": [{"id": 239, "title": "org.apache.logging.log4j/log4j-core"}, {"id": 35, "title": "jquery"}]
  },
  "failed": {"total": 1, "stale": 0, "scans": []},
  "scans": {"any": true, "running": 0, "queued": 0, "last_done_at": "2026-12-30T04:06:14.067253+03:00", "latest": []},
  "trend": {
    "days": [
      {"day": "2026-12-01", "scans": 1, "new": 17, "first": 17, "reopened": 0, "fixed": 0},
      {"day": "2026-12-23", "scans": 1, "new": 2, "first": 0, "reopened": 2, "fixed": 0},
      {"day": "2026-12-30", "scans": 2, "new": 2, "first": 0, "reopened": 0, "fixed": 5}
    ],
    "first": [
      {"asset": "sbom://web-portal", "account": null, "type": "sbom", "new": 32},
      {"asset": "sbom://payments", "account": null, "type": "sbom", "new": 24},
      {"asset": "/home/you/code/billing", "account": null, "type": "path", "new": 17}
    ]
  },
  "worst": [
    {"asset": "sbom://web-portal", "account": null, "type": "sbom", "critical": 2, "high": 1},
    {"asset": "sbom://payments", "account": null, "type": "sbom", "critical": 2, "high": 0},
    {"asset": "shop-api:1.6.0", "account": null, "type": "image", "critical": 2, "high": 0},
    {"asset": "/home/you/code/mobile-api", "account": null, "type": "path", "critical": 1, "high": 1},
    {"asset": "/home/you/code/storefront", "account": null, "type": "path", "critical": 0, "high": 3}
  ]
}
```

(Shortened: 3 of the 30 days, and the rows of `failed.scans` and `scans.latest` are left out. They look like those of [`GET /v1/scans`](scans.md#list-scans).)

A number that Berite doesn't know is `null`, never 0.

| Field | Meaning |
|---|---|
| `sandbox` | Where the scanners run: `docker` or `kubernetes` |
| `worker.state` | `running`, `starting` (the api has just started and hasn't heard from the worker yet) or `stopped` |
| `worker.seen_at` | The worker's last sign of life |
| `vulndb.updated_at`, `vulndb.max_age_seconds` | When the vulnerability data was last updated, and how old it may be (`BERITE_VULNDB_MAX_AGE`). A limit without a date means that there is no data a scan can use |
| `open` | The open [problems](findings.md#list-problems): `total`, and by `severity` and `kinds` |
| `kev` | The open problems that are known to be exploited: `total`, and in `top` the first 3 |
| `failed` | Scans that failed in the last 30 days and haven't worked since: `total`, and in `scans` the newest 3. `stale` is how many of them failed because of old vulnerability data (`vulndb_stale`) |
| `scans.any` | `false` until the first scan is started |
| `scans.running`, `scans.queued` | How many scans run and wait |
| `scans.last_done_at` | When a scan last ended as `done`; `null` if none has |
| `scans.latest` | 4 scans: the running ones, then the newest finished ones |
| `trend.days` | The last 30 days, today last. See below |
| `trend.first` | The 3 [targets](scans.md#the-newest-scan-of-each-target) whose first scan brought the most findings |
| `worst` | The 5 places with the most `critical`, then the most `high` open problems |
| `asset`, `account`, `type` | A place: its stored name, the cloud account if it is one, and `repo`, `path`, `image`, `target` (a web app), `sbom` or `cloud` |

Each entry of `trend.days` counts findings, not problems. It adds up the scans that ended as `done` on that day, without those of pull and merge requests. A number is `null` if one of these scans is from before Berite counted it:

| Field | Meaning |
|---|---|
| `scans` | How many scans. 0 means that the other numbers say nothing about that day |
| `new` | New findings, with those that came back |
| `first` | How many of `new` come from the first scan of a target |
| `reopened` | How many of `new` had been fixed before |
| `fixed` | Findings that were fixed |

| Answer | Why |
|---|---|
| `400 {"error":"tz must be the name of a time zone, for example Europe/Istanbul"}` | `tz` is not a known time zone |
| `400 {"error":"unknown parameter \"zone\""}` | The request has another parameter |
| `503 {"error":"the database took too long to answer"}` | The numbers weren't ready after 5 seconds |
