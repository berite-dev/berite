---
revision_date: 2026-12-30
---

# The dashboard

The dashboard is the app's first page. It says what needs you, how much is open, whether more is fixed than comes in, and where it is worst.

<a href="../assets/screens/dashboard-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/dashboard-mobile-light.webp 1.5x"><img src="../assets/screens/dashboard-light.webp#only-light" alt="The dashboard: 2 known exploited problems, 1 failed scan and Taiga need you, with the five checks below. 14 problems are open, 5 of them critical. A chart of the last 30 days: 113 findings fixed, 152 new. No scan is running or waiting, and the last four scans. A table of the five worst places, with web-portal (SBOM) on top"></picture></a>
<a href="../assets/screens/dashboard-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/dashboard-mobile-dark.webp 1.5x"><img src="../assets/screens/dashboard-dark.webp#only-dark" alt="The dashboard: 2 known exploited problems, 1 failed scan and Taiga need you, with the five checks below. 14 problems are open, 5 of them critical. A chart of the last 30 days: 113 findings fixed, 152 new. No scan is running or waiting, and the last four scans. A table of the five worst places, with web-portal (SBOM) on top"></picture></a>

Each part has its answer first and the proof beside it, or below it in a narrow window. Select an underlined number or a name to open what is behind it.

| Part | What it says |
|---|---|
| **Needs you** | Which known exploited problems, failed scans and [integrations](integrations.md) need you. The five checks beside it also cover the worker and the vulnerability data |
| **Open** | The open problems, by severity and by kind |
| **30 days** | How many findings came in and how many were fixed, day by day. **Show the numbers** has them as a table |
| **Scans** | What is running or waiting, and the last four scans |
| **Worst** | The five places with the most critical problems, then the most high ones: repositories, folders, images, web apps, SBOMs or cloud accounts |

The open page reads its numbers again once a minute, and when a scan starts or ends. **Stop updating** ends that until you press **Update every minute** or leave the page.

On a new install, the page shows three steps instead: the worker, the vulnerability data and the first scan. It has the commands you need.

## When no scan can work

Some things stop every scan. The first sentence then names only that, and the check beside it has the command to run:

- **The worker isn't running:** its log says why. See [The worker or api doesn't start](../run/troubleshooting.md#the-worker-or-api-doesnt-start).
- **The vulnerability data is missing:** it was never downloaded, or isn't complete. See [Vulnerability data](../run/vulnerability-data.md#run-it).
- **The vulnerability data is too old:** the daily update didn't run. See [Update every day](../run/vulnerability-data.md#update-every-day).

## What the numbers count

- **Problems or findings:** **30 days** and the rows under **Scans** count findings. The other parts count problems, as the [Findings](findings.md) page does. One old package in three repositories is one problem, but at least three findings.
- **First scans:** the first scan of a repository finds everything that was already there. The chart shows these findings hatched.
- **A day without a result:** the chart has a small circle, the table says **no result**. No scan worked on that day, but one may have failed. A day begins at midnight in your browser's time zone.
- **Not known:** Berite never shows a 0 for something it doesn't know. While no scan has worked yet, for example, **Open** says "Not known".
- **Failed scans:** one needs you for 30 days, or until a scan of the same thing works. Several failed scans of one folder or branch count as one.
- **The same problem twice:** a problem in two places counts in both rows of **Worst**. So the rows can add up to more than **Open**.
- **Pull and merge requests:** their scans count neither in **30 days** nor as failed scans. In **Worst**, a pull request counts only what it adds, but its list also shows what was there before.

With the API: [`GET /v1/dashboard`](../api/dashboard.md).
