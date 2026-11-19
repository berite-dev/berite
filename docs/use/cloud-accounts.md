---
revision_date: 2026-11-05
---

# Cloud accounts

A cloud scan checks how an account is set up: public buckets, open ports, users without MFA, logging that is off. Berite runs [Prowler](https://github.com/prowler-cloud/prowler) 5.50.0 against the account with **read-only** credentials, in every region, with all its checks.

Each failed check on a resource becomes a `cloud` finding with the resource, account, region, service, a fix and the compliance controls it maps to (for example CIS). Passed checks and checks Prowler can't decide on its own are only counted.

| Provider | Status |
|---|---|
| AWS | Available |
| Azure | **Coming soon** |
| Google Cloud | **Coming soon** |

## Give Berite read-only access to AWS

Create an IAM user for Berite only, with the two AWS-managed read-only policies. Never use an admin or root key.

```sh
aws iam create-user --user-name berite-audit
aws iam attach-user-policy --user-name berite-audit --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam attach-user-policy --user-name berite-audit --policy-arn arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
aws iam create-access-key --user-name berite-audit
```

`SecurityAudit` and `ViewOnlyAccess` read settings only. They can't read the objects in your buckets or the values of your secrets, and they can't change anything. A few Prowler checks need more than that; without it they show up as coverage gaps that say "access denied", never as passes.

!!! warning "Not verified yet"
    We tested cloud scans against an AWS emulator, not a real AWS account. The IAM commands above are standard AWS CLI calls but haven't been run as part of these docs.

To scan several accounts, or to keep the key itself powerless, give the user only `sts:AssumeRole` on a role that has the two policies, and set `BERITE_AWS_ROLE_ARN` to that role.

## Turn it on

1. Put the access key in `.env` as `BERITE_AWS_ACCESS_KEY_ID` and `BERITE_AWS_SECRET_ACCESS_KEY`.
2. Add `cloud` to `COMPOSE_PROFILES` (`COMPOSE_PROFILES=cloud`, or `git,cloud` if you also scan repositories). This starts `cloud-proxy`, the scanner's only way out.
3. Run `docker compose up -d --build`. The first build of the Prowler image takes a few minutes.
4. In the app, open **Scans**, pick **Cloud account**, choose AWS and select **Start scan**.

<a href="../assets/screens/scan-start-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-cloud-light.webp#only-light" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>
<a href="../assets/screens/scan-start-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-cloud-dark.webp#only-dark" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>

Or use the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"cloud":"aws"}' http://127.0.0.1:8080/v1/scans
```

Until the worker has keys, the API answers:

```json
{"error":"cloud scanning not configured: set BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY for the worker"}
```

## Read the results

The scan shows the account and Prowler's tally: failed, passed and to check by hand. Each failed check on a resource is a finding.

<a href="../assets/screens/scan-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/scan-cloud-light.webp#only-light" alt="A finished AWS scan: provider AWS, account 000000000000, the check results and the scanner, next to the Exports panel with the SARIF download"></picture></a>
<a href="../assets/screens/scan-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-cloud-dark.webp#only-dark" alt="A finished AWS scan: provider AWS, account 000000000000, the check results and the scanner, next to the Exports panel with the SARIF download"></picture></a>

<a href="../assets/screens/finding-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/finding-cloud-light.webp#only-light" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>
<a href="../assets/screens/finding-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-cloud-dark.webp#only-dark" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>

These screenshots come from a scan of an AWS emulator, so the account is `000000000000`. With the API: `GET /v1/scans/{id}` (`cloud_accounts`, `cloud_results`) and `GET /v1/findings?kind=cloud`.

## Coming soon: Azure and Google Cloud

The settings exist, but these providers have not been tested against a live account yet.

- **Azure:** a service principal with the `Reader` and `Security Reader` roles, in `BERITE_AZURE_TENANT_ID`, `BERITE_AZURE_CLIENT_ID` and `BERITE_AZURE_CLIENT_SECRET`.
- **Google Cloud:** a service account with `roles/viewer` and `roles/iam.securityReviewer`, its JSON key file at the path in `BERITE_GCP_CREDENTIALS_FILE` (mode `0400`, owned by `SCAN_UID`).

## What you should know

- Where the keys go. Only the worker reads them and hands them to the Prowler container. They never appear in the API, the database, the logs or a finding.
- What the scanner can reach. Prowler runs in the same sandbox as the other scanners, on its own network. Its only exit is `cloud-proxy`, which lets through the providers' API hosts on port 443 and nothing else. [What leaves your network](../run/outbound.md) lists them.
- One at a time. Each provider has at most one cloud scan queued or running. A new one can't start within an hour of the last finished one (`BERITE_CLOUD_MIN_INTERVAL`); the API answers `429` with a `Retry-After` header.
- Read the gaps. A service Prowler couldn't read (access denied, not offered in a region) is a [coverage gap](coverage-gaps.md), not a pass. Its open findings stay open.
- Two Prowler checks never run, because they would call github.com, gitlab.com or shodan.io: `codepipeline_project_repo_private` and `ec2_elastic_ip_shodan`.
