---
revision_date: 2026-12-31
---

# Cloud accounts

A cloud scan checks how an account is set up: public buckets, open ports, users without MFA, logging that is off. Berite runs [Prowler](https://github.com/prowler-cloud/prowler) 5.55.0 against the account with **read-only** credentials, in every region, with all its checks.

Each failed check on a resource becomes a `cloud` finding with the resource, account, region, service, a fix and the compliance controls it maps to (for example CIS). Passed checks and checks Prowler can't decide on its own are only counted.

| Provider | Status |
|---|---|
| AWS | Available |
| Azure | Available |
| Google Cloud | Available |
| OCI (Oracle Cloud) | Available |

For a Kubernetes cluster, see [Kubernetes clusters](kubernetes.md).

!!! warning "Tested against emulators only"
    We tested cloud scans against local emulators of AWS, Azure, Google Cloud and OCI, never a real account. A service an emulator can't answer shows up as a coverage gap, and its open findings stay open. A check of that service that passes in the same scan counts as to check by hand, not as passed, because the cloud scanner reads a failed call as an empty list.

    We ran the setup commands on this page against the same emulators, with [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) 2.44.8, [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) 2.94.1, [Google Cloud CLI](https://docs.cloud.google.com/sdk/docs/install-sdk) 596.0.2 and [OCI CLI](https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm) 3.99.1. An emulator doesn't have your organization's own rules, so a real account can still refuse one of them.

## Give Berite read-only access to AWS

Create an IAM user for Berite only, with the two AWS-managed read-only policies. Never use an admin or root key.

```sh
aws iam create-user --user-name berite-audit
aws iam attach-user-policy --user-name berite-audit --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam attach-user-policy --user-name berite-audit --policy-arn arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
aws iam create-access-key --user-name berite-audit
```

`SecurityAudit` and `ViewOnlyAccess` read settings only. They can't read the objects in your buckets or the values of your secrets, and they can't change anything. A few Prowler checks need more than that; without it they show up as coverage gaps that say "access denied", never as passes.

To scan several accounts, or to keep the key itself powerless, give the user only `sts:AssumeRole` on a role that has the two policies, and set `BERITE_AWS_ROLE_ARN` to that role.

Put the access key in `.env` as `BERITE_AWS_ACCESS_KEY_ID` and `BERITE_AWS_SECRET_ACCESS_KEY`.

## Give Berite read-only access to Azure

Create a service principal for Berite only, with the built-in `Reader` and `Security Reader` roles on each subscription to scan. Never use an owner or contributor.

```sh
az ad sp create-for-rbac --name berite-audit --role Reader --scopes /subscriptions/<subscription-id>
az role assignment create --assignee <appId> --role "Security Reader" --scope /subscriptions/<subscription-id>
```

The first command prints `appId`, `password` and `tenant`. Put them in `.env` as `BERITE_AZURE_CLIENT_ID`, `BERITE_AZURE_CLIENT_SECRET` and `BERITE_AZURE_TENANT_ID`. Set all three or none: with only some set, the worker refuses to start.

Berite scans every subscription the service principal can read. The two roles read settings only and can't change anything. The Entra ID checks also need read-only Microsoft Graph permissions, listed in [Prowler's Azure guide](https://docs.prowler.com/user-guide/providers/azure/authentication). Without them, those checks show up as coverage gaps, never as passes.

## Give Berite read-only access to Google Cloud

Create a service account for Berite only, with the `roles/viewer` and `roles/iam.securityReviewer` roles on each project to scan, and a JSON key for it. Never use an owner or editor.

```sh
gcloud iam service-accounts create berite-audit --project <project-id>
gcloud projects add-iam-policy-binding <project-id> --member serviceAccount:berite-audit@<project-id>.iam.gserviceaccount.com --role roles/viewer
gcloud projects add-iam-policy-binding <project-id> --member serviceAccount:berite-audit@<project-id>.iam.gserviceaccount.com --role roles/iam.securityReviewer
gcloud iam service-accounts keys create berite-gcp.json --iam-account berite-audit@<project-id>.iam.gserviceaccount.com
```

If the last command fails with `Key creation is not allowed on this service account`, or with an error that names `disableServiceAccountKeyCreation`, your organization blocks service account keys. Google turns that rule on by default for organizations created on or after May 3, 2024. An organization policy administrator has to [exempt the project](https://docs.cloud.google.com/iam/docs/keys-create-delete#allow-creation) first.

Keep the key file outside the repository, with mode `0400` and owned by `SCAN_UID`, and put its absolute path in `.env` as `BERITE_GCP_CREDENTIALS_FILE`. Compose mounts it read-only into the worker and the Prowler container.

Berite scans every project the service account can read. A service whose API is turned off in a project shows up as a coverage gap that says the API is disabled, never as a pass.

## Give Berite read-only access to OCI

Create a user for Berite only, put it in a group of its own, and give that group a read-only policy in the tenancy (the root compartment). Never add the user to the `Administrators` group.

Save the six tenancy-level statements from the "Required Permissions" section of [Prowler's OCI guide](https://docs.prowler.com/user-guide/providers/oci/getting-started-oci#required-permissions), with your group's name, as `berite-audit-policy.json`:

```json
[
  "Allow group berite-audit to inspect all-resources in tenancy",
  "Allow group berite-audit to read all-resources in tenancy",
  "Allow group berite-audit to read audit-events in tenancy",
  "Allow group berite-audit to read cloud-guard-config in tenancy",
  "Allow group berite-audit to read cloud-guard-problems in tenancy",
  "Allow group berite-audit to read cloud-guard-targets in tenancy"
]
```

Then create the user, the group and the policy. Set the CLI to the tenancy's home region, the only one where OCI accepts these commands. Tenancies with identity domains require an email for each user, and no other user can have the same one:

```sh
oci iam user create --name berite-audit --description "Berite cloud scans" --email <email>
oci iam group create --name berite-audit --description "Read-only access for Berite"
oci iam group add-user --group-id <group-ocid> --user-id <user-ocid>
oci iam policy create --compartment-id <tenancy-ocid> --name berite-audit --description "Read-only access for Berite" --statements file://berite-audit-policy.json
```

The `inspect` and `read` verbs can't create, change or delete anything. Unlike the AWS policies, `read all-resources` also lets the user download the objects in your buckets. Prowler's guide lists narrower `inspect` statements per service if you want less; the checks they don't cover then show up as coverage gaps that say "access denied", never as passes.

Make an API key for the user and upload its public half:

```sh
openssl genrsa -out berite-oci.pem 2048
openssl rsa -pubout -in berite-oci.pem -out berite-oci-public.pem
oci iam user api-key upload --user-id <user-ocid> --key-file berite-oci-public.pem
```

Keep `berite-oci.pem` outside the repository, with mode `0400` and owned by `SCAN_UID`, and put its absolute path in `.env` with the user, the tenancy and its home region:

```sh
BERITE_OCI_TENANCY_ID=ocid1.tenancy.oc1..<id>
BERITE_OCI_USER_ID=ocid1.user.oc1..<id>
BERITE_OCI_KEY_FILE=/etc/berite/berite-oci.pem
BERITE_OCI_REGION=us-ashburn-1
```

Set all four or none. Berite works out the key's fingerprint itself, so there is no fingerprint setting. Compose mounts the key read-only into the worker and the Prowler container. Berite scans every compartment of the tenancy, in every region the tenancy is subscribed to. If any compartment can't be read for a service (a policy that leaves it out, or throttling), that service's open findings all stay open for that scan, also in the compartments that answered, and the service shows up as a [coverage gap](coverage-gaps.md). A report that names another tenancy fails the scan with `scanner_failed`.

## Turn it on

1. Put the credentials of each provider in `.env`, as in the sections above.
2. Add `cloud` to `COMPOSE_PROFILES` (`COMPOSE_PROFILES=cloud`, or `git,cloud` if you also scan repositories). This adds the scanner's image, about 2 GB, and starts `cloud-proxy`, its only way out.
3. Run `docker compose up -d`. The first time, it downloads or builds the image, so it takes a few minutes.
4. In the app, open **Scans**, pick **Cloud account**, choose the provider and select **Start scan**. Until that first scan ends, [Integrations](integrations.md) says **Not checked** for the provider, because only a scan uses the keys.

<a href="../assets/screens/scan-start-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-cloud-light.webp#only-light" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>
<a href="../assets/screens/scan-start-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-cloud-dark.webp#only-dark" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>

Or use the API with `aws`, `azure`, `gcp` or `oci` (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"cloud":"azure"}' http://127.0.0.1:8080/v1/scans
```

```json
{"id":1,"status":"queued"}
```

Until the worker has credentials for that provider, the API answers with the settings it needs, for example:

```json
{"error":"cloud scanning not configured: set BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY for the worker"}
```

## Read the results

The scan shows the account and Prowler's tally: failed, passed and to check by hand. A passed check whose service is listed under cloud checks not run in the same scan counts as to check by hand. Each failed check on a resource is a finding.

<a href="../assets/screens/scan-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/scan-cloud-light.webp#only-light" alt="A finished AWS scan: provider AWS, account 000000000000, the check results and the scanner, next to the Exports panel with the findings as JSON and CSV"></picture></a>
<a href="../assets/screens/scan-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-cloud-dark.webp#only-dark" alt="A finished AWS scan: provider AWS, account 000000000000, the check results and the scanner, next to the Exports panel with the findings as JSON and CSV"></picture></a>

<a href="../assets/screens/finding-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/finding-cloud-light.webp#only-light" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>
<a href="../assets/screens/finding-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-cloud-dark.webp#only-dark" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>

An Azure scan shows the subscriptions it read, and the tenant when it has tenant-wide results. Services Prowler couldn't read are listed as cloud checks not run:

<a href="../assets/screens/scan-cloud-azure-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-azure-mobile-light.webp 1.5x"><img src="../assets/screens/scan-cloud-azure-light.webp#only-light" alt="A finished Azure scan of one subscription and its tenant: 21 open findings, 13 services listed as cloud checks not run, and the check results: 21 failed, 7 passed, 5 to check by hand"></picture></a>
<a href="../assets/screens/scan-cloud-azure-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-cloud-azure-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-cloud-azure-dark.webp#only-dark" alt="A finished Azure scan of one subscription and its tenant: 21 open findings, 13 services listed as cloud checks not run, and the check results: 21 failed, 7 passed, 5 to check by hand"></picture></a>

A Google Cloud finding names the project, the region and the resource:

<a href="../assets/screens/finding-cloud-gcp-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-gcp-mobile-light.webp 1.5x"><img src="../assets/screens/finding-cloud-gcp-light.webp#only-light" alt="A critical Google Cloud finding: bucket demo-public is publicly accessible, with the service, resource, project, region and remediation"></picture></a>
<a href="../assets/screens/finding-cloud-gcp-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-gcp-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-cloud-gcp-dark.webp#only-dark" alt="A critical Google Cloud finding: bucket demo-public is publicly accessible, with the service, resource, project, region and remediation"></picture></a>

These screenshots come from scans of emulators: the AWS account is `000000000000`, the Azure subscription is `00000000-0000-0000-0000-000000000001`, and the Google Cloud project is `floci-local`. The second Azure id, `…0002`, is the tenant: Prowler gives it as the account of tenant-wide results (Microsoft Entra), so it is listed next to the subscriptions, under "Subscription or tenant". The 13 Azure services not run come from the emulator: it doesn't offer those services, or answers in a form Prowler can't read. With the API: `GET /v1/scans/{id}` (`cloud_accounts`, `cloud_results`, `coverage_gaps`) and `GET /v1/findings?kind=cloud`.

An OCI scan has one account, the tenancy's OCID. Checks that cover the whole tenancy, such as Cloud Guard and the event rules, show the region `global`, and a bucket shows as `<namespace>/<bucket>`. On the OCI emulator, 8 services are listed as cloud checks not run (analytics, audit, block storage, Cloud Guard, compute, file storage, identity and integration), because the emulator doesn't offer the calls their checks need.

## What you should know

- Where the keys go. Only the worker reads them and hands them to the Prowler container. They never appear in the API, the database, the logs or a finding.
- What the scanner can reach. Prowler runs in the same sandbox as the other scanners, on its own network. Its only exit is `cloud-proxy`, which lets through the API hosts of the scanned provider on port 443 and nothing else. [What leaves your network](../run/outbound.md) lists them.
- One at a time. Each provider has at most one cloud scan queued or running. A new one can't start within an hour of the last finished one (`BERITE_CLOUD_MIN_INTERVAL`); the API answers `429` with a `Retry-After` header.
- Read the gaps. A service Prowler couldn't read (access denied, not offered in a region, an API turned off) is a [coverage gap](coverage-gaps.md), not a pass. Its open findings stay open. When the error names an AWS region, a Google Cloud project or an Azure subscription, a check that passes outside it still marks its finding fixed.
- Four Prowler checks never run, because they would call github.com, gitlab.com or shodan.io: `codepipeline_project_repo_private` and `ec2_elastic_ip_shodan` (AWS), `network_public_ip_shodan` (Azure) and `compute_public_address_shodan` (Google Cloud).
- To test with an emulator instead of a real cloud, point the worker at it with an endpoint setting, see [Configuration](../run/configuration.md#cloud-accounts).
