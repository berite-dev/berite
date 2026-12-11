# Berite rules for Terraform

Opengrep rules that Berite runs on terraform and OpenTofu files (`.tf`, `.tofu`, `.tfvars`, `.hcl`) for AWS, Google Cloud and Azure.

Rule ids start with `berite.terraform.`, for example `berite.terraform.public-storage`. Opengrep's findings on these files are IaC findings. A rule with a Trivy column names the Trivy checks it duplicates (`metadata.trivy`), so where both find the same problem it is one finding with both sources.

## Run the tests

```sh
sh rules/test.sh terraform
```

Each rule `<name>.yaml` has a test file next to it: `<name>.tf`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data to a dangerous call. This pack has none: these files take no request data.
- A pattern rule flags risky settings or code. Every rule here is one.

### Pattern rules

| Rule | Finds | Severity | Confidence | Trivy checks |
|---|---|---|---|---|
| public-storage | an S3 bucket with a public ACL, a GCS bucket for allUsers/allAuthenticatedUsers, an Azure container with anonymous access | High | High | AWS-0092, GCP-0001, AZU-0007 |
| admin-port-open | a security group, firewall or NSG rule opening port 22, 3389 or every port to 0.0.0.0/0, ::/0 or any source | High | High | AWS-0107, GCP-0027, AZU-0047, AZU-0048, AZU-0050 |
| unencrypted-storage | an EBS volume, block device or RDS database with encryption off or never on | Medium | Medium | AWS-0026, AWS-0079, AWS-0080, AWS-0131, AWS-0008 |
| iam-full-admin | an IAM policy allowing Action `*` on Resource `*` | High | High | AWS-0057 |
| tls-below-1-2 | a load balancer, CDN, API, storage, database or web app setting that allows TLS 1.0/1.1 | Medium | High | AWS-0047, AWS-0013, AWS-0005, AWS-0126, AZU-0011, AZU-0026, AZU-0006, GCP-0039 |
| hardcoded-credential | a password, secret key, access key or token written as a literal | High | Medium | - |

## Where request data comes from

Nowhere: the pack has no taint rules.

## Known limits

- Values that come from variables, modules or `locals` are not followed: a `storage_encrypted = var.encrypted` set to false elsewhere is not seen.
- unencrypted-storage leaves out volumes made from a snapshot and database replicas (they take the source's encryption); Trivy flags them. Account-wide EBS default encryption is not taken into account.
- iam-full-admin reads `aws_iam_policy_document` and `jsonencode`, not policies written as heredoc JSON strings.

## Licence

AGPL-3.0, like the rest of this repository (see `LICENSE`). Every rule was written from scratch for Berite, from the tools' own documentation and the CWE descriptions; none is copied or adapted from another rule set.
