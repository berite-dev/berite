#!/bin/sh
# Renders Tinyproxy's config into /tmp (the rootfs is read-only) from BERITE_PROXY_ROLE and runs it in the foreground.
# One instance per role, so each side gets only the hosts it needs, all as CONNECT:
#   clone    = git's repo hosts:  github.com:443     + <GitLab host>:<port> (BERITE_GITLAB_URL)
#   feedback = the provider APIs: api.github.com:443 + <GitLab host>:<port> (GitLab serves git and API on one host)
#   cloud    = Prowler's cloud APIs, on 443, for each provider in BERITE_CLOUD_PROVIDERS (compose derives it from
#              which provider's credentials are set; the proxy never sees the credentials). None = deny everything.
#              aws   <svc>[.<region>].amazonaws.com for the API hosts Prowler 5.50.0's AWS services use (aws_svc below,
#                    from botocore's endpoints for every service Prowler creates a client for), <bucket>.s3[.<region>],
#                    <account>.s3-control|ddb.<region> (no tenant-owned EC2 public DNS, ELB, API Gateway, S3 website)
#              azure login.microsoftonline.com, management.azure.com, graph.microsoft.com, api.loganalytics.io (logs
#                    checks), <vault>.vault.azure.net (Key Vault: a refused vault drops the whole vault from Prowler)
#              gcp   <1 label>.googleapis.com: oauth2, www (API discovery), <service>
#              oci   <service>.<region>.[oci.|ocp.]oraclecloud.com for the oci SDK clients Prowler 5.50.0 creates,
#                    <vault>-management.kms.<region> (a vault's keys), idcs-<32 hex>.identity (identity domains)
# Matching is case-insensitive on the whole request target, so plain-HTTP requests ("http://…"), other names, IPs,
# ports or a trailing-dot name never match and get 403 before Tinyproxy connects anywhere.
set -eu
esc() { printf %s "$1" | sed 's/\./\\./g'; }
role=${BERITE_PROXY_ROLE:-}
port=443
case "$role" in
  clone) gh=github.com ;;
  feedback) gh=api.github.com ;;
  cloud) ;;
  *) echo "git-proxy: BERITE_PROXY_ROLE must be clone, feedback or cloud" >&2; exit 1 ;;
esac
if [ "$role" = cloud ]; then
  l='[a-z0-9-]+' # one DNS label
  r='[a-z]{2}(-[a-z]+)+-[0-9]+' # an AWS region
  # Regenerate on a Prowler bump with awshosts.py (next to this file). One filter line each (Tinyproxy's line cap).
  aws_svc='access-analyzer account acm acm-pca amplify api.ecr api.sagemaker apigateway application-autoscaling
    appstream2 appsync athena autoscaling backup batch bedrock bedrock-agent bedrock-agentcore-control cloudformation
    cloudfront cloudtrail
    codeartifact codebuild codecommit codepipeline cognito-identity cognito-idp config datapipeline datasync dax
    directconnect dlm dms drs ds dynamodb ec2 ecs eks elasticache elasticbeanstalk elasticfilesystem
    elasticloadbalancing elasticmapreduce email es events firehose fms fsx glacier globalaccelerator glue guardduty iam
    inspector2 ip-ranges kafka kafkaconnect kinesis kms lambda lightsail logs macie2 memory-db monitoring mq oam
    network-firewall organizations rds redshift resource-explorer-2 rolesanywhere route53 route53domains s3 s3-control
    schemas secretsmanager securityhub servicecatalog shield sns sqs ssm ssm-incidents states storagegateway sts support
    tagging transfer waf waf-regional wafv2 wellarchitected workspaces'
  : > /tmp/filter
  for p in $(printf %s "${BERITE_CLOUD_PROVIDERS:-}" | tr ',' ' '); do
    case "$p" in
      aws)
        for s in $aws_svc; do echo "^$(esc "$s")(\\.$r)?\\.amazonaws\\.com:443\$"; done
        echo "^$l\\.s3(\\.$r)?\\.amazonaws\\.com:443\$"
        echo "^[0-9]{12}\\.(s3-control|ddb)\\.$r\\.amazonaws\\.com:443\$" ;;
      azure) printf '%s\n' '^login\.microsoftonline\.com:443$' '^management\.azure\.com:443$' \
        '^graph\.microsoft\.com:443$' '^api\.loganalytics\.io:443$' "^$l\\.vault\\.azure\\.net:443\$" ;;
      gcp) echo "^$l\\.googleapis\\.com:443\$" ;;
      oci) # commercial realm (oraclecloud.com) only; shortcut: add the government realms' domains when such tenancies come
        printf '%s\n' "^(audit|database|iaas|kms|notification|objectstorage|telemetry)\\.$r\\.oraclecloud\\.com:443\$" \
          "^(cloudguard-cp-api|events|filestorage|functions|identity|logging|query)\\.$r\\.oci\\.oraclecloud\\.com:443\$" \
          "^(analytics|integration)\\.$r\\.ocp\\.oraclecloud\\.com:443\$" "^$l-management\\.kms\\.$r\\.oraclecloud\\.com:443\$" \
          '^idcs-[0-9a-f]{32}\.identity\.oraclecloud\.com:443$' ;;
      *) echo "git-proxy: BERITE_CLOUD_PROVIDERS: unknown provider '$p' (aws, azure, gcp, oci)" >&2; exit 1 ;;
    esac >> /tmp/filter
  done
  allow="$(tr '\n' ' ' < /tmp/filter)"
else
  gl=${BERITE_GITLAB_URL:-https://gitlab.com}
  gl=${gl%/}
  case "$gl" in https://*) ;; *) echo "git-proxy: BERITE_GITLAB_URL must be https://<host>[:port]" >&2; exit 1 ;; esac
  hp=${gl#https://}
  host=${hp%:*}
  case "$hp" in *:*) port=${hp##*:} ;; esac
  case "$host" in "" | *[!A-Za-z0-9.-]* | .* | *.) echo "git-proxy: bad host in BERITE_GITLAB_URL" >&2; exit 1 ;; esac
  case "$port" in "" | *[!0-9]*) echo "git-proxy: bad port in BERITE_GITLAB_URL" >&2; exit 1 ;; esac
  printf '%s\n' "^$(esc "$gh"):443\$" "^$(esc "$host"):$port\$" > /tmp/filter
  allow="$gh:443 $host:$port"
fi
{
  echo 'Port 3128'
  echo 'Timeout 120'
  echo 'MaxClients 32'
  # Connect = one line per request with method + host:port (never headers, so never a token).
  echo 'LogLevel Connect'
  echo 'DisableViaHeader Yes'
  echo 'Filter "/tmp/filter"'
  echo 'FilterURLs On'
  echo 'FilterType ere'
  echo 'FilterDefaultDeny Yes'
  # Only this instance's ports; the name filter above still has to match the exact host:port.
  echo 'ConnectPort 443'
  [ "$port" = 443 ] || echo "ConnectPort $port"
} > /tmp/tinyproxy.conf
echo "git-proxy ($role): allow CONNECT ${allow:-nothing (no cloud provider configured)}, nothing else" >&2
exec tinyproxy -d -c /tmp/tinyproxy.conf
