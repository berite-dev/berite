#!/bin/sh
# Renders Tinyproxy's config into /tmp (the rootfs is read-only) from BERITE_PROXY_ROLE and runs it in the foreground.
# One instance per role, so each side gets only the hosts it needs, all as CONNECT (but ai with an http:// URL):
#   clone    = git's repo hosts:  github.com:443     + <GitLab host>:<port> (BERITE_GITLAB_URL) [+ <Gitea host>:<port>]
#   feedback = the provider APIs: api.github.com:443 + <GitLab host>:<port> [+ <Gitea host>:<port>] (GitLab and Gitea
#              serve git and API on one host; Gitea only when BERITE_GITEA_URL is set) [+ <OpenProject host>:<port>]
#              (the worker's Send to OpenProject; only when BERITE_OPENPROJECT_URL is set) [+ <chat host>:<port>]
#              (the worker's chat alerts; only when BERITE_CHAT_URL is set) [+ <Taiga host>:<port>]
#              (Send to Taiga; only when BERITE_TAIGA_URL is set)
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
#              kubernetes  exactly BERITE_K8S_URL's host:port, for Kubescape: that cluster's API server
#   fetch    = the download of registry images: only the host:port of BERITE_SCAN_REGISTRY_URL [+ that of
#              BERITE_SCAN_REGISTRY_STORAGE_URL, where a registry redirects downloads to] [+ for AWS ECR its region's API,
#              which gives the password, and the one S3 bucket with its layers]. No BERITE_SCAN_REGISTRY_URL = deny
#              everything. It never gets the login.
#   ai       = the worker's AI calls: only BERITE_AI_BASE_URL's host:port, as plain-HTTP requests for an http:// URL or
#              as CONNECT for an https:// one (never both). Empty = deny everything. It never gets the API key.
# Matching is case-insensitive on the whole request target, so plain-HTTP requests ("http://…", except ai's own rule),
# other names, IPs, ports or a trailing-dot name never match and get 403 before Tinyproxy connects anywhere.
set -eu
esc() { printf %s "$1" | sed 's/\./\\./g'; }
role=${BERITE_PROXY_ROLE:-}
ports=443
timeout=120
allow=
# forge VAR URL: one more CONNECT target, URL's host:port (https://<host>[:port], nothing else)
forge() {
  u=${2%/}
  case "$u" in https://*) ;; *) echo "git-proxy: $1 must be https://<host>[:port]" >&2; exit 1 ;; esac
  hp=${u#https://}
  host=${hp%:*}
  p=443
  case "$hp" in *:*) p=${hp##*:} ;; esac
  case "$host" in "" | *[!A-Za-z0-9.-]* | .* | *.) echo "git-proxy: bad host in $1" >&2; exit 1 ;; esac
  case "$p" in "" | *[!0-9]*) echo "git-proxy: bad port in $1" >&2; exit 1 ;; esac
  # DNS's limit. Tinyproxy reads a filter line of over 511 characters as two, and the second half matches other hosts.
  [ ${#host} -le 253 ] || { echo "git-proxy: the host in $1 is over 253 characters" >&2; exit 1; }
  echo "^$(esc "$host"):$p\$" >> /tmp/filter
  allow="$allow $host:$p"
  case " $ports " in *" $p "*) ;; *) ports="$ports $p" ;; esac
}
case "$role" in
  clone) gh=github.com ;;
  feedback) gh=api.github.com ;;
  cloud | ai | fetch) ;;
  *) echo "git-proxy: BERITE_PROXY_ROLE must be clone, feedback, cloud, ai or fetch" >&2; exit 1 ;;
esac
if [ "$role" = ai ]; then
  # A local model can be silent for minutes before it answers: the worker's BERITE_AI_TIMEOUT must end a call, not
  # Tinyproxy's idle timeout. shortcut: fixed 1 h, so BERITE_AI_TIMEOUT above 1h gets cut here; pass it in if needed.
  timeout=3600
  u=${BERITE_AI_BASE_URL:-}
  : > /tmp/filter
  if [ -n "$u" ]; then
    case "$u" in
      http://*) scheme=http p=80 ;;
      https://*) scheme=https p=443 ;;
      *) echo "git-proxy: BERITE_AI_BASE_URL must start with http:// or https://" >&2; exit 1 ;;
    esac
    hp=${u#*://}
    hp=${hp%%/*}
    host=${hp%:*}
    case "$hp" in *:*) p=${hp##*:} ;; esac
    case "$host" in "" | *[!A-Za-z0-9.-]* | .* | *.) echo "git-proxy: bad host in BERITE_AI_BASE_URL" >&2; exit 1 ;; esac
    case "$p" in "" | *[!0-9]*) echo "git-proxy: bad port in BERITE_AI_BASE_URL" >&2; exit 1 ;; esac
    [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || { echo "git-proxy: bad port in BERITE_AI_BASE_URL" >&2; exit 1; }
    ports=$p
    if [ "$scheme" = https ]; then
      echo "^$(esc "$host"):$p\$" > /tmp/filter
      allow="CONNECT $host:$p"
    else
      # Clients leave out :80, so then both forms; the "/" or end after the port stops "host:80@other" or "host:801".
      dp=":$p"
      [ "$p" = 80 ] && dp="(:80)?"
      echo "^http://$(esc "$host")$dp(/|\$)" > /tmp/filter
      allow="plain HTTP to $host:$p"
    fi
  fi
elif [ "$role" = cloud ]; then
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
      kubernetes) forge BERITE_K8S_URL "${BERITE_K8S_URL:-}" ;;
      *) echo "git-proxy: BERITE_CLOUD_PROVIDERS: unknown provider '$p' (aws, azure, gcp, oci, kubernetes)" >&2; exit 1 ;;
    esac >> /tmp/filter
  done
  allow="$(tr '\n' ' ' < /tmp/filter)"
elif [ "$role" = fetch ]; then
  : > /tmp/filter
  if [ -n "${BERITE_SCAN_REGISTRY_URL:-}" ]; then
    forge BERITE_SCAN_REGISTRY_URL "$BERITE_SCAN_REGISTRY_URL"
    region=$(printf %s "$host" | tr A-Z a-z | sed -nE 's/^[0-9]{12}\.dkr\.ecr\.([a-z]{2}(-[a-z]+)+-[0-9]+)\.amazonaws\.com$/\1/p')
    if [ -n "$region" ]; then # AWS ECR; deploy/fetch and internal/scan have the same rule
      forge BERITE_SCAN_REGISTRY_URL "https://api.ecr.$region.amazonaws.com"
      forge BERITE_SCAN_REGISTRY_URL "https://prod-$region-starport-layer-bucket.s3.$region.amazonaws.com"
    fi
    [ -z "${BERITE_SCAN_REGISTRY_STORAGE_URL:-}" ] || forge BERITE_SCAN_REGISTRY_STORAGE_URL "$BERITE_SCAN_REGISTRY_STORAGE_URL"
  fi
else
  echo "^$(esc "$gh"):443\$" > /tmp/filter
  allow="$gh:443"
  forge BERITE_GITLAB_URL "${BERITE_GITLAB_URL:-https://gitlab.com}"
  [ -z "${BERITE_GITEA_URL:-}" ] || forge BERITE_GITEA_URL "$BERITE_GITEA_URL" # off unless set: no public default
  if [ "$role" = feedback ]; then # the worker's own calls only: a clone sandbox never reaches OpenProject, chat or Taiga
    [ -z "${BERITE_OPENPROJECT_URL:-}" ] || forge BERITE_OPENPROJECT_URL "$BERITE_OPENPROJECT_URL"
    [ -z "${BERITE_CHAT_URL:-}" ] || forge BERITE_CHAT_URL "$BERITE_CHAT_URL"
    [ -z "${BERITE_TAIGA_URL:-}" ] || forge BERITE_TAIGA_URL "$BERITE_TAIGA_URL"
  fi
fi
{
  echo 'Port 3128'
  echo "Timeout $timeout"
  echo 'MaxClients 32'
  # Connect = one line per request with method + host:port (never headers, so never a token).
  echo 'LogLevel Connect'
  echo 'DisableViaHeader Yes'
  echo 'Filter "/tmp/filter"'
  echo 'FilterURLs On'
  echo 'FilterType ere'
  echo 'FilterDefaultDeny Yes'
  # Only this instance's ports; the name filter above still has to match the exact host:port.
  for p in $ports; do echo "ConnectPort $p"; done
} > /tmp/tinyproxy.conf
case "$role" in
  ai) echo "git-proxy (ai): allow ${allow:-nothing (BERITE_AI_BASE_URL is empty)}, nothing else" >&2 ;;
  fetch) echo "git-proxy (fetch): allow CONNECT ${allow:-nothing (BERITE_SCAN_REGISTRY_URL is empty)}, nothing else" >&2 ;;
  *) echo "git-proxy ($role): allow CONNECT ${allow:-nothing (no cloud provider configured)}, nothing else" >&2 ;;
esac
exec tinyproxy -d -c /tmp/tinyproxy.conf
