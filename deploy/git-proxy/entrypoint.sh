#!/bin/sh
# Renders Tinyproxy's config into /tmp (the rootfs is read-only) and runs it. One instance per role (BERITE_PROXY_ROLE),
# so each side gets only the hosts it needs, all as CONNECT (but ai with an http:// URL).
#
# clone (git), cloud (Prowler, Kubescape) and fetch (registry images) serve sandboxes, which hold the login of their
# scan. They let through only what the running scan needs: the worker writes it to /run/proxy/in/list, and without a
# list Tinyproxy doesn't run, so nothing listens.
#   4711 1798480000              a number, and the unix time at which the list ends by itself
#   host gitlab.example.org:443  one name and port (clone, fetch; cloud: a cluster's API server); as many as needed
#   cloud aws                    role cloud only: the API hosts of aws, azure, gcp or oci, see cloud() below
# The answer in /run/proxy/out/taken is "4711 ok" once exactly that is open, or "4711 bad": one wrong line, a time that
# is over or a Tinyproxy that doesn't start, and nothing is open. Only the first line = nothing is open, "ok".
#
# feedback and ai serve the worker itself, from their settings, all the time:
#   feedback = the provider APIs: api.github.com:443 + <GitLab host>:<port> [+ <Gitea host>:<port>] (GitLab and Gitea
#              serve git and API on one host; Gitea only when BERITE_GITEA_URL is set) [+ <OpenProject host>:<port>]
#              (the worker's Send to OpenProject; only when BERITE_OPENPROJECT_URL is set) [+ <chat host>:<port>]
#              (the worker's chat alerts; only when BERITE_CHAT_URL is set) [+ <Taiga host>:<port>]
#              (Send to Taiga; only when BERITE_TAIGA_URL is set)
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
# cloud NAME: the filter lines of a provider's API hosts, all on 443
#   aws   <svc>[.<region>].amazonaws.com for the API hosts Prowler 5.50.0's AWS services use (aws_svc below, from
#         botocore's endpoints for every service Prowler creates a client for), <bucket>.s3[.<region>],
#         <account>.s3-control|ddb.<region> (no tenant-owned EC2 public DNS, ELB, API Gateway, S3 website)
#   azure login.microsoftonline.com, management.azure.com, graph.microsoft.com, api.loganalytics.io (logs checks),
#         <vault>.vault.azure.net (Key Vault: a refused vault drops the whole vault from Prowler)
#   gcp   <1 label>.googleapis.com: oauth2, www (API discovery), <service>
#   oci   <service>.<region>.[oci.|ocp.]oraclecloud.com for the oci SDK clients Prowler 5.50.0 creates,
#         <vault>-management.kms.<region> (a vault's keys), idcs-<32 hex>.identity (identity domains)
cloud() {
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
  case "$1" in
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
    *) refuse "an unknown cloud" ;;
  esac
}
# config: Tinyproxy's settings for /tmp/filter and $ports
config() {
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
}
refuse() { echo "git-proxy: the list has $1" >&2; exit 1; }
# render: the list on stdin -> filter and config. A subshell: a line that isn't allowed ends only that, also in forge.
render() (
  : > /tmp/filter
  read -r _
  while read -r kind arg rest; do
    [ -z "$rest" ] || refuse "a line of more than two words"
    case "$role $kind" in
      "cloud cloud") cloud "$arg" >> /tmp/filter; allow="$allow cloud $arg" ;;
      *" host")
        case "$arg" in *:*) ;; *) refuse "a host without a port" ;; esac
        forge "the list" "https://$arg"
        # Never, for any name: the clouds' key service (80), the next proxy (3128), the kubelet (10250). Tinyproxy would
        # read 080 as 80.
        case "$p" in 80 | 3128 | 10250 | 0* | ??????*) refuse "port $p" ;; esac
        [ "$p" -le 65535 ] || refuse "port $p" ;;
      *) refuse "a line that role $role doesn't know" ;;
    esac
  done
  [ -z "$kind" ] || refuse "no line end at its end: it was cut off"
  config && echo "git-proxy ($role): list $n: allow CONNECT ${allow:-nothing}, nothing else" >&2
)
stop() { [ -z "$pid" ] || { kill -9 "$pid"; wait "$pid"; pid=''; } 2>/dev/null; } # -9 cuts open connections too
# take: opens what the list says, or nothing, and answers
take() {
  said=bad end=''
  # one copy, read once: the worker may rename the next list into place at any time
  cp /run/proxy/in/list /tmp/list && read -r n end < /tmp/list
  have=$n
  # a number and a time of at most ten digits: milliseconds would keep it open for ever
  case "$n:$end" in :* | *: | *[!0-9:]* | *:???????????*) ;; *) render < /tmp/list && said=ok ;; esac
  if [ $said = ok ] && [ -s /tmp/filter ]; then
    said=bad
    if [ "$(date +%s)" -lt "$end" ]; then
      tinyproxy -d -c /tmp/tinyproxy.conf &
      pid=$! tries=0
      # until port 3128 (0C38) listens (0A); a connection to it as a test would be an error in Tinyproxy's log every time
      until grep -qs ':0C38 [0-9A-F]*:0000 0A ' /proc/net/tcp /proc/net/tcp6; do
        tries=$((tries + 1))
        kill -0 "$pid" 2>/dev/null && [ $tries -lt 100 ] || { stop; break; }
        sleep 0.05
      done
      [ -z "$pid" ] || said=ok
    fi
  fi
  [ $said = ok ] || echo "git-proxy ($role): the list is wrong or over, or Tinyproxy didn't start: nothing is open" >&2
  echo "$n $said" > /run/proxy/out/taken.new && mv /run/proxy/out/taken.new /run/proxy/out/taken
}
follow() {
  [ -r /run/proxy/in ] && [ -w /run/proxy/out ] ||
    { echo "git-proxy: $(id -u):$(id -g) must be able to read /run/proxy/in and to write /run/proxy/out" >&2; exit 1; }
  set +e # from here on, whatever fails leaves it closed until the next list
  pid='' have=''
  trap 'stop; exit 0' TERM INT
  echo "git-proxy ($role): waiting for a list, nothing is open" >&2
  while :; do
    n=''
    [ ! -f /run/proxy/in/list ] || read -r n _ < /run/proxy/in/list
    if [ "$n" != "$have" ]; then
      stop
      have=$n
      [ -z "$n" ] || take
    elif [ -n "$pid" ]; then
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "git-proxy ($role): Tinyproxy died, nothing is open until the next list" >&2
        pid=''
      elif [ "$(date +%s)" -ge "$end" ]; then
        echo "git-proxy ($role): the time of list $n is over, nothing is open" >&2
        stop
      fi
    fi
    sleep 1 & wait $! # in the background, so the stop signal is heard at once
  done
}
case "$role" in
  clone | cloud | fetch) follow ;;
  feedback | ai) ;;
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
else # feedback
  echo "^api\\.github\\.com:443\$" > /tmp/filter
  allow=api.github.com:443
  forge BERITE_GITLAB_URL "${BERITE_GITLAB_URL:-https://gitlab.com}"
  [ -z "${BERITE_GITEA_URL:-}" ] || forge BERITE_GITEA_URL "$BERITE_GITEA_URL" # off unless set: no public default
  [ -z "${BERITE_OPENPROJECT_URL:-}" ] || forge BERITE_OPENPROJECT_URL "$BERITE_OPENPROJECT_URL"
  [ -z "${BERITE_CHAT_URL:-}" ] || forge BERITE_CHAT_URL "$BERITE_CHAT_URL"
  [ -z "${BERITE_TAIGA_URL:-}" ] || forge BERITE_TAIGA_URL "$BERITE_TAIGA_URL"
fi
config
case "$role" in
  ai) echo "git-proxy (ai): allow ${allow:-nothing (BERITE_AI_BASE_URL is empty)}, nothing else" >&2 ;;
  *) echo "git-proxy ($role): allow CONNECT $allow, nothing else" >&2 ;;
esac
exec tinyproxy -d -c /tmp/tinyproxy.conf
