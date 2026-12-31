---
revision_date: 2026-12-30
---

# Monitoring with Prometheus

Prometheus can read Berite's totals at `/metrics`: open problems, scans, the worker's last sign of life and the age of the vulnerability data. The names of your repositories, images and accounts are never in it. `/metrics` is off until you set `BERITE_METRICS_TOKEN`.

## Turn it on

1. Put a new token in `.env`. It must differ from `BERITE_API_TOKEN` if you still have one, from your webhook secrets and from `BERITE_CHAT_COMMAND_TOKEN`, or the api doesn't start:

    ```sh
    sed -i '/^BERITE_METRICS_TOKEN=/d' .env
    echo "BERITE_METRICS_TOKEN=$(openssl rand -hex 32)" >> .env
    ```

2. Restart the api with it:

    - **Docker Compose:** run `docker compose up -d api`.
    - **Helm:** replace Secret `berite-env` and restart the api, as in [Change a secret](helm/settings.md#change-a-secret). If you set `api.ingressFrom`, add Prometheus to that list too. The entry opens all of port 8080 to it, not only `/metrics`, so name its pods as well as its namespace. The pod label is an example, `kubectl get pods --show-labels` shows yours:

        ```yaml
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
          podSelector: {matchLabels: {app.kubernetes.io/name: prometheus}}
        ```

        If you take Prometheus off the list again, restart the api (`kubectl -n berite rollout restart deployment/berite-api`): a connection that is already open stays open until then.

3. Check the answer. With Helm, keep the [port forward](helm/install.md#8-open-the-app) running for this:

    ```console
    $ token=$(sed -n 's/^BERITE_METRICS_TOKEN=//p' .env)
    $ curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/metrics | grep '^berite_scans'
    berite_scans{status="queued"} 0
    berite_scans{status="running"} 0
    berite_scans{status="done"} 2
    berite_scans{status="failed"} 0
    berite_scans{status="canceled"} 0
    ```

    `404` means that the api has no metrics token, `401` that yours is wrong.

## Let Prometheus read it

1. Put the token, and nothing else, in a file that only Prometheus' user can read, here `/etc/prometheus/berite-token`. In the official image, that user is `65534`.
2. Add this to `prometheus.yml`:

    ```yaml
    rule_files:
      - berite-rules.yml

    scrape_configs:
      - job_name: berite
        authorization:
          credentials_file: /etc/prometheus/berite-token
        static_configs:
          - targets: ["127.0.0.1:8080"]
    ```

3. Change the target if Prometheus doesn't run on Berite's server:

    - **In a container on that server:** keep `127.0.0.1:8080` and give the container the host's network (`--network host`).
    - **On another machine:** use your [reverse proxy](security.md#reverse-proxy), for example `berite.example.org`, and add `scheme: https` to the job.
    - **In the same Kubernetes cluster:** use the Service, `berite-api.berite.svc:8080` if Berite's namespace is `berite`.

4. Save the [alerts](#three-alerts) as `berite-rules.yml` next to `prometheus.yml`, check both files, then restart Prometheus:

    ```console
    $ promtool check config /etc/prometheus/prometheus.yml
    Checking /etc/prometheus/prometheus.yml
      SUCCESS: 1 rule files found
     SUCCESS: /etc/prometheus/prometheus.yml is valid prometheus config file syntax

    Checking /etc/prometheus/berite-rules.yml
      SUCCESS: 3 rules found
    ```

We tried the scrape and the alerts with Prometheus 3.17.0, outside Kubernetes and in the same cluster as a Berite installed with Helm.

## The numbers

| Name | Meaning | Labels |
|---|---|---|
| `berite_open_problems` | Open problems | `kind`, `severity` |
| `berite_scans` | Scans since the install | `status` |
| `berite_worker_last_seen_timestamp_seconds` | When the worker last gave a sign of life, which it does every 30 seconds | none |
| `berite_vulndb_updated_timestamp_seconds` | When the [vulnerability data](vulnerability-data.md) was last updated | none |
| `berite_vulndb_max_age_seconds` | How old that data may be before scans fail (`BERITE_VULNDB_MAX_AGE`) | none |
| `berite_build_info` | Always 1; the label says which version runs | `version` |

The labels have these values:

- `kind`: `secret`, `dependency`, `iac`, `license`, `dast`, `sast`, `cloud`, `crypto`
- `severity`: `critical`, `high`, `medium`, `low`, `info`
- `status`: `queued`, `running`, `done`, `failed`, `canceled`

Problems are counted as in the app: one for each row in [Findings](../use/findings.md), at its highest severity. A number that Berite doesn't know is left out, never 0.

## Three alerts

These rules go into `berite-rules.yml`:

```yaml
groups:
  - name: berite
    rules:
      - alert: BeriteWorkerSilent
        expr: >-
          time() - berite_worker_last_seen_timestamp_seconds > 120
          or absent(berite_worker_last_seen_timestamp_seconds)
        for: 5m
        annotations:
          summary: Berite's worker shows no sign of life, or Prometheus can't read /metrics.
      - alert: BeriteVulnerabilityDataOld
        expr: >-
          time() - berite_vulndb_updated_timestamp_seconds > berite_vulndb_max_age_seconds
          or berite_vulndb_max_age_seconds unless berite_vulndb_updated_timestamp_seconds
        annotations:
          summary: Berite's vulnerability data is too old or missing, so scans fail. Run dbupdate.
      - alert: BeriteNewCriticalProblem
        expr: >-
          berite_open_problems{severity="critical"}
          > min_over_time(berite_open_problems{severity="critical"}[1h])
        annotations:
          summary: "New critical problem in Berite: {{ $labels.kind }}, now {{ $value }} open."
```

- **`BeriteWorkerSilent`** fires about 7 minutes after the worker's last sign of life. It also fires when `/metrics` doesn't answer, because the other two alerts can't fire then.
- **`BeriteVulnerabilityDataOld`** ends by itself after the next complete [update](vulnerability-data.md#run-it).
- **`BeriteNewCriticalProblem`** fires for each kind whose number went up, and ends an hour later. To see the problem, open **Findings** and select **Critical**.

Prometheus shows the alerts on its **Alerts** page. To get them as messages, connect an Alertmanager.
