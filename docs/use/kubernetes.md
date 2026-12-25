---
revision_date: 2026-12-25
---

# Kubernetes clusters

A cluster scan checks how a running Kubernetes cluster is set up: privileged containers, workloads that run as root, accounts with admin rights, namespaces without network rules. Berite runs [Kubescape](https://github.com/kubescape/kubescape) 4.0.23 against the cluster's API with a **read-only** token and three of its rule sets: NSA/CISA hardening, MITRE ATT&CK and Kubescape's own cluster set.

Each failed check on an object becomes a `cloud` finding with the object, cluster, namespace, a fix and the settings to change. Passed checks are only counted.

To check manifests, Helm charts and Kustomize files before they reach a cluster, scan the [repository](repositories/index.md) instead.

## Give Berite read-only access

Apply the account that ships with Berite to the cluster you want scanned. It need not be the one Berite runs on.

```sh
kubectl apply -f deploy/kubernetes/cluster-scan.yaml
```

This creates the namespace `berite-scan` with a service account that may only `list` what the checks read: workloads, services, network rules, roles and their bindings, nodes, webhooks and ConfigMaps. It can't list Secrets, and it can't change anything.

!!! warning "What the account can see"
    Listing a workload shows its environment variables, and listing ConfigMaps shows their content. Passwords written there in plain text are visible to the scanner. Berite never stores them: it keeps the check, the object's name and the setting to change, and deletes the scanner's report after the scan.

Save its token and the cluster's CA certificate:

```sh
umask 077
kubectl -n berite-scan get secret berite-scan-token -o jsonpath='{.data.token}' | base64 -d > k8s-token
kubectl -n berite-scan get secret berite-scan-token -o jsonpath='{.data.ca\.crt}' | base64 -d > k8s-ca.pem
```

The token has no end date. To revoke it, delete the Secret:

```sh
kubectl -n berite-scan delete secret berite-scan-token
```

## Turn it on

=== "Docker Compose"

    1. Move both files to a folder of the server, owned by `SCAN_UID`, and run `chmod 0400` on the token.
    2. Set the four values in `.env`:

        ```sh
        BERITE_K8S_URL=https://10.0.0.5:6443
        BERITE_K8S_CLUSTER=production
        BERITE_K8S_TOKEN_FILE=/etc/berite/k8s-token
        BERITE_K8S_CA_FILE=/etc/berite/k8s-ca.pem
        ```

    3. Add `cloud` to `COMPOSE_PROFILES`. This adds the scanner's image and starts `cloud-proxy`, its only way out.
    4. Run `docker compose up -d`.

=== "Kubernetes (Helm)"

    1. Add both files to the Secret `berite-files`, with every file it already holds, see [Add a file](../run/helm/settings.md#add-a-file).
    2. Set the values and upgrade. For the cluster Berite itself runs on:

        ```yaml
        cloud:
          enabled: true
          providers: [kubernetes]
          k8sURL: https://kubernetes.default.svc
          k8sCluster: production
        files:
          k8sToken: true
          k8sCA: true
        ```

The URL is the address `kubectl` uses, on a managed cluster too: `kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'`.

`BERITE_K8S_CLUSTER` is a name you choose. Findings are kept under it, so don't change it later.

Then open **Scans** in the app, pick **Kubernetes cluster** and select **Start scan**. Or use the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"cloud":"kubernetes"}' http://127.0.0.1:8080/v1/scans
```

## What you should know

- One cluster per Berite. The worker takes one set of the four settings.
- Berite writes the scanner's kubeconfig itself and never takes yours, because a kubeconfig can name a program to run or turn certificate checks off.
- What the scanner can reach. Kubescape runs in the same sandbox as the other scanners. Its only exit is `cloud-proxy`, which lets through exactly the host and port of `BERITE_K8S_URL`. It sends nothing to Kubescape's own service.
- Checks that don't run, or run without part of the cluster's API, show up as [coverage gaps](coverage-gaps.md), and their open findings stay open. The kubelet's own settings need an agent on each node, which Berite does not install. Four control plane checks ask the API of a managed cluster (EKS, GKE, AKS), which a cluster scan does not use.
- No CIS benchmark. Most of its checks read files on the nodes, which needs that same agent.
- Muted results are parts of Kubernetes that need what a rule forbids. The list is Kubescape's own.
- A cluster scan has no waiting time between runs, so you can scan again right after a fix.

!!! note "Tested on"
    A one-node MicroK8s 1.37 cluster, with Berite installed on it by Helm. EKS, GKE, AKS and OKE clusters made with the [floci](https://github.com/floci-io) emulators, with Berite on Docker Compose. The emulators run k3s behind each cloud's API: a real managed cluster is not tested yet.
