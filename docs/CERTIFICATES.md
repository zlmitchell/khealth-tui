# Certificate expiry

khealth reads certificate expiry from three places. Each one catches something the others miss.

| Source | What it sees | Needs |
|---|---|---|
| **Files over SSH** (config tier) | every certificate file on the node: rke2/k3s `server/tls/` (with `etcd/`, `kube-controller-manager/`, `kube-scheduler/`) and `agent/`; kubeadm `/etc/kubernetes/pki/` (with `etcd/`), the client certificates embedded in `admin.conf`, `super-admin.conf`, `controller-manager.conf`, `scheduler.conf` and `kubelet.conf`, and `/var/lib/kubelet/pki/` | SSH |
| **Served certificates** (TLS handshake) | the certificate each node's kubelet presents (10250, or the port the Node reports), and on control-plane nodes the apiserver's and rke2's supervisor's (9345): what clients actually get, including a renewal on disk that the process has not loaded | network reach from khealth to the nodes; `perf.served_certs` (on by default) |
| **The apiserver's client certificate histogram** (`apiserver_client_certificate_expiration_seconds`) | how long the client certificate of each request the apiserver authenticated had left: also certificates that exist on no node, such as a kubeconfig copied into an Argo CD cluster secret | the token may read `/metrics` |

Thresholds: critical at 7 days or less (or expired), warning within `thresholds.cert_expiry_warn` (30 days by default). The Nodes tab's CERT column is the time left on each node's first certificate to expire; Enter on a node lists every certificate with its source (`file` or `served`).

What is not checked: etcd's ports. etcd demands a client certificate, so each handshake would be logged as a rejected connection; its certificates are read from disk over SSH.

## A client still using an old certificate (KubeClientCertificateExpiration)

rke2 and k3s renew their certificates on start once they are within 120 days of expiry (`rke2 certificate rotate` renews them at once); kubeadm renews them with `kubeadm certs renew`. A copy made before the renewal does not follow it: a kubeconfig built from `/etc/rancher/rke2/rke2.yaml` and stored in an Argo CD cluster secret, in a CI variable or on a workstation keeps the old certificate until it expires, and then that client loses access.

Every request made with such a copy lands in the apiserver's `apiserver_client_certificate_expiration_seconds` histogram. That histogram is what the `KubeClientCertificateExpiration` alert (kubernetes-mixin, kube-prometheus-stack) fires on, and what khealth's `client-certificates` finding reads. Neither says which client it is. The audit log does: every request authenticated with a client certificate carries the certificate's fingerprint in `user.extra["authentication.kubernetes.io/credential-id"]` as `X509SHA256=<sha256>` (Kubernetes 1.34 records it; older releases may not).

### 1. Who uses the super-admin credentials, from where, and with which certificate

Run this as root on every server node: each apiserver writes its own audit log.

```bash
L=/var/lib/rancher/rke2/server/logs; T=/var/lib/rancher/rke2/server/tls
jq -r 'select(.stage == "ResponseComplete")
  | select(((.user.groups // []) + (.impersonatedUser.groups // [])) | index("system:masters"))
  | select(any(.sourceIPs[]?; . != "127.0.0.1" and . != "::1"))
  | [.user.username, (.impersonatedUser.username // "-"), (.sourceIPs | join(",")), (.userAgent // "-"),
     ((.user.extra["authentication.kubernetes.io/credential-id"] // ["-"]) | join(",")), .requestReceivedTimestamp] | @tsv' \
  $L/audit*.log \
| awk -F'\t' 'NR == FNR {cur[$1] = $2; next}
    {k = $1"\t"$2"\t"$3"\t"$4"\t"$5; n[k]++
     if (!(k in f) || $6 < f[k]) f[k] = $6; if ($6 > l[k]) l[k] = $6
     c[k] = ($5 in cur) ? "current:" cur[$5] : "NOT-CURRENT"}
    END {for (k in n) print n[k] "\t" f[k] "\t" l[k] "\t" c[k] "\t" k}' \
  <(for f in $T/client-*.crt; do
      printf 'X509SHA256=%s\t%s\n' "$(openssl x509 -in "$f" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)" "$(basename "$f")"
    done) - \
| sort -rn
```

- **Super-admin** is anyone in `system:masters`, the group that bypasses RBAC. On rke2 that is `system:admin` (the `rke2.yaml` certificate), `system:apiserver` and `system:rke2-supervisor`; the last two only ever connect over loopback, which the filter drops. Impersonating a member counts too.
- **Columns:** requests, first seen, last seen, whether the certificate is one rke2 holds now, user, impersonated user, source IPs, user agent, certificate fingerprint.
- **`NOT-CURRENT`** is a certificate that none of the node's current `client-*.crt` files match: a copy made before the last renewal. On a multi-server cluster each server may hold its own `client-admin.crt`, so check the fingerprint against the other servers before calling it stale.
- Rotated logs (`audit-<time>.log`) are included: about 13 s for 1.1 GB.
- For k3s use `/var/lib/rancher/k3s/server/...` and the `--audit-log-path` you configured; for kubeadm the apiserver's `--audit-log-path` and `/etc/kubernetes/pki/*.crt`. The query returns nothing unless the audit policy logs these requests at `Metadata` or above.

Example from the lab: a workstation kubeconfig copied in February kept the certificate that expires on 2027-02-07, while rke2 had renewed its own to 2027-10-21 in October:

```
256  2026-12-08T19:38:11Z  2026-12-08T19:39:45Z  NOT-CURRENT  system:admin  -  10.0.0.225  scandrive.exe/v0.0.0 (windows/amd64) ...  X509SHA256=c89747b0...
```

### 2. Which Argo CD clusters authenticate with a client certificate, and which one

Run this against the cluster Argo CD runs in:

```bash
kubectl -n argocd get secret -l argocd.argoproj.io/secret-type=cluster -o json \
| jq -r '.items[] | (.data.config | @base64d | fromjson) as $c
    | [.metadata.name, (.data.server | @base64d), ($c.tlsClientConfig.certData // "-"),
       (if $c.bearerToken then "bearer token" elif $c.execProviderConfig then "exec plugin" else "none" end)] | @tsv' \
| while IFS=$'\t' read -r name server cert auth; do
    if [ "$cert" = "-" ]; then echo "$name  $server  no client cert ($auth)"; continue; fi
    pem=$(printf '%s' "$cert" | base64 -d)
    end=$(printf '%s\n' "$pem" | openssl x509 -noout -enddate | cut -d= -f2)
    fp=$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
    echo "$name  $server  expires $end  X509SHA256=$fp"
  done
```

A fingerprint printed here that query 1 shows as `NOT-CURRENT` is the Argo CD cluster behind the alert. (Tested against a mock cluster secret; the lab has no Argo CD.)

### Fix

- **Argo CD:** register the cluster with a ServiceAccount token instead of the admin certificate. `argocd cluster add <context>` creates an `argocd-manager` ServiceAccount, its ClusterRole and a token in the target cluster; the token does not expire with rke2's certificates. Delete the old cluster secret afterwards.
- **Any other copy:** fetch the kubeconfig again (`khealth --bootstrap-kubeconfig user@server` does that), or better, give the client its own credentials rather than the admin certificate.
- Re-copying `rke2.yaml` after every renewal also works, until the next renewal.

### How khealth reports it

The `client-certificates` finding (Security) reads the histogram from the apiserver khealth talks to, at most every 15 minutes. The first read only has the counts since that apiserver started, so the finding says "since the apiserver started 2d ago" and is a warning (critical when a certificate had 7 days or less). Later reads also compare with the previous one: while such a certificate is still in use, the requests since the previous read decide warning or critical and the finding says how many there were; when none used it since the previous read, the finding drops to info, as the client may already be fixed. Behind a load balancer two reads can come from different apiservers; khealth then does not compare them (the process start time differs) and reports the counts since start again.
