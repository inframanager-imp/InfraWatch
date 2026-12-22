# AKS pod logs — setup runbook

How to let InfraWatch read pod logs from an Azure Kubernetes Service (AKS)
cluster. InfraWatch talks to the cluster's API server directly with a bearer
token — it stores no kubeconfig, and the only secret it ever persists (a
ServiceAccount token, in method A) is encrypted at rest.

## Which method?

Pick by whether the cluster has **Azure AD integration** enabled. Check:

```bash
az aks show -g "$RESOURCE_GROUP" -n "$CLUSTER" --query "aadProfile" -o tsv
```

- **Empty / `null`** → no Azure AD → **Method A: ServiceAccount token.** This is
  the common case for a plain AKS cluster, and what `CA-UAT-AKS` / `CA-PROD-AKS`
  use. Start at section A below.
- **Non-empty** → AAD-integrated → **Method B: Azure AD service principal**
  (sections 1–5). Slightly less setup per cluster if you have many AAD clusters.

Both are read-only and least-privilege. Fill in the three variables, then follow
the method your cluster needs.

```bash
# Fill these in:
SUBSCRIPTION_ID="00000000-0000-0000-0000-000000000000"
RESOURCE_GROUP="rg-aks-prod"
CLUSTER="aks-prod"

az account set --subscription "$SUBSCRIPTION_ID"
```

---

## Method A — ServiceAccount token (non-AAD clusters)

No Azure AD, no service principal, no backend env vars. You create a read-only
ServiceAccount **inside** the cluster and paste its token into the form. The
cluster must allow local accounts (`disableLocalAccounts: false`, the default).

### A1. Get admin kubeconfig (per cluster)

```bash
az aks get-credentials -g "$RESOURCE_GROUP" -n "$CLUSTER" --admin --file ./admin.kubeconfig
export KUBECONFIG=./admin.kubeconfig
```

### A2. Create the read-only ServiceAccount + a non-expiring token (per cluster)

Grants get/list on pods, pod logs and namespaces cluster-wide — nothing else
(no secrets, no write):

```bash
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata: { name: infrawatch-logs, namespace: kube-system }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: infrawatch-logs-reader }
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "namespaces"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: infrawatch-logs-reader }
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: infrawatch-logs-reader
subjects:
  - kind: ServiceAccount
    name: infrawatch-logs
    namespace: kube-system
---
apiVersion: v1
kind: Secret
metadata:
  name: infrawatch-logs-token
  namespace: kube-system
  annotations: { kubernetes.io/service-account.name: infrawatch-logs }
type: kubernetes.io/service-account-token
EOF

# Print the token — this is what goes in the form's "ServiceAccount token" field:
kubectl -n kube-system get secret infrawatch-logs-token -o jsonpath='{.data.token}' | base64 -d; echo
```

> The Secret of type `service-account-token` gives a **non-expiring** token, so
> you set it once. `kubectl create token infrawatch-logs -n kube-system` is the
> short-lived alternative (expires, so not suitable here).

### A3. Get the API server URL and CA (per cluster)

```bash
# API server URL — prefix https:// and append :443
echo "https://$(az aks show -g "$RESOURCE_GROUP" -n "$CLUSTER" --query fqdn -o tsv):443"

# CA certificate (PEM) — paste the whole block, BEGIN/END lines included
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d
```

### A4. Clean up and register

```bash
unset KUBECONFIG
rm -f ./admin.kubeconfig
```

In the UI: **Kubernetes logs → + Add cluster** (admin only), **Auth method =
Service account token**, then:

| Field | Value |
|---|---|
| Cluster name | any label, e.g. `ca-uat` |
| API server URL | from A3 (`https://….azmk8s.io:443`) |
| Cluster CA certificate | the PEM block from A3 |
| ServiceAccount token | the token from A2 |

Saving runs a connection check. Green = token + RBAC + CA all work. Then pick a
namespace → pod → container to tail. Repeat A1–A4 per cluster (each cluster has
its own CA and token). No backend restart or migration is needed to add a
token-mode cluster.

---

## Method B — Azure AD service principal (AAD-integrated clusters)

Only for clusters with Azure AD integration. Do this once per environment (the
service principal), then once per cluster (RBAC + registration).

**Prerequisites**
- The AKS cluster has **Azure AD integration enabled** (`--enable-aad`). A
  cluster using only local accounts will not accept the AAD token this uses —
  use Method A instead.
- You have the Azure CLI (`az`) logged in with rights to create a service
  principal and assign roles: `az login`.
- You can set environment variables on the InfraWatch backend host.

---

## 1. Create the service principal (once per environment)

```bash
az ad sp create-for-rbac --name "infrawatch-aks-reader"
```

Output looks like:

```json
{
  "appId":    "11111111-1111-1111-1111-111111111111",   // -> AZURE_CLIENT_ID
  "password": "a-long-secret-value",                     // -> AZURE_CLIENT_SECRET
  "tenant":   "22222222-2222-2222-2222-222222222222"     // -> AZURE_TENANT_ID
}
```

Keep `password` safe — Azure shows it once. Save the three values; they go into
the backend environment in step 4.

```bash
APP_ID="11111111-1111-1111-1111-111111111111"   # paste appId from above
```

> Reusing an existing principal is fine — skip the create and just set `APP_ID`.

---

## 2. Grant it read access on the cluster (once per cluster)

Pick the option that matches how the cluster does authorization.

### Option A — Azure RBAC cluster (recommended if enabled)

For clusters created with `--enable-azure-rbac`. One role assignment, scoped to
the cluster, read-only, excludes secrets:

```bash
CLUSTER_ID=$(az aks show -g "$RESOURCE_GROUP" -n "$CLUSTER" --query id -o tsv)

az role assignment create \
  --assignee "$APP_ID" \
  --role "Azure Kubernetes Service RBAC Reader" \
  --scope "$CLUSTER_ID"
```

### Option B — Kubernetes RBAC cluster (AAD, no Azure RBAC)

Bind the principal to a read-only ClusterRole inside the cluster. The subject
name is the principal's **object id** (not the app id):

```bash
SP_OBJECT_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv)

# You need cluster-admin to apply this once:
az aks get-credentials -g "$RESOURCE_GROUP" -n "$CLUSTER" --admin --file ./kubeconfig.admin
export KUBECONFIG=./kubeconfig.admin

kubectl apply -f - <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: infrawatch-log-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "namespaces"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: infrawatch-log-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: infrawatch-log-reader
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: "$SP_OBJECT_ID"
EOF

unset KUBECONFIG
rm -f ./kubeconfig.admin
```

---

## 3. Get the API server URL and CA certificate (per cluster)

These two go into the cluster registration form.

```bash
# API server URL — prefix https:// and append :443
echo "https://$(az aks show -g "$RESOURCE_GROUP" -n "$CLUSTER" --query fqdn -o tsv):443"

# CA certificate (PEM) — paste the whole block, BEGIN/END lines included
az aks get-credentials -g "$RESOURCE_GROUP" -n "$CLUSTER" --file ./kc.tmp --overwrite-existing >/dev/null
grep 'certificate-authority-data' ./kc.tmp | awk '{print $2}' | base64 -d
rm -f ./kc.tmp
```

The CA output starts with `-----BEGIN CERTIFICATE-----` and ends with
`-----END CERTIFICATE-----`. Copy it verbatim.

---

## 4. Set the backend environment (once per environment)

Put the three values from step 1 into the InfraWatch backend's `.env`:

```bash
AZURE_TENANT_ID=22222222-2222-2222-2222-222222222222
AZURE_CLIENT_ID=11111111-1111-1111-1111-111111111111
AZURE_CLIENT_SECRET=a-long-secret-value
```

`docker-compose.yml` already passes these to the backend container. Recreate it
so they take effect:

```bash
sudo docker compose up -d backend
```

> **A second tenant / principal:** if one cluster needs a different principal,
> add suffixed variables — `AZURE_TENANT_ID_PROD`, `AZURE_CLIENT_ID_PROD`,
> `AZURE_CLIENT_SECRET_PROD` — to **both** `.env` and the backend `environment:`
> block in `docker-compose.yml`, then set that cluster's **Credential ref** to
> `PROD`. A single principal granted Reader on several clusters needs none of
> this.

---

## 5. Register the cluster in InfraWatch

In the UI: **Kubernetes logs → + Add cluster** (admin only), **Auth method =
Azure AD service principal**. Fill in:

| Field | Value |
|---|---|
| Cluster name | any label, e.g. `aks-prod` |
| API server URL | from step 3 (`https://….azmk8s.io:443`) |
| Cluster CA certificate | the PEM block from step 3 |
| Azure subscription ID | `$SUBSCRIPTION_ID` |
| Resource group | `$RESOURCE_GROUP` |
| AKS cluster name | `$CLUSTER` |
| Credential ref | blank (or `PROD` if you set suffixed vars in step 4) |

Saving runs a connection check automatically. Green = the token, RBAC and CA all
work. Then pick a namespace → pod → container to start tailing.

Grant non-admin users access per cluster the same way AWS log accounts are
granted (default-deny: a read-only user sees no cluster until granted one).

---

## Troubleshooting

The check and the log endpoints return the cluster's own words. Common ones:

| Message | Cause | Fix |
|---|---|---|
| `No ServiceAccount token is stored … (or it could not be decrypted)` | token field left blank, or `jwt_secret` was rotated | edit the cluster and paste the token again (A2) |
| `Azure credentials are not configured: set AZURE_…` | (Method B) env vars missing in the container | step 4, then recreate backend |
| `Azure AD token request failed` | (Method B) wrong tenant/app/secret, or secret expired | re-check step 1 values; rotate the secret if expired |
| `Unauthorized (401) — the cluster rejected the token` | token truncated/expired, or (Method B) cluster isn't AAD-integrated | re-paste the whole token (A2); for B, confirm `--enable-aad` |
| `Forbidden (403) — … lacks RBAC` | role/binding not applied or wrong subject | redo the RBAC step (A2, or B step 2 — object id, not app id) |
| `Could not reach the cluster API server` | wrong/unreachable API server URL | re-copy the API URL (https://…:443), check the cluster is running |
| `TLS verification failed` / `has no CA certificate set` | wrong, truncated or missing CA | re-copy the full PEM, BEGIN/END included |
