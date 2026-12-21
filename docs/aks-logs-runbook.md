# AKS pod logs — setup runbook

How to let InfraWatch read pod logs from an Azure Kubernetes Service (AKS)
cluster. InfraWatch authenticates with an Azure AD **service principal** and
talks to the cluster's API server directly with a short-lived token — it stores
no kubeconfig and no secret in its database.

Do this once per environment (the service principal), then once per cluster
(RBAC + registration). Every command is copy-paste; fill in the three variables
at the top.

**Prerequisites**
- The AKS cluster has **Azure AD integration enabled** (`--enable-aad`). A
  cluster using only local accounts will not accept the AAD token this uses.
- You have the Azure CLI (`az`) logged in with rights to create a service
  principal and assign roles: `az login`.
- You can set environment variables on the InfraWatch backend host.

```bash
# Fill these in:
SUBSCRIPTION_ID="00000000-0000-0000-0000-000000000000"
RESOURCE_GROUP="rg-aks-prod"
CLUSTER="aks-prod"

az account set --subscription "$SUBSCRIPTION_ID"
```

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

In the UI: **Kubernetes logs → + Add cluster** (admin only). Fill in:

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
| `Azure credentials are not configured: set AZURE_…` | env vars missing in the container | step 4, then recreate backend |
| `Azure AD token request failed` | wrong tenant/app/secret, or secret expired | re-check step 1 values; rotate the secret if expired |
| `Unauthorized (401) — the Azure AD token was rejected` | cluster isn't AAD-integrated, or wrong API server | confirm `--enable-aad`; re-copy the API URL (step 3) |
| `Forbidden (403) — … lacks RBAC` | role/binding not applied or wrong subject | redo step 2 (object id, not app id, for Option B) |
| `has no CA certificate set` | CA field left blank | paste the PEM from step 3 |
| TLS / certificate verify errors | wrong or truncated CA | re-copy the full PEM, BEGIN/END included |
