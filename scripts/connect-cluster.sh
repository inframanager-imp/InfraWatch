#!/usr/bin/env bash
#
# connect-cluster.sh — one-command onboarding of an AKS or EKS cluster into
# InfraWatch for read-only log streaming.
#
# It creates a read-only ServiceAccount in the cluster, fetches the token + CA
# cert + API-server endpoint, and registers the cluster with InfraWatch over
# its API (auth_mode=token). The ServiceAccount token is sent straight to the
# API over HTTPS and is never printed.
#
# Run it where you have cluster-admin + the cloud CLI (Azure Cloud Shell /
# AWS CloudShell are easiest). Requires: kubectl, jq, curl, and az (AKS) or
# aws (EKS).
#
# Examples:
#   # AKS
#   ./connect-cluster.sh --cloud azure \
#       --resource-group CA-UAT-AKS-uat-rg --cluster CA-UAT-AKS-uat \
#       --subscription 2188c761-... \
#       --infrawatch-url https://infrawatch.prismxai.com/api \
#       --iw-user admin@infrawatch.local
#
#   # EKS
#   ./connect-cluster.sh --cloud aws \
#       --region us-east-1 --cluster eks-prod \
#       --infrawatch-url https://infrawatch.prismxai.com/api \
#       --iw-token "$IW_TOKEN"
#
# InfraWatch auth (pick one):
#   --iw-token <jwt>        an admin JWT you already have, OR
#   --iw-user <email>       log in as this admin; password from $IW_PASSWORD
#                           (or prompted if a terminal is attached)
#
set -euo pipefail

SA_NS="kube-system"
SA_NAME="infrawatch-logs"
SECRET_NAME="infrawatch-logs-token"

CLOUD="" CLUSTER="" NAME="" RG="" SUB="" REGION=""
IW_URL="" IW_USER="" IW_TOKEN=""
IW_PASS="${IW_PASSWORD:-}"

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not installed."; }

usage() { sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --cloud)           CLOUD="$2"; shift 2;;
    --cluster)         CLUSTER="$2"; shift 2;;
    --name)            NAME="$2"; shift 2;;
    --resource-group|-g) RG="$2"; shift 2;;
    --subscription)    SUB="$2"; shift 2;;
    --region)          REGION="$2"; shift 2;;
    --infrawatch-url)  IW_URL="$2"; shift 2;;
    --iw-user)         IW_USER="$2"; shift 2;;
    --iw-token)        IW_TOKEN="$2"; shift 2;;
    -h|--help)         usage 0;;
    *) die "unknown argument: $1 (try --help)";;
  esac
done

# ---- validate inputs -------------------------------------------------------
need kubectl; need jq; need curl
[ -n "$CLOUD" ]   || die "--cloud azure|aws is required"
[ -n "$CLUSTER" ] || die "--cluster is required"
[ -n "$IW_URL" ]  || die "--infrawatch-url is required (e.g. https://host/api)"
IW_URL="${IW_URL%/}"                      # strip trailing slash
NAME="${NAME:-$CLUSTER}"                  # default display name = cluster name

case "$CLOUD" in
  azure)
    need az
    [ -n "$RG" ] || die "--resource-group is required for AKS"
    ;;
  aws)
    need aws
    [ -n "$REGION" ] || die "--region is required for EKS"
    ;;
  *) die "--cloud must be 'azure' or 'aws'";;
esac

if [ -z "$IW_TOKEN" ] && [ -z "$IW_USER" ]; then
  die "provide InfraWatch auth: --iw-token <jwt> or --iw-user <email>"
fi

# ---- 1. point kubectl at the cluster --------------------------------------
echo "==> Authenticating kubectl to the cluster..."
if [ "$CLOUD" = "azure" ]; then
  [ -n "$SUB" ] && az account set --subscription "$SUB"
  az aks get-credentials -g "$RG" -n "$CLUSTER" --admin --overwrite-existing >/dev/null
else
  aws eks update-kubeconfig --region "$REGION" --name "$CLUSTER" >/dev/null
fi

# ---- 2. create the read-only ServiceAccount + token ------------------------
echo "==> Applying read-only ServiceAccount '$SA_NAME'..."
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: { name: $SA_NAME, namespace: $SA_NS }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ${SA_NAME}-reader }
rules:
- apiGroups: [""]
  resources: ["pods", "pods/log", "namespaces"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ${SA_NAME}-reader }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: ${SA_NAME}-reader }
subjects:
- { kind: ServiceAccount, name: $SA_NAME, namespace: $SA_NS }
---
apiVersion: v1
kind: Secret
metadata:
  name: $SECRET_NAME
  namespace: $SA_NS
  annotations: { kubernetes.io/service-account.name: $SA_NAME }
type: kubernetes.io/service-account-token
EOF

# ---- 3. wait for the token controller to fill the secret -------------------
echo -n "==> Waiting for the token to be issued"
TOKEN=""
for _ in $(seq 1 20); do
  TOKEN="$(kubectl -n "$SA_NS" get secret "$SECRET_NAME" -o jsonpath='{.data.token}' 2>/dev/null | base64 -d 2>/dev/null || true)"
  [ -n "$TOKEN" ] && break
  echo -n "."; sleep 1
done
echo
[ -n "$TOKEN" ] || die "the ServiceAccount token was not populated in time."

# ---- 4. fetch CA cert + API server endpoint --------------------------------
CA_PEM="$(kubectl -n "$SA_NS" get secret "$SECRET_NAME" -o jsonpath='{.data.ca\.crt}' | base64 -d)"
API_SERVER="$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}')"
[ -n "$CA_PEM" ]    || die "could not read the cluster CA certificate."
[ -n "$API_SERVER" ] || die "could not determine the API server endpoint."
echo "==> API server: $API_SERVER"

# ---- 5. get an InfraWatch admin token --------------------------------------
if [ -z "$IW_TOKEN" ]; then
  if [ -z "$IW_PASS" ]; then
    if [ -t 0 ]; then
      read -rsp "InfraWatch password for $IW_USER: " IW_PASS; echo
    else
      die "set \$IW_PASSWORD or pass --iw-token (no terminal to prompt)."
    fi
  fi
  echo "==> Logging in to InfraWatch as $IW_USER..."
  IW_TOKEN="$(curl -fsS "$IW_URL/auth/login" \
      -H 'Content-Type: application/x-www-form-urlencoded' \
      --data-urlencode "username=$IW_USER" \
      --data-urlencode "password=$IW_PASS" | jq -r '.access_token // empty')"
  [ -n "$IW_TOKEN" ] || die "login failed — check the user/password and URL."
fi

# ---- 6. register the cluster (token sent via stdin, never in argv) ---------
echo "==> Registering '$NAME' with InfraWatch..."
BODY="$(jq -n \
  --arg name "$NAME" --arg cloud "$CLOUD" --arg api "$API_SERVER" \
  --arg ca "$CA_PEM" --arg tok "$TOKEN" \
  --arg region "$REGION" --arg sub "$SUB" --arg rg "$RG" --arg cl "$CLUSTER" '
  def nz: if . == "" then null else . end;
  {
    name: $name, cloud: $cloud, auth_mode: "token",
    api_server: $api, ca_cert: $ca, sa_token: $tok, enabled: true,
    region: ($region|nz), aws_account_id: null,
    eks_cluster_name: (if $cloud=="aws" then ($cl|nz) else null end),
    azure_subscription_id: ($sub|nz),
    azure_resource_group: ($rg|nz),
    aks_cluster_name: (if $cloud=="azure" then ($cl|nz) else null end),
    azure_credential_ref: null
  }')"

RESP="$(printf '%s' "$BODY" | curl -fsS -X POST "$IW_URL/kube-clusters" \
    -H "Authorization: Bearer $IW_TOKEN" -H 'Content-Type: application/json' \
    --data @-)"
CID="$(printf '%s' "$RESP" | jq -r '.id // empty')"
[ -n "$CID" ] || die "registration failed: $(printf '%s' "$RESP" | head -c 300)"

# ---- 7. verify the connection ----------------------------------------------
echo "==> Verifying the connection..."
CHK="$(curl -fsS -X POST "$IW_URL/kube-clusters/$CID/check" \
    -H "Authorization: Bearer $IW_TOKEN")"
OK="$(printf '%s' "$CHK" | jq -r '.last_check_ok // false')"
DETAIL="$(printf '%s' "$CHK" | jq -r '.last_check_detail // ""')"

if [ "$OK" = "true" ]; then
  echo "✅ Connected — '$NAME' ($CLOUD) is registered and reachable (cluster id $CID)."
else
  echo "⚠️  Registered '$NAME' (id $CID) but the connection check failed:"
  echo "    $DETAIL"
  echo "    Fix the issue, then re-check from InfraWatch (edit the cluster → Save)."
  exit 1
fi
