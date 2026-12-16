# Dedicated Single-Tenant Enterprise VPC Deployment

> **Provisioning Policy:** Do **not** keep idle per-tenant containers running speculatively. Spin up a dedicated instance **only** after an Enterprise customer signs an annual Managed Hosting / Dedicated VPC agreement covering infrastructure + vendor margin.

## Components Bundled

1. **`agent-defense-hub`** (`fleet/src/agent-defense-hub.ts`) — Isolated single-tenant control plane with OIDC/SAML SSO, Ed25519 `.ritualrules` policy signing, and Splunk/Datadog/CEF SIEM shipping.
2. **`DBShield` Wire Proxy** (`ghcr.io/ritualdev-lab/dbshield:0.2.3`) — Enforces SQL `STRICT` tier guardrails and routes approval events directly to the tenant hub.
3. **`SkillPrism` Redis** (`redis:7.4-alpine`) — Isolated per-tenant context compaction cache.
4. **Kubernetes Option (`agentshield-helm`)** — Use [`values-dedicated-vpc.yaml`](https://github.com/RitualDev-Lab/agentshield-helm/blob/main/charts/agentshield/values-dedicated-vpc.yaml) for AWS EKS / OCI OKE / GKE air-gapped cluster deployments.

## Option A — Docker Compose (OCI Ampere / AWS EC2 / Dedicated VM)

```bash
cp .env.dedicated.example .env.dedicated
# Populate HUB_ENROLL_TOKEN, OIDC_ISSUER_URL, OIDC_CLIENT_ID, and UPSTREAM_DB_HOST
docker compose --env-file .env.dedicated -f docker-compose.dedicated.yml up -d
```

## Option B — Dedicated Fly.io App (Per Customer)

```bash
flyctl apps create "<tenant>-ritual-hub"
flyctl secrets set -a "<tenant>-ritual-hub" OIDC_ISSUER_URL="..." OIDC_CLIENT_ID="..."
flyctl deploy --config fly.dedicated.toml -a "<tenant>-ritual-hub" --dockerfile ../agent-defense-hub/Dockerfile ..
```

## Option C — Kubernetes (`agentshield-helm`)

```bash
helm upgrade --install agentshield ../helm/agentshield \
  -f ../../agentshield-helm/charts/agentshield/values-dedicated-vpc.yaml \
  --set engine.auditSecret="$AUDIT_SECRET" \
  --set daemonset.authToken="$HUB_ENROLL_TOKEN"
```
