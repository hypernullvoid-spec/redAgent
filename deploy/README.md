# Deploying RedBlueAI Safeguard

Two deployment shapes, both giving the agent **durable Postgres state** so an
engagement (its checkpoints + the human-in-the-loop approval queue) survives a
restart and can be driven across replicas:

- **`docker-compose.yml`** — single host, quickest to stand up.
- **`k8s/`** — raw Kubernetes manifests (no Helm), one resource per file.

The agent is the *control process* only: orchestrator + authenticated HTTP
control plane. It never runs security tools in-process — it launches hardened,
short-lived tool containers/pods. All offensive capability stays gated by the
safety core (scope, approvals, non-destructive profile, kill switch, hash-chained
audit); durability does not widen authority.

## State backend selection

`settings.example.yaml` ships `state.backend: "${SAFEGUARD_STATE_BACKEND:-sqlite}"`:
sovereign SQLite + in-memory approvals by default, flipped to Postgres purely by
setting `SAFEGUARD_STATE_BACKEND=postgres` (both deployments do). The DSN is
read from `SAFEGUARD_DB_DSN` (a secret), never inlined in config. Needs the
`deploy` extra (`pip install '.[deploy]'`); the agent image already bakes it in.

---

## docker-compose

```bash
cd deploy
cat > .env <<'EOF'   # never commit this file
POSTGRES_PASSWORD=<strong-random>
SAFEGUARD_TOKEN_ALICE=<admin-token>
SAFEGUARD_TOKEN_BOB=<operator-token>
SAFEGUARD_TOKEN_CAROL=<approver-token>
SAFEGUARD_TOKEN_DAVE=<viewer-token>
EOF

# The ops-pinned, internet-less egress network the agent attaches tool
# containers to (owned by ops, declared external in compose):
docker network create --internal safeguard-egress   # once per host

docker compose up --build
curl -H "Authorization: Bearer $SAFEGUARD_TOKEN_ALICE" http://127.0.0.1:8080/whoami
```

**Trust tradeoff:** the agent bind-mounts the host Docker socket to spawn tool
containers — root-equivalent on the host. Acceptable only because the image is
ours and capability is already gated; harden with a socket-proxy / rootless
daemon for anything beyond a lab. Full note in `docker-compose.yml`.

---

## Kubernetes

Apply order (namespace → config/secrets → data → app):

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml         # settings + tools + ROE
kubectl apply -f k8s/initdb-configmap.yaml  # Postgres schema bootstrap
# Replace the placeholder Secret with real values first — see k8s/secret.yaml.
kubectl apply -f k8s/secret.yaml
kubectl apply -f k8s/postgres.yaml          # StatefulSet + headless Service + PVC
kubectl apply -f k8s/agent-deployment.yaml  # Deployment + runs PVC + ServiceAccount
kubectl apply -f k8s/agent-service.yaml     # ClusterIP (front with a TLS Ingress)
```

Notes:
- **Secrets are placeholders.** Source them from Vault (Agent Injector / External
  Secrets Operator) or a sealed secret in production; the raw `Secret` exists
  only to keep the manifest set self-contained.
- **Tool execution differs from compose.** There is no host Docker socket to
  mount. The production model is *pod-per-tool*: the agent creates in-scope tool
  Pods via the Kubernetes API under a tightly-scoped ServiceAccount, pinned to a
  NetworkPolicy (egress only to in-scope targets) and a **gVisor RuntimeClass**.
  That runner-launcher backend is future work; these manifests stand up the
  control plane + durable state today (single agent replica, `Recreate` rollout,
  until leader-election lands).
- **Config is generated, not hand-copied.** `k8s/configmap.yaml` is produced from
  the repo's real config files — regenerate after changing any of them:
  ```bash
  python deploy/k8s/gen_configmap.py > deploy/k8s/configmap.yaml
  ```

## Files

| File | Purpose |
|------|---------|
| `docker-compose.yml`        | Single-host: Postgres + agent (control plane). |
| `init.sql`                  | Durable-state schema (mirrors `safeguard/store/postgres.py`). |
| `k8s/namespace.yaml`        | Namespace with a restricted Pod Security baseline. |
| `k8s/secret.yaml`           | DSN + Postgres password + operator tokens (template). |
| `k8s/configmap.yaml`        | settings / tools / ROE (generated). |
| `k8s/initdb-configmap.yaml` | `init.sql` for Postgres init (generated). |
| `k8s/postgres.yaml`         | Postgres StatefulSet + headless Service + PVC. |
| `k8s/agent-deployment.yaml` | Agent Deployment + runs PVC + ServiceAccount. |
| `k8s/agent-service.yaml`    | ClusterIP for the control plane. |
| `k8s/gen_configmap.py`      | Regenerates `configmap.yaml` from repo config. |
