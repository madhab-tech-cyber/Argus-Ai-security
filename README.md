# Argus AI Security

Argus inspects AI traffic for prompt injection and sensitive data. The defensive console connects the enforcement gateway, upstream configuration, alert triage, and audit logs.

## Run locally

Start with Node.js 22 or newer.

```sh
npm ci
cp .env.example .env
```

Set `ADMIN_PASSWORD` in `.env` and generate a different value for each of `JWT_SECRET`, `CREDENTIAL_ENCRYPTION_KEY`, and `ARGUS_API_KEY` with `openssl rand -hex 32`. Then run `npm run dev` and sign in at `http://127.0.0.1:3000` with the configured admin email and password. The default in-memory database is for development. Set `DATABASE_URL` to a persistent PostgreSQL database for production, run `npm run build`, and start with `NODE_ENV=production npm start`. Production administrators enroll in MFA on first sign-in.

Configure an upstream in **Upstreams** before forwarding traffic. The **Gateway** inspection form evaluates sample text independently of forwarding. Deterministic detection works with the default configuration. Set `GEMINI_API_KEY` if you want model-assisted inspection that can send inspected text to Gemini.

| Endpoint | Purpose |
| --- | --- |
| `POST /api/gateway/inspect` | Classify caller-supplied input or model output |
| `POST /api/proxy/v1/chat` | Enforce policy and forward chat to a registered `targetRouteId` |
| `POST /v1/chat/completions`, `/v1/messages`, `/v1/gemini/generateContent` | Provider-compatible gateway endpoints |
| `GET /api/alerts` and `GET /api/audit-logs` | Retrieve tenant-scoped alert and audit data |
| `GET /api/health/ready` | Check application and database readiness |
| `GET /api/health/operations` | Read privileged operational metrics |

The optional `npm run monitor:operations` process runs after the build. Configure `ARGUS_OPERATIONS_URL` with the HTTPS operations endpoint, `OPERATIONS_MONITOR_BEARER_TOKEN`, `OPERATIONS_ALERT_WEBHOOK_URL`, `OPERATIONS_ALERT_WEBHOOK_ALLOWED_HOSTS`, and `OPERATIONS_DEPLOYMENT_ID`.

## Verify

```sh
npm run lint
npm test
npm run verify:source-secrets
npm run build
```
