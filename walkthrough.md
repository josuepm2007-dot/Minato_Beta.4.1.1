# MINATO AI STUDIO 3.1 — Engineering & Security Walkthrough

# Security Summary

During the MINATO AI STUDIO 3.1 audit and hardening pass, critical trust boundaries across HTTP session issuance, isolated preview rendering, credential storage, outbound network requests, subprocess execution, workspace containment, backup integrity, and Firestore data access were systematically hardened and verified:

1. **Loopback Binding, Session Tokens & Origin/Host Validation (`server.ts`, `server/security.ts`)**:
   - Server binds strictly to `127.0.0.1` by default; external binding requires explicit `MINATO_ALLOW_EXTERNAL=true` together with configured administrative credentials (`MINATO_ADMIN_SECRET`).
   - Session minting (`POST /api/auth/session`) validates `Host` and `Origin`/`Referer` without trusting spoofed client headers, issues HMAC-signed tokens with TTL expiration, and supports explicit revocation (`POST /api/auth/logout`).
   - Administrative and destructive operations validate single-use payload-bound HMAC approval tokens (`previewToken`/`proposalToken` + `approvalToken`).

2. **Live Studio Preview Isolation (`server/routes/liveStudio.ts`, `server.ts`)**:
   - Preview requests use scoped, expiring preview tokens (`/preview/:token/*`, optional dedicated `MINATO_PREVIEW_ORIGIN`) bound to the project root.
   - Strict response headers (`Content-Security-Policy` with `connect-src 'none'`, `Referrer-Policy: no-referrer`) isolate executed project scripts from host `localStorage`, API secrets, backend routes, and sensitive files (`.env*`, `.git`, `providers.json`, `*.pem`, `*.key`).

3. **Provider Domain-Change Credential Wipe, Encryption & SSRF Guard (`server/providers.ts`, `server/cryptoVault.ts`, `server/netGuard.ts`)**:
   - Modifying a provider's hostname wipes existing primary and backup API keys (`shouldClearKeysOnHostChange`) so credentials cannot be redirected to a different endpoint.
   - Stored credentials are encrypted at rest with **AES-256-GCM** (`server/cryptoVault.ts`), stripped from public responses, and scrubbed from logs.
   - `safeFetch` (`server/netGuard.ts`) enforces HTTPS for remote targets, blocks private/reserved/loopback/link-local IPs across DNS resolution and HTTP redirects, and keeps TLS verification intact.

4. **Controlled Terminal, Git Hardening & Audit Trail (`server/agent.ts`, `server/routes/agent.ts`, `server/workspace.ts`)**:
   - Subprocesses run via `execFile` without shell interpolation, clean child environments (`buildSafeChildEnv`), strict command and flag allowlists (blocking arbitrary `git` flags/mutations, `python -c`, and path escapes), symlink resolution via `fs.realpathSync`, and structured audit logging (`GET /api/agent/audit`).
   - Global Chat defaults `allowWorkspaceWrite` to `false`.

5. **Backups Integrity & Firestore Access Control (`server/workspace.ts`, `firestore.rules`, `firebase-blueprint.json`)**:
   - Workspace backups record and verify **SHA-256** integrity manifests (`.sha256.json`) before restore and log explicit warnings if storage falls back to `/tmp`.
   - Firestore rules enforce verified email, strict `ownerId == request.auth.uid == userId` isolation, immutable ownership/timestamps, parent existence checks, and bounded schema validation.

## PoC Verification

All checks below were executed directly against the MINATO AI STUDIO 3.1 codebase:

- **Adversarial & Security Unit/Integration Suites (`tests/security.test.ts`, `tests/security31.test.ts`, `tests/firestore.rules.test.ts`)**:
  - Verified host/origin enforcement and rejection of spoofed `X-Forwarded-*` headers on `/api/auth/session`, TTL expiry, and token revocation.
  - Verified wiping of stored primary and backup keys when changing provider URL hostname (`shouldClearKeysOnHostChange`), AES-256-GCM encrypt/decrypt round-trip and tamper rejection, and blocking of private/link-local SSRF targets and unsafe redirects in `safeFetch`.
  - Verified rejection of dangerous `git` flags/commands (`git push`, `--upload-pack`, `-c ...`), blocked paths/symlinks escaping workspace root, and SHA-256 checksum mismatch rejection on backup restore.
  - Verified Live Studio scoped preview token isolation and sensitive dotfile rejection.
  - Verified Firestore rules structural invariants and "Dirty Dozen" adversarial rejections (`tests/firestore.rules.test.ts`).
- **Evolution & Regression Suites (`tests/evolution31.test.ts`, `tests/minato3.test.ts`)**:
  - Verified 3-tier memory (`short_term`, `project`, `long_term`) and BM25 semantic search ranking.
  - Verified multi-agent message bus, DAG topological execution ordering, and technical contradiction detection.
  - Verified Coding Agent 2.0 import dependency graph (`getDependencyGraph`).
  - Verified model cost/latency/availability/role benchmark aggregation (`UsageTracker`) and multi-provider auto-recovery without infinite loops.
- **Static & Dependency Checks**:
  - `npm run typecheck` (`tsc --noEmit`): passed with 0 errors.
  - `npm run lint:eslint`: validates TypeScript, React, and `eslint-plugin-security-rules` on `firestore.rules`.
  - `npm run build`: clean Vite production bundle with lazy route chunks.
  - `npm audit --omit=dev`: 0 production runtime vulnerabilities after dependency updates and lockfile regeneration.

## Known Container / Environment Limitations

- **Remote Firestore Rule Deployment**: Executing `DeployRules` / `deploy_firebase` inside this sandbox returned `GraphQL errors: The caller does not have permission`. Local `firestore.rules`, `firebase-blueprint.json`, ESLint rules verification, and `tests/firestore.rules.test.ts` all passed, while remote deployment requires project owner IAM credentials outside this container.
- **Docker Sandbox Binary**: `docker` is not installed in the container environment; `detectDockerSandboxAvailable()` safely detects this and keeps `MINATO_DOCKER_SANDBOX` disabled unless running on a Docker-enabled host.

---

# Security Summary (Secret Manager Hardening & Elimination of Predictable `cloud_run_managed`)

**Reviewed & Updated Files**: 11 (`server/credentialService.ts`, `server/routes/providers.ts`, `server/providers.ts`, `server.ts`, `src/services/firestoreStore.ts`, `src/App.tsx`, `src/components/ProvidersTab.tsx`, `cloudrun.service.yaml`, `.env.example`, `security_spec.md`, `tests/credentialAudit.test.ts`)
**Issues Resolved in Code**: 1 (Predictable `cloud_run_managed` active encryption removed; `unconfigured` non-blocking mode + read-only historical `cr48ce28` recovery & migration implemented)
**Items Requiring Follow-Up**: 2 (Manual GCP Secret Manager / IAM provisioning outside sandbox + Live Google Sign-In browser verification)

### Issue Status
| Area | File | What Was Happening / Fixed | Impact | Status | Recommended Action |
|---|---|---|---|---|---|
| Elimination of `cloud_run_managed` Active Encryption | `server/credentialService.ts`, `server/routes/providers.ts`, `server/providers.ts`, `src/App.tsx`, `src/components/ProvidersTab.tsx` | Removed `cloud_run_managed` as an active encryption source. Cloud Run / production now require a 256-bit random master key via Secret Manager (`MINATO_SECRET_MANAGER_SECRET` + `MINATO_CREDENTIAL_KEY_ID`), Cloud KMS, or Secret-Manager-injected `MINATO_CREDENTIAL_MASTER_KEY`. Without it, MINATO starts operational (`operational: true`, `locked: false`, `keySource: 'unconfigured'`) and rejects only new credential sealing (`503 MASTER_KEY_NOT_CONFIGURED`). Historical `cr48ce28` / `cs*` keys remain loaded strictly read-only for in-memory decryption and verified migration (`enc:v3:cr48ce28...` -> Secret Manager `keyId`). | High | Fixed | Code complete and verified in unit/integration and live container tests. |
| GCP Secret Manager Provisioning & IAM Binding | `cloudrun.service.yaml` / GCP Project `gentle-scout-bc43l` | `secretmanager.googleapis.com` is disabled/403 in both `ais-us-east1-7dc64f9ae9424648b` and `gentle-scout-bc43l`, and the sandbox Service Account (`ais-sandbox@...`) lacks IAM admin permissions (`403`) to enable APIs, create secrets, or update Cloud Run revisions. | High | Needs Follow-Up | Run the provided `gcloud` commands with project owner privileges to create the 256-bit secret in `gentle-scout-bc43l`, grant `roles/secretmanager.secretAccessor`, and set `MINATO_SECRET_MANAGER_SECRET` + `MINATO_CREDENTIAL_KEY_ID` on Cloud Run. |
| Live User Firestore & Provider Calls | `firebase-applet-config.json` / `gentle-scout-bc43l` | Server sandbox Service Account has no IAM role on `gentle-scout-bc43l` (`403 PERMISSION_DENIED`), and interactive Google Sign-In (`josue.pm2007@gmail.com`) cannot be completed from a headless CLI. | Medium | Needs Follow-Up | Once Secret Manager env vars are attached, sign in via Google in the deployed app browser UI as `josue.pm2007@gmail.com` to verify automatic `cr48ce28` -> Secret Manager upgrade and live provider calls. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Production Master Key Enforcement & Entropy Guard | `server/credentialService.ts` | Rejects weak/short Secret Manager secrets (`hasStrongMasterSecretEntropy`), prevents fallback to predictable metadata keys (`assertCanSealWithActiveKey`), and emits non-blocking `503 MASTER_KEY_NOT_CONFIGURED` only when sealing new secrets without a production key. |
| Historical `cr48ce28` Read-Only Recovery & Zero-Loss Migration | `server/credentialService.ts`, `src/App.tsx` | Loads historical `cr*`/`cs*` keys strictly inside `cachedDecryptionKeys` (`historicalReadOnlyKeyIds`) so existing `enc:v3:cr48ce28...` records remain readable and automatically upgrade per-document to the new Secret Manager `keyId` once configured. |
| Authenticated Encryption & UID Isolation | `server/credentialService.ts` | Encrypts secrets exclusively on the backend using AES-256-GCM with per-record HKDF-SHA256 derivation and AAD bound to `keyId` and `uid`; cross-UID decryption fails (`UID_ISOLATION_MISMATCH`). |
| Secret Redaction & Payload Bounds | `server/credentialService.ts`, `server/routes/providers.ts` | Strips plaintext keys from public responses and audit logs (`redactSecrets`), limits `enc:v3` strings to `<= 500` chars matching `firestore.rules`. |
| API Session, CSRF & CORS Guards | `server/security.ts`, `server.ts` | Protects `/api/credentials/*` and `/api/providers/*` behind signed sessions (`401` unauthenticated), cross-origin blocks (`403`), CSRF token checks (`403`), and verified `uid` enforcement (`403` on spoofed `X-Minato-Uid`). |
| Dependency Audit | `package.json`, `bun.lock` | `bun audit` verified 0 vulnerabilities. |

## PoC Verification

### Secret Manager Hardening, Historical `cr48ce28` Recovery & Endpoint Protections
| Field | Value |
|---|---|
| Audit & Hardening Checks | `unconfigured` 503 enforcement, weak-key rejection, `cr48ce28` read-only decrypt, verified migration to 256-bit Secret Manager key, survival across `K_REVISION` & `K_SERVICE` shifts, cross-UID isolation, auth/CSRF guards |
| Target Files | `server/credentialService.ts`, `server/routes/providers.ts`, `server/providers.ts`, `src/App.tsx`, `src/components/ProvidersTab.tsx`, `tests/credentialAudit.test.ts` |
| Live Container Evidence | `http://127.0.0.1:3000` (`K_SERVICE=ais-dev-2kldviiwfnhqmzhghuf5kh`, `historicalReadOnlyKeysLoaded >= 1`) + isolated multi-process verification |

#### Verification Trace
| Step | Probe Executed | Outcome |
|---|---|---|
| 1 | `GET /api/credentials/status` on live Cloud Run container without Secret Manager | HTTP `200`: `keySource: "unconfigured"`, `canSealNewCredentials: false`, `configurationRequired: true`, `operational: true`, `locked: false`, `historicalReadOnlyKeysLoaded >= 1` |
| 2 | `POST /api/credentials/seal` without Secret Manager | HTTP `503`: `errorCode: "MASTER_KEY_NOT_CONFIGURED"`, `configurationRequired: true`, `vaultLocked: false` |
| 3 | `GET /api/providers` without Secret Manager | HTTP `200`: all 27+ presets & keyless Pollinations operational without locking |
| 4 | Historical `enc:v3:cr48ce28...` read-only decryption & migration under 256-bit Secret Manager key | Read-only decrypt succeeds (`isHistoricalKey: true`); `resealSecretForUser` upgrades to `enc:v3:sm-prod-26...` and survives `K_REVISION` + `K_SERVICE` changes while rejecting cross-UID (`UID_ISOLATION_MISMATCH`) |
| 5 | Unauthenticated `/api/*`, spoofed `X-Minato-Uid`, and backup SHA-256 manifest verification | HTTP `401`/`403` enforced on API routes; `.minato-backups/prod-secret-manager/SHA256SUMS.txt` verified 12/12 `OK` |
