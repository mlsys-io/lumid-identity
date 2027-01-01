# CLAUDE.md — lumid-identity

**`lumid-identity` is the sole token authority for the entire Lumid ecosystem.** Go + Gin + GORM,
port **9900**. Every other service — QuantArena, Runmesh, FlowMesh, Lumilake, xpcloud, LQT,
claude-proxy, chatbox — is a bearer-auth *consumer*. If you are adding authentication anywhere in
the stack, you are almost certainly adding a consumer, not a new authority.

Stack-wide auth architecture, role matrix and Runmesh SSO bridge: root `/proj/CLAUDE.md` §4.

> **Where this runs (checked 2026-08-09).** Deployment `lumid-identity` (**2 replicas**, deliberate
> — WebSocket sessions need cross-node reach), ns `lumid`, **service** tier; Argo app
> `lumid-identity` from `/proj/deploy_infra/k8s-lift/lumid-identity/`. Live image was **`v0.5.59`**
> (checked 2026-08-15). Reachable only through the `lumid-landing` nginx, which proxies
> `https://lum.id/api/v1/*`, `/oauth/*` and `/.well-known/*` to `lumid-identity:9900`.
> Database: the shared in-cluster MySQL, schema `lumid_identity`. (That instance was named
> `mysql-trading` when this note was written; it is **`mysql-identity`** since 2026-08-17/19 —
> the PVC is still `mysql-trading-2g`. See root `/proj/CLAUDE.md` §3.)
>
> **`VERSION` in this repo reads `0.3.0` and is not the release source** — releases are git tags
> (`v0.3.96`, …) which drive the image tag. Don't trust the file.

## Release / deploy

**The usual way (since 2027-01): the Release button.** Every pull request gets a delivery run that checks it and then waits.
On the pull request's session in Studio an admin presses **Release**; the run then merges it, cuts the next tag, and watches
the new version until it serves. A pull request that changes `.github/` is released by hand. In the cluster this service is an
Argo **Rollout** (blue-green), not a Deployment: a new version is tested before anybody gets it, and a failed one changes nothing.

By hand, or to understand what the button does:

Tag-driven and **self-deploying**: cut a `vX.Y.Z` tag → CI builds
`ghcr.io/mlsys-io/lumid-identity:vX.Y.Z` → **Argo CD Image Updater** (semver, allow-tags
`^v\d+\.\d+\.\d+$`) writes the resolved tag back to
`deploy_infra@migration/uks:k8s-lift/lumid-identity/.argocd-source-lumid-identity.yaml` and Argo
rolls it. No manual pin step. Rollback = cut a **higher** tag from the good commit (Image Updater
only moves forward on semver; reverting the write-back alone will be re-applied).

- The `digest:` in `kustomization.yaml` is the **adoption seed, not the live pin** — the
  `.argocd-source-*` override wins. Its comment block still names v0.3.8x and is stale.
- Reading the highest git tag is also NOT a way to learn what is live — read `.argocd-source-*`.
- **Never `kubectl set image`** — `selfHeal: true` reverts it. Protocol:
  `/proj/deploy_infra/k8s-lift/CD-PROTOCOL.md`.

```bash
export KUBECONFIG=~/.kube/lumid-prod2.yaml
kubectl -n lumid logs deploy/lumid-identity --tail 50
kubectl -n lumid rollout status deploy/lumid-identity
```

## Layout

```
cmd/identity/main.go       entry point
internal/handler/          ~168 files. The surface is large; group by prefix:
  auth.go                  login / register / send-code / logout / session cookie
  password_reset.go        forgot + reset
  user.go                  GET/PUT /user, session-bearer
  introspect.go            /oauth/introspect — what every consumer calls
  jwks.go                  /.well-known/jwks.json
  pat.go                   personal access tokens
  oauth_google.go, google_grants.go, microsoft_grants.go   server-mediated OAuth
  internal_mint.go         X-Bridge-Secret internal token minting
  admin_*.go               role-gated dashboards: users, invitations, loops,
                           codebase-repos, tenants, oauth-clients, claude-quota,
                           build/backup/cert status, auth stats, qa summary
  me_agent_*.go            the /me surface behind Studio: apps, agents, chats,
                           artifacts, code, codesearch, cluster, claude-code, …
internal/common/           jwt.go (RS256, IssueJWT + IssueBridgeJWT), signing.go (kid keyring),
                           email.go (Gmail SMTPS), grant_crypto.go (AES-256-GCM),
                           db.go, redis.go
internal/config/           YAML config, env-interpolated
models/                    users, identities, tokens, sessions, oauth_*, password_resets,
                           signing_keys, user_access_grants, google_grants, microsoft_grants,
                           app_secrets, claude_quota/transcripts/user_assignment,
                           me_app_intent, me_app_run, me_artifact, me_pref, ssh_key, usage_event
migrations/                001…009 (009 seeds the argocd oauth client)
configs/identity.yaml      YAML config
docs/unified-auth.md       the shared `lumid_auth` hook-library spec for consumer services
```

## The invariants — do not break these

- **One authority.** Never add a second issuer. A new service authenticates by calling
  `/oauth/introspect` or verifying against `/.well-known/jwks.json`, never by minting its own
  tokens.
- **Three token shapes, all accepted forever:** `lm_pat_live_*` (SHA-256 hash lookup — the
  canonical PAT), `rm_pat_live_*` (same table; legacy QuantArena format, kept so no user is
  broken), and JWT (3 dot-segments, RS256 against the JWKS).
- **`computeAccess(user, service)` precedence, in this order:** `status=suspended` → `none`;
  role `admin|super_admin` → `admin` everywhere; an explicit `user_access_grants` row → its level;
  otherwise `read` plus PAT-scope upgrades. Role trumps grants; status trumps role.
- **`super_admin` is the only role that may promote to `super_admin`**, and the only one allowed
  on billing/accounting. Bootstrap:
  `UPDATE users SET role='super_admin' WHERE email='admin@lum.id';` then re-login — the role is a
  cached JWT claim, so an existing session keeps the old one.
- **`lm_session`** — RS256 JWT, **30 days** (`jwt.session_ttl_sec`, issued by `common.IssueSessionJWT`;
  was 24 h until 2026-11-15), `Domain=lum.id; HttpOnly; Secure; SameSite=Lax`. Set by
  `setSessionCookie` in `internal/handler/auth.go`. Apex domain is what makes subdomain SSO work.
  Logout flips `sessions.revoked_at` by `jti`. Because the role is a claim baked in at login, an
  admin role change revokes that user's browser sessions (`AdminUsersPatch`); suspension already
  revoked sessions + PATs. OAuth access/ID tokens keep `jwt.access_ttl_sec` (24 h).
- **`GET /api/v1/session-bearer` must stay short-lived and scoped** — 10 min, `aud=runmesh`,
  `scope=runmesh:admin`, minted by `common.IssueBridgeJWT`. It exists precisely so an XSS on
  lum.id cannot replay a general 30-day session against `runmesh.ai`. Widening its TTL or audience
  defeats the whole design.
- **OAuth `client_secret` and refresh-tokens never leave this service.** Refresh-tokens are
  AES-256-GCM encrypted with `IDENTITY_GRANT_KEY` into `google_grants` / `microsoft_grants`. The
  CLI calls `POST /api/v1/identity/google-access-token` per use and caches the short-lived access
  token client-side. `GET …/google-grants` returns status only — never a token — so it is safe for
  the browser.
- **A JWT is valid only for its audience** (2026-11-25). lum.id's own API (PATs, admin,
  session-bearer, Google grants, OAuth authorize) accepts only `common.IdentityAudiences`
  (`lumid-ecosystem`, `lumid-identity`, `lumid`) — use `common.VerifyIdentityJWT`, never bare
  `VerifyJWT`, for any new auth check. `/oauth/introspect` takes the caller's `audience`
  (form/JSON/`?audience=`/`X-Introspect-Audience`): with it, only that audience or
  `lumid-ecosystem` is active; without it, only `lumid-ecosystem` plus the migration allowance
  `INTROSPECT_UNBOUND_AUDIENCES` (default = the bridge audiences live consumers receive; logged
  as `[introspect] UNBOUND aud=…`). OIDC id_tokens (aud = client_id) are never active at
  introspect for another service. Goal: every consumer sends `audience`, then set the env to "".
- **Internal bridge routes are gated by `X-Bridge-Secret`**, not by a user bearer
  (`internal_mint.go`, `/internal/me-intents`). The scheduler drains its intent queue this way
  because there is no shared filesystem between pods on UKS.
  **Tenant cycles never hold that secret** (app code runs in the cycle, and the secret mints
  tokens for ANY user). The daemon mints each tenant run an `lm_runref_*` refresh credential
  (`run_credential.go`, `POST /internal/run-credential`, hashed, 6 h, bound to user + app +
  intent); the cycle trades it at `POST /api/v1/run-credential/refresh` for its own 15-min
  `lumid-ecosystem` bearer, and it authenticates ONLY the run-reporting `/internal` routes
  (`runInternal` in router.go: usage/charge, me-intents/:id/result, app-signals/*, app-runs,
  app-experiments), each of which must call `allowRunWrite`/`allowRunAppWrite` with the exact
  sub/app it writes. It is not a PAT (prefix is not `lm_pat_`) and works nowhere else. A new
  cycle-callable route goes in `runInternal` WITH that check, never by loosening `RequireBridge`.
- **The per-user Claude pool 5h/7d quota is a HARD fixed window, not a rolling one** (v0.4.4).
  Two anchors per user in `claude_pool_windows`; token totals are still summed live from
  `usage_events` but bounded by the anchor, and an anchor only rolls forward once its window has
  fully elapsed. Do not "simplify" this back to `ts >= now - 5h` — a rolling window makes the
  displayed reset always ≈now for an active user, which is the bug this replaced. Two invariants
  the tests pin (`internal/common/quota_window_test.go`): a **denied** charge and a **dry-run**
  gate check must NEVER create or roll an anchor — a rejected, unrecorded request must not be
  able to start someone's billing clock. Concurrent rolls converge via
  `INSERT … ON DUPLICATE KEY UPDATE` with an elapsed-guard, so no row locking.

## Gotchas

- **Email**: SMTPS 465, authenticates as `yao@lum.id`, sends `From: market@lum.id` (a Workspace
  "Send mail as" alias, so DMARC/SPF pass). Empty `EMAIL_SMTP_HOST` → stdout fallback for dev.
  **Never test with `admin@lum.id` or any yao alias as the recipient** — Gmail dedupes self-sends
  into All Mail, not Inbox, and you will conclude email is broken when it isn't.
- **`/admin/codebase-repos`** shells out to `git`, so the container image must keep the `git`
  package, and `/proj` must stay mounted at `/var/lib/lumid-codebase:ro`.
- **`/admin/loops` reads `xpcloud.yaml` first**, then `manifest.json` — matching the canonical
  discovery priority. Ghost loops usually mean a stale `~/.xp/apps/<app>/.scheduler.json`.
- **Consumers must tolerate both token shapes.** A consumer that only checks for a JWT will reject
  every PAT, and a consumer that only checks the `lm_` prefix will reject every legacy
  `rm_pat_live_*`. See `docs/unified-auth.md`.

## Local development

```bash
go run ./cmd/identity -c configs/identity.yaml    # :9900
go build ./... && go test ./...
```
End-user auth journeys live in `/proj/lumid_e2e/` (Playwright, real Gmail via ImapFlow).
