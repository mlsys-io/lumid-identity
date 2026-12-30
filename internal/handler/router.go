package handler

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// meCORS — permissive but bounded CORS for the /api/v1/me/* surface
// the new web UI calls cross-origin. Allowed origins come from the
// ME_CORS_ALLOWED_ORIGINS env var (comma-separated). Default covers
// xp.io + lum.id + lumid.market (QA frontend) + localhost dev ports.
// Credentials are enabled (the UI sends lm_session cookie + PAT bearers).
//
// IMPORTANT: never use "*" with credentials — that's a security error
// browsers reject anyway. The Vary header keeps CDNs honest if any
// front-of-origin caching appears.
func meCORS() gin.HandlerFunc {
	allowed := os.Getenv("ME_CORS_ALLOWED_ORIGINS")
	if allowed == "" {
		allowed = "https://xp.io,https://lum.id,https://lumid.market,https://lumid.market:2443,http://localhost:3000,http://localhost:5173,http://localhost:13080"
	}
	set := map[string]bool{}
	for _, o := range strings.Split(allowed, ",") {
		o = strings.TrimSpace(o)
		if o != "" {
			set[o] = true
		}
	}
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && set[origin] {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Vary", "Origin")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With")
			c.Header("Access-Control-Max-Age", "600")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// Register wires every endpoint. Order-independent: Gin handles
// routing deterministically and we don't use wildcards that could
// shadow each other.
func Register(r *gin.Engine) {
	// First, so it bounds every route registered below (health probes are exempt inside).
	r.Use(MaxInFlight(maxInFlightFromEnv()))
	r.GET("/healthz", Healthz)
	r.GET("/livez", Livez)
	r.GET("/readyz", Readyz)
	r.GET("/version", Version)

	// OIDC / OAuth2 — the cross-subsystem contract
	r.GET("/.well-known/openid-configuration", OpenIDConfig)
	r.GET("/.well-known/jwks.json", Jwks)
	r.POST("/oauth/introspect", Introspect)
	r.GET("/oauth/authorize", OAuthAuthorizeHandler)
	r.POST("/oauth/authorize", OAuthAuthorizeHandler)
	r.POST("/oauth/token", OAuthTokenHandler)
	r.GET("/oauth/userinfo", OAuthUserinfoHandler)

	// CORS applies to the entire /api/v1/* surface, not just /me/*. The
	// cross-origin web UI at xp.io/go/* needs login/register/OTP/user/
	// session-bearer/forgot-password/reset-password just as much as the
	// /me/* write endpoints. Allowlist is bounded (xp.io + lum.id +
	// localhost dev); see meCORS() for the source-of-truth list.
	v1 := r.Group("/api/v1", meCORS())
	{
		// Catch-all OPTIONS for the v1 surface. meCORS aborts with
		// 204 + allow headers before this handler runs, so the inner
		// func is dead code — but the route MUST exist or Gin returns
		// 405 on OPTIONS before middleware can fire.
		v1.OPTIONS("/*path", func(c *gin.Context) { c.Status(http.StatusNoContent) })

		v1.GET("/version", Version)

		v1.POST("/login", LoginHandler)
		v1.POST("/logout", LogoutHandler)
		v1.POST("/register", RegisterHandler)
		v1.POST("/send-verification-code", SendVerificationCodeHandler)
		v1.GET("/user", CurrentUserHandler)
		v1.GET("/session-bearer", SessionBearerHandler)
		// Cheap "any signed-in caller" check for nginx auth_request. Accepts
		// session JWTs AND PATs; see auth_check.go for why session-bearer could not.
		v1.GET("/auth-check", AuthCheckHandler)
		v1.GET("/auth-check/admin", AuthCheckAdminHandler) // admin+ fleet sites (NUS), incl. the FlowMesh-audience credential
		v1.PUT("/user", UpdateUserHandler)
		v1.POST("/user/password", ChangePasswordHandler)
		// First-time Google-OAuth users land at /auth/callback without an
		// invitation_code; the dialog there PUTs here to claim one before
		// the session is treated as fully established.
		v1.PUT("/user/invitation-code", RedeemInvitationCodeHandler)
		v1.POST("/forgot-password", ForgotPasswordHandler)
		v1.POST("/reset-password", ResetPasswordHandler)
		v1.POST("/oauth/google/login", GoogleLoginHandler)
		v1.POST("/oauth/github/login", GithubLogin)

		// Personal-agent / app Google scope grants. Init returns the
		// Google authorize URL with gmail.modify + calendar scopes;
		// callback persists the encrypted refresh-token; identity/google-token
		// hands it to the CLI's setup verb. Revoke is a soft-delete.
		v1.POST("/oauth/google/connect/init", GoogleConnectInit)
		v1.GET("/oauth/google/connect/callback", GoogleConnectCallback)
		v1.GET("/identity/google-token", GoogleTokenFetch)
		v1.DELETE("/identity/google-token", GoogleTokenRevoke)
		v1.GET("/identity/google-grants", GoogleGrantsList)
		v1.POST("/identity/google-access-token", GoogleAccessToken)

		// Microsoft Graph OAuth via device-code (no Azure app
		// registration needed — uses Microsoft's pre-registered
		// Graph PowerShell SDK public client_id). Centralized auth
		// + multi-tenant runtime: refresh-tokens encrypted at rest
		// in microsoft_grants, daemons/skills mint per-call access
		// tokens via /microsoft-access-token.
		v1.POST("/oauth/microsoft/connect/init", MicrosoftConnectInit)
		v1.POST("/oauth/microsoft/connect/poll", MicrosoftConnectPoll)
		v1.GET("/identity/microsoft-grants", MicrosoftGrantsList)
		v1.DELETE("/identity/microsoft-token", MicrosoftTokenRevoke)
		v1.POST("/identity/microsoft-access-token", MicrosoftAccessToken)

		// LQA-compatible PAT surface — same path so downstream code
		// (frontend /account/tokens, install.sh) works unchanged after
		// Phase 3 repoints the proxy.
		v1.POST("/identity/personal-access-tokens", PATMintHandler)
		v1.GET("/identity/personal-access-tokens", PATListHandler)
		v1.DELETE("/identity/personal-access-tokens/:id", PATRevokeHandler)
		v1.POST("/identity/personal-access-tokens/:id/rotate", PATRotateHandler)

		// sandbox-control's SSH path: "is this email a lum.id admin?" Own narrow secret, see sandbox_role.go.
		v1.POST("/identity/sandbox-role", RequireSandboxRoleSecret(), SandboxRole)
		// …and before a whole-GPU sandbox: "is it this person's turn?" Same secret, see sandbox_line.go.
		v1.POST("/identity/sandbox-admit", RequireSandboxRoleSecret(), SandboxAdmit)
		// The SSH front door: "whose key is this fingerprint?" Own secret, see ssh_key_owner.go.
		v1.POST("/identity/ssh-key-owner", RequireSSHKeyOwnerSecret(), SSHKeyOwner)
		// The sbx SSH gateway: "which account is this lum.id username?" Own secret, see user_by_username.go.
		v1.POST("/identity/user-by-username", RequireUserLookupSecret(), UserByUsername)
		// …and its reverse for the sbx legacy-site adapter: "which username is this user id?" Same secret, see username_by_id.go.
		v1.POST("/identity/username-by-id", RequireUserLookupSecret(), UsernameByID)
		// Drives the PAT mint dialog scope picker — tells the UI what
		// services + levels the caller can actually grant.
		v1.GET("/identity/grantable-scopes", GrantableScopesHandler)

		// Active-session management — list + revoke. Revoking a session
		// here has the same effect as the caller hitting /logout from
		// that browser: the JWT stays valid in form but every verify
		// path checks `sessions.revoked_at IS NULL`.
		v1.GET("/user/sessions", SessionsListHandler)
		v1.DELETE("/user/sessions/:id", SessionsRevokeHandler)
		v1.POST("/user/sessions/revoke-all", SessionsRevokeAllHandler)

		// User-uploaded SSH public keys. Needed for future git-over-SSH
		// push and for commit-signature verification. Actual server
		// component lives elsewhere; this just stores the material.
		// Unified username + uid (username.go): chosen on the Sandboxes page, applied on every cluster.
		v1.GET("/user/username", UsernameGetHandler)
		v1.PUT("/user/username", UsernameSetHandler)
		v1.GET("/user/username/check", UsernameCheckHandler)
		v1.GET("/user/ssh-keys", SSHKeysListHandler)
		v1.POST("/user/ssh-keys", SSHKeysUploadHandler)
		v1.DELETE("/user/ssh-keys/:id", SSHKeysDeleteHandler)

		// LQA-compatible introspect path so Runmesh's existing
		// LUMID_LQA_BASE_URL switch is literally a URL change.
		v1.POST("/identity/introspect", Introspect)

		// Admin surface: all admin UIs at lum.id/app/admin/* call here.
		// Single-source: users here are THE user — no separate Runmesh
		// sys_user / LQA tbl_user / Lumilake principals admin. Those
		// tables still mirror for FK integrity (lazy, first-access),
		// but there's one editable row per person, and it lives here.
		admin := v1.Group("/admin", RequireAdmin())
		{
			// No-op admin-gated probe. Used as an nginx auth_request target to
			// gate internal doc routes (e.g. lum.id/docs/plugin-image-cd) to
			// admin/super_admin only — RequireAdmin admits both roles.
			admin.GET("/check", AdminCheck)
			// What sandbox-control and the per-machine host agents apply (username.go).
			admin.GET("/usernames", AdminUsernamesListHandler)
			admin.PUT("/users/:id/username", AdminUsernameSetHandler)

			// Cohort research review — the reviewer's side of the progress
			// protocol. Every /me/* path is scoped to the caller, which is right
			// for filing and leaves a twenty-person cohort unreadable; this is the
			// one job that genuinely reads across tenants, so it gets its own
			// admin-gated door rather than widening the researcher-facing one.
			// Read-only: there is no write path in that file.
			admin.GET("/cohort/submissions", AdminCohortSubmissions)
			admin.POST("/invitation-codes", AdminInviteMint)
			admin.GET("/invitation-codes", AdminInviteList)
			admin.DELETE("/invitation-codes/:code", AdminInviteRevoke)
			// Signup OTP read-back for e2e TEST addresses only (lumid-e2e-…@yao.lu
			// by default) — lets the nightly fresh-user journey register from a
			// GitHub runner without a kubeconfig. See admin_e2e_otp.go.
			admin.GET("/e2e/signup-otp", AdminE2ESignupOTP)

			// Canonical user management + access matrix + audit.
			admin.GET("/users", AdminUsersList)
			admin.GET("/users/export.csv", AdminUsersExportCSV)
			admin.GET("/users/:id", AdminUsersGet)
			admin.PATCH("/users/:id", AdminUsersPatch)
			admin.DELETE("/users/:id", AdminUsersDelete)
			admin.POST("/users/:id/revoke-sessions", AdminUsersRevokeSessions)
			admin.GET("/users/:id/access", AdminUsersAccess)
			// Fine-grained per-service access grants — admin-applied
			// override layered on top of role and PAT scopes.
			admin.PUT("/users/:id/access/:service", AdminUsersAccessPut)
			admin.DELETE("/users/:id/access/:service", AdminUsersAccessDelete)
			admin.GET("/audit", AdminAuditList)

			// Super-admin dashboard read-only tiles. None of these
			// mutate state; auth-stats / qa-summary / cert-expiry /
			// backup-status / build-status visible to every admin
			// because operational visibility shouldn't gate on the
			// billing role. oauth-clients leaks which services
			// federate against us — keep that super_admin only.
			admin.GET("/auth-stats", AdminAuthStats)
			admin.GET("/qa-summary", AdminQASummary)
			admin.GET("/cert-expiry", AdminCertExpiry)
			admin.GET("/backup-status", AdminBackupStatus)
			admin.GET("/build-status", AdminBuildStatus)
			admin.GET("/loops", AdminLoops)
			// Per-app user-insight rollup, cross-tenant. Admin, not
			// super_admin: reviewing how a cohort used an app is oversight,
			// like /admin/cohort/submissions. Reports chat COUNTS only —
			// transcripts stay super_admin.
			admin.GET("/apps/:app/insights", AdminAppInsights)
			admin.GET("/codebase-repos", AdminCodebaseRepos)
			admin.GET("/jobs", Jobs)
			admin.GET("/cycle-artifact", CycleArtifact)
			// Phase D follow-up: per-tenant snapshot for the
			// super-admin dashboard's tenants tile.
			admin.GET("/tenants", AdminTenants)
			// One person's storage quota (me_storage_quota.go): read, set, clear.
			admin.GET("/storage-quota", AdminStorageQuotaGet)
			admin.PATCH("/storage-quota", AdminStorageQuotaPatch)
		}

		// /me/terminals and /me/apps/:app/work (me_terminals.go): beside the group
		// below, because they bring their own rate limit and bound every Redis wait.
		registerTerminalRoutes(v1)
		// /me/cloud-sessions (me_cloud_sessions.go): the state route takes the session's own token.
		registerCloudSessionRoutes(v1)

		// /identity/claude-code/login (cc_login.go): /lumid:login in a terminal, approved on lum.id.
		registerCCLoginRoutes(v1)

		// User-scoped write surface for the new web-first UI (xp.io/go/*
		// during P0 — landing at /app/* later). All routes here are
		// gated by currentUserID() (session JWT or PAT). CORS is open
		// to the allowed-origins set so the xp.io-served bundle can
		// call cross-origin.
		// CORS + OPTIONS catch-all live on the parent v1 group; no
		// extra middleware needed here.
		// Phase D3 — /me/* rate limit. 60/min per caller (PAT / session
		// cookie / IP fallback). Soft-fails when Redis is unreachable.
		// no-store: /me/* is live dashboard data (loop status, cycles,
		// workflows). Without this the browser heuristically caches the
		// GETs, so the dashboard's polling re-reads stale cached responses
		// and looks frozen even though the server has fresh state.
		me := v1.Group("/me", MeRateLimit(), func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			c.Next()
		})
		{
			// App lifecycle — async via intent queue.
			me.GET("/apps", MeAppsList)
			me.POST("/apps", MeAppsInstall)
			me.DELETE("/apps/:app", MeAppsUninstall)
			me.POST("/apps/:app/restore", MeAppsRestore) // bring it back from .xp/.trash
			me.GET("/apps/deleted", MeAppsDeleted)       // the bin, read from intent rows: what Restore can bring back
			me.POST("/apps/:app/purge", MeAppsPurge)     // Delete permanently: the scheduler removes its .xp/.trash entries
			me.GET("/apps/:app/ui", MeAppUI)             // app-declared Studio surface (markdown)
			me.GET("/apps/:app/ui/:surface", MeAppUISurface)
			me.GET("/apps/:app/data", MeAppData) // read-only app content for declarative surfaces
			// Fleet capacity, counts only, for every signed-in user
			// (me_compute_summary.go). Read server-side as an operator
			// principal because the merged fleet read is admin-gated.
			me.GET("/compute", MeCompute)
			// lum.id/code for every signed-in user — redacted (me_code_public.go).
			me.GET("/code/quota", MeCodeQuota)
			me.GET("/code/model-usage", MeCodeModelUsage)
			me.GET("/code/token-totals", MeCodeTokenTotals)
			me.GET("/code/soc-usage", MeCodeSocUsage)
			// Sandbox runs: own for a person, all for an admin (me_code_sandbox_runs.go).
			me.GET("/code/sandbox-runs", MeCodeSandboxRuns)
			me.GET("/code/sandbox-stats", MeCodeSandboxStats)
			// Job status for the workflow canvas. The browser cannot reach
			// Lumilake directly — /ll/<site>/ wants a PAT, the SPA carries a
			// session, and session-bearer rejects PATs — so the hop is here.
			// Read-only and narrow: it cannot submit, cancel or list.
			me.GET("/compute/jobs/:site/:job_id", MeComputeJob)
			// The submitter claiming a job it just started, from the sandbox.
			// Without it the GET above 404s every chat-dispatched job, because
			// nothing in that path writes a run row.
			me.POST("/compute/jobs", MeComputeJobClaimCreate)
			// The other jobs from the same run — what a switcher across
			// parallel arms needs in order to name what it is drawing.
			me.GET("/compute/jobs/:site/:job_id/siblings", MeComputeJobSiblings)
			// Research Fleet jobs: run / get / cancel for FlowMesh compute
			// graphs and Lumilake workflows, one id form and one status
			// vocabulary (me_fleet_jobs.go). Writes run as the caller.
			// Sandbox servers at every site (admin; proxies the broker roster).
			me.GET("/fleet/sbx-roster", MeFleetSbxRoster)
			// Studio's own sbx sandboxes: create / list / kill via the broker's MCP
			// bridge (me_sbx_sandboxes.go). Signed-in users; the broker polices.
			me.POST("/sbx/sandboxes", MeSbxSandboxCreate)
			me.GET("/sbx/sandboxes", MeSbxSandboxList)
			me.GET("/sbx/hardware", MeSbxHardware)
			me.DELETE("/sbx/sandboxes/:id", MeSbxSandboxKill)
			me.POST("/fleet/jobs", MeFleetJobRun)
			me.GET("/fleet/jobs", MeFleetJobList)
			me.GET("/fleet/jobs/:id", MeFleetJobGet)
			me.POST("/fleet/jobs/:id/cancel", MeFleetJobCancel)
			// Central measurement: measure once, read many times (me_measure.go).
			me.POST("/measure", MeMeasure)
			me.GET("/measure/instruments", MeMeasureInstruments)
			// The cards a GPU run can ask for, and a pre-submit check of a design on one (mlsys_design_check.go).
			me.GET("/measure/gpus", MeMeasureGPUs)
			me.POST("/measure/gpu-check", MeMeasureGPUCheck)
			me.GET("/measure/:key", MeMeasureGet)
			// Sandbox sessions: zero-key app sandboxes (me_sandbox_sessions.go; SANDBOX_SESSIONS=on).
			me.POST("/sandboxes", MeSandboxCreate)
			me.GET("/sandboxes", MeSandboxList)
			me.POST("/sandboxes/:id/exec", MeSandboxExec)
			me.DELETE("/sandboxes/:id", MeSandboxDelete)
			// Shared services and their lines (service_line.go, me_services.go).
			me.GET("/services", MeServices)
			me.GET("/services/detail", MeServiceDetail)
			me.GET("/services/mine", MeServicesMine)
			// A run's measurements and their job logs: the run page, during and after the run (2026-12-11).
			me.GET("/runs/measurements", MeRunMeasurements)
			// A run's items, patterns and judge (C3), and two runs compared item by item (C4); round 12.
			me.GET("/runs/items", MeRunItems)
			me.GET("/apps/:app/compare", MeAppCompare)
			// New-app templates declared by the apps an admin published (round 12).
			me.GET("/app-templates", MeAppTemplates)
			// Keep a version: its changes become the app's own (round 12; base_sha required).
			me.POST("/apps/:app/versions/keep", MeVersionKeep)
			me.POST("/apps/:app/agents/:agent/keep", MeAgentKeep)
			// Pressed runs not finished yet: the chat rail's Running box (the feed has a run only at its end).
			me.GET("/runs/in-flight", MeRunsInFlight)
			me.GET("/runs/measurements/logs", MeRunMeasurementLogs)
			me.GET("/services/queue", MeServicesQueue)
			me.GET("/marketplace/services", MeMarketplaceServices)
			me.POST("/services/cancel", MeServicesCancel)
			me.PATCH("/services", MePatchService)
			// Usage metering + compute budgets (me_usage.go).
			me.GET("/usage", MeUsage)
			me.GET("/usage/rates", MeUsageRates)
			me.POST("/apps/:app/proposals", MeAppProposalsStage) // stage a candidate-experiment slate
			me.PUT("/apps/:app/ui", MeUpdateAppUI)               // write/create surface markdown
			me.PUT("/apps/:app/ui/:surface", MeUpdateAppUISurface)
			me.POST("/apps/:app/ui/generate", MeGenerateAppUI) // AI-generate surface from config
			me.GET("/apps/:app/config", MeAppConfig)           // read xpcloud.yaml
			me.PUT("/apps/:app/config", MeUpdateAppConfig)     // write xpcloud.yaml (YAML-validated)
			me.GET("/apps/:app/files", MeAppFile)              // one workflow definition file (DAG / notes / code)
			me.GET("/apps/:app/bundle", MeAppBundleFile)       // read-only: any bundle file or directory (the chat's app_file tool)
			// Prompt editor — analyst & judge prompt cards. List unions local
			// overrides with inherited shared-skill prompts; PUT/DELETE write a
			// LOCAL override in the caller's own app only (never the shared file).
			me.GET("/apps/:app/prompts", MeAppPrompts)
			me.GET("/apps/:app/prompts/:name", MeAppPrompt)
			me.PUT("/apps/:app/prompts/:name", MeUpdateAppPrompt)
			me.DELETE("/apps/:app/prompts/:name", MeDeleteAppPrompt)
			me.POST("/apps/:app/skills", MeAppAddSkill) // add a kind=skill repo to skill_imports[]
			// Repo workflow — fork a showcase app, publish your tree
			// to YOUR xp.io repo, propose changes upstream as a PR.
			me.POST("/apps/:app/update", MeAppUpdate) // pull upstream updates (three-way merge)
			me.POST("/apps/:app/fork", MeAppFork)
			me.POST("/apps/:app/publish", MeAppPublish)
			me.POST("/apps/new", MeAppNew) // a brand-new app from the research-app starter
			me.POST("/apps/:app/propose", MeAppPropose)
			// Experiments — read-only observability for experiments[]
			// (hypothesis × variants × dataset/casebook × metric).
			me.GET("/experiments", MeExperiments) // cross-app aggregate (Workstream F)
			me.GET("/apps/:app/experiments", MeAppExperiments)
			// The caller's queued / running / recent runs for one install,
			// read on the scheduler via a queue_read intent (me_app_queue.go).
			me.GET("/apps/:app/queue", MeAppQueue)
			me.GET("/apps/:app/experiments/:id", MeAppExperiment)
			me.GET("/apps/:app/experiments/:id/case/:caseId", MeAppExperimentCase)
			// WRITE path (W1). Until this existed nothing could create an
			// experiment or define its metric/scope — the only writer was the
			// machine-only internal bridge below. Queues a patch_experiment
			// intent; the scheduler holds the PVC and does the edit.
			me.POST("/apps/:app/experiments", MeAppExperimentUpsert)
			me.PATCH("/apps/:app/experiments/:id", MeAppExperimentUpsert)
			// A study (experiments compared on one metric) defined — and with
			// ?run=1 run — in one call. Same patch_experiment intent as above,
			// validated against the agent's workflow (me_studies.go).
			me.POST("/agents/:agent/experiments", MeStudyDefine)
			// "study" is retired: alias of the route above.
			me.POST("/agents/:agent/studies", deprecatedRoute("/api/v1/me/agents/:agent/experiments"), MeStudyDefine)
			// Workflows and runs in the verb contract's shape
			// (me_canonical_routes.go); the routes above that they supersede
			// answer with a Deprecation header naming these.
			me.GET("/agents/:agent/workflows/:workflow", MeWorkflowGet)
			me.PATCH("/agents/:agent/workflows/:workflow", withParams(MeLoopPatch, agentWorkflowParams))
			me.DELETE("/agents/:agent/workflows/:workflow", withParams(MeLoopDelete, agentWorkflowParams))
			me.POST("/agents/:agent/workflows/:workflow/run", MeWorkflowRun)
			me.POST("/agents/:agent/workflows/:workflow/cancel", withParams(MeLoopStop, agentWorkflowParams))
			me.POST("/runs/:run_id/feedback", MeRunFeedback)
			// The LIFECYCLE. Separate from the upsert because these are not
			// edits to a definition — they are decisions about a study, and
			// conclude/checkpoint/fork/revert each mean something the
			// define-shaped body cannot express.
			me.POST("/apps/:app/experiments/:id/control", MeAppExperimentControl)
			// Discard / restore results: tombstones, never deletes (me_experiment_discard.go).
			me.POST("/apps/:app/experiments/:id/discard", MeAppExperimentDiscard)
			// FinData SQL — self-service warehouse credentials. The role is an
			// entitlement provisioned by an operator; minting is what makes it
			// usable, and the password is shown exactly once.
			// LQT strategy registry — the read behind the strategy workspace.
			// Scoped to the caller: an LQT tenant IS a lum.id user id
			// (lqt-auth parses the sub as the tenant), so the predicate is
			// the session's own id and no request field reaches it.
			me.GET("/strategies", MeStrategies)
			// One strategy WITH its body, same tenant predicate. The :id filters
			// WITHIN the caller's scope — another tenant's id returns not-found.
			me.GET("/strategies/:id", MeStrategyDetail)
			// SQL console backend. Same code path chat's data_query uses, so the
			// two cannot drift. NOT routed via /dataapp-proxy/findata/, which
			// overwrites Authorization with a shared service PAT and would erase
			// who ran the query.
			me.POST("/data-query", MeDataQuery)
			me.GET("/findata-sql", MeFindataSQL)
			me.POST("/findata-sql/credential", MeFindataSQLMint)
			// Delegated Claude-pool management. Ordinary-user routes on
			// purpose: a delegate holds no role, so RequireAdmin would refuse
			// them. Each handler re-derives the caller's managed pools and
			// checks them against the resource being touched — see
			// claude_pool_manager.go. `manage` answers 200-with-nothing for a
			// non-manager so the UI can hide the section without the API
			// relying on that hiding.
			me.GET("/claude-pool/manage", MeClaudePoolManage)
			me.POST("/claude-pool/accounts/:email/drain", MeClaudePoolAccountDrain)
			me.POST("/claude-pool/reset-window", MeClaudePoolResetWindow)
			me.DELETE("/findata-sql/credential", MeFindataSQLRevoke)
			// Read the stored credential back. PAT-with-scope only — a browser
			// session must never be able to read a standing warehouse password,
			// which is what keeps an XSS on lum.id out of the warehouse.
			me.GET("/findata-sql/credential", MeFindataSQLReveal)
			me.GET("/intents/:id", MeIntentGet)
			// Permanently dismiss a failed/optimistic install card by app name.
			me.DELETE("/install-intents/:name", MeInstallIntentDelete)
			// Submit target for lumid:form widgets — allowlisted actions only.
			me.POST("/form-action", MeFormAction)
			// GPU rentals store — backs the me://gpu-rentals read source.
			me.GET("/gpu-rentals", MeGpuRentalsList)

			// Per-loop control.
			me.PATCH("/loops/:app/:loop", deprecatedRoute("/api/v1/me/agents/:agent/workflows/:workflow"), MeLoopPatch)
			me.POST("/loops/:app/:loop/run", deprecatedRoute("/api/v1/me/agents/:agent/workflows/:workflow/run"), MeLoopRunNow)
			me.POST("/loops/:app/:loop/stop", deprecatedRoute("/api/v1/me/agents/:agent/workflows/:workflow/cancel"), MeLoopStop)
			me.GET("/loops/health", MeLoopsHealth)

			// Per-(app, key) secrets.
			me.GET("/apps/:app/secrets", MeSecretsList)
			me.PUT("/apps/:app/secrets/:key", MeSecretPut)
			me.DELETE("/apps/:app/secrets/:key", MeSecretDelete)
			me.GET("/apps/:app/secrets/:key/value", MeSecretFetchValue)
			// Live-verify a pasted Claude credential against Anthropic + store
			// it only if it authenticates (backs the "Connect Claude" popup).
			me.POST("/apps/:app/secrets/claude-verify", MeSecretClaudeVerify)

			// Power Automate inbound webhook lifecycle. The Outlook
			// bridge workaround for users whose org blocks Microsoft
			// Graph OAuth: user pastes the minted URL into a Power
			// Automate flow that fires on new email.
			me.POST("/power-automate-tokens", MePowerAutomateTokenMint)
			me.GET("/power-automate-tokens", MePowerAutomateTokenStatus)
			me.DELETE("/power-automate-tokens", MePowerAutomateTokenRevoke)
			// Pre-baked PA package .zip the user imports at
			// make.powerautomate.com → My flows → Import. Webhook
			// URL is hard-coded into the HTTP action so post-import
			// the user just confirms the Outlook connection and
			// saves. Always rotates the underlying token.
			me.GET("/power-automate-tokens/flow-template", MePowerAutomateFlowTemplate)
			// One-click "send me a test email through my flow" — verifies
			// the outbound POWER_AUTOMATE_SEND_URL end-to-end without
			// the user needing a PAT + curl.
			me.POST("/apps/lumid-outlook-pa/test-send", MeOutlookPATestSend)

			// Cycle-level feedback (Hook 2 keystone). Same backend
			// for clickable UI + conversational-agent give_feedback tool. Superseded by
			// POST /runs/:run_id/feedback {verdict: good|bad|neutral}.
			me.POST("/cycles/feedback", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeCycleFeedback)

			// Improvement ledger — every change to an intent across
			// the six axes (examples/standard/recipe/pieces/memory/
			// rules). POST appends a row; the cycle-feedback handler
			// above also dual-writes here. GET returns events +
			// axis_movements summary for the Intent detail page.
			me.POST("/feedback", MeFeedbackSave)
			me.GET("/intents/:id/audit", MeIntentAudit)

			// Conversational shell — the natural-interaction layer.
			// The agent calls the same tools the UI buttons would call.
			me.POST("/agent/chat", MeAgentChat)
			// Streaming sibling — same body shape, SSE-style chunked
			// response. The frontend reads via fetch().body.getReader()
			// to render text deltas + tool-call events as they arrive,
			// instead of waiting 5-10s for a synchronous reply.
			me.POST("/agent/chat/stream", MeAgentChatStream)
			// Composer focus: best-effort resume of a paused sandbox (always 204).
			me.POST("/agent/chat/prewarm", MeAgentChatPrewarm)
			// "Continue in terminal": sandbox commits + pushes cc/<thread> (me_agent_chat_continue.go).
			me.POST("/agent/chat/:thread/continue-in-terminal", MeAgentChatContinueInTerminal)
			// Session transcript as .jsonl for `claude --resume` on the user's machine.
			me.GET("/claude-sessions/:conv/export", MeClaudeSessionExport)
			// Tool approval — unblocks a destructive tool pending user consent.
			me.POST("/agent/chat/tool-approve", MeAgentToolApprove)
			// Studio surface interactions (closed vocabulary, no payload
			// bodies). The caller's identity comes from the session, never
			// the body.
			me.POST("/interaction-events", MeInteractionEventRecord)
			// Cooperative stop for a live Claude Code turn (see
			// me_agent_claude_code.go) — beats aborting the fetch, which
			// SIGKILLed the CLI and discarded partial work.
			me.POST("/agent/chat/interrupt", MeAgentChatInterrupt)
			// Studio's tools over MCP, for Claude Code in the user's sandbox (me_mcp.go).
			me.POST("/mcp", MeMCP)
			// A detached turn (stream_id): replay + follow after a reload, and Stop.
			me.GET("/agent/chat/stream/:id", MeAgentChatStreamResume)
			me.POST("/agent/chat/stream/:id/stop", MeAgentChatStreamStop)
			// super_admin-only tenant inspection — read-only view of another
			// tenant's checkpointed Claude Code state via the sandbox gateway.
			// Replaces the retired super_admin shared-workspaces-root affordance.
			me.GET("/agent/admin/tenant", MeAgentAdminTenant)
			// Persistent "always allow" grants for destructive tools —
			// written by tool-approve with always=true; listed/revoked here.
			me.GET("/agent/tool-grants", MeAgentToolGrants)
			me.DELETE("/agent/tool-grants/:name", MeAgentToolGrantRevoke)
			// Available LLM backends — populates the model dropdown
			// in StudioChat. Returns [{id, displayName, default}].
			me.GET("/agent/models", MeAgentModels)

			// Installed xpio agents — populates the agent picker in
			// StudioChat. Chat body can set agent_id to ground the
			// turn in that agent's bank.
			me.GET("/agents", MeAgentsList)

			// User-defined personas — custom system prompts + tool
			// subsets. Chat body sets persona_id to apply.
			me.GET("/personas", MePersonasList)
			me.GET("/personas/:id", MePersonaGet)
			me.POST("/personas", MePersonaSave)
			me.DELETE("/personas/:id", MePersonaDelete)

			// Artifacts — saved long-form output from chat: markdown/code/
			// json/text plus the rendered kinds (chart, vega, candles, table)
			// and the media kinds (image, audio, pdf). Backed by the
			// `me_artifacts` table via models.MeArtifact — NOT by tenant files,
			// which is what an earlier version of this comment claimed.
			//
			// POST is the write path for the Claude Code provider, whose turn runs
			// in claude-sandbox and can only reach Lumid over MCP; the native
			// save_artifact tool is dispatched in-process and never passes through
			// here. See MeArtifactCreate.
			me.GET("/artifacts", MeArtifactsList)
			me.POST("/artifacts", MeArtifactCreate)
			me.GET("/artifacts/:id", MeArtifactGet)
			me.DELETE("/artifacts/:id", MeArtifactDelete)

			// Persistent chat history — sidebar in StudioChat. One
			// file per thread under ~/.tenants/<userID>/.chats/.
			me.GET("/chats", MeChatsList)
			me.GET("/chats/:id", MeChatGet)
			me.POST("/chats", MeChatSave)
			me.DELETE("/chats/:id", MeChatDelete)

			// Tier-1 quota state — read-only. Used by /app/loops to
			// render the "Free tier reached" banner + per-loop hints.
			// Writes flow through /internal/usage/charge below.
			me.GET("/limits", MeLimits)

			// Claude account-pool session recording (lum.id/claude). Owner
			// reads own transcripts; recording is on by default, opt-out here.
			me.GET("/claude-sessions", MeClaudeSessions)
			me.GET("/claude-sessions/:conv", MeClaudeSessionDetail)
			me.DELETE("/claude-sessions/:conv", MeClaudeSessionDelete)
			me.GET("/claude-recording", MeClaudeRecordingGet)
			me.POST("/claude-recording", MeClaudeRecordingSet)
			// Self-serve pool consumption (5h/7d windows + per-model 7d) —
			// powers the chatbox QuotaMeter for claude-code models.
			me.GET("/claude-usage", MeClaudeUsage)

			// Today summary — server-side aggregation of journal
			// entries + drafts queue + quota state for the /app/loops
			// "Today" section. One round-trip per page load; UI
			// renders headlines[] directly without per-app fan-out.
			me.GET("/today", MeToday)

			// Phase D2 — storage usage snapshot per tenant. Cached
			// 5 min; under {used_bytes, cap_mb, fraction, largest_path}.
			me.GET("/storage", MeStorage)

			// Phase D4 — external-API audit log. Same usage_events
			// table Tier-1 counts against (kind=external_api); now
			// human-readable so the user can see every Gmail send /
			// calendar create / Slack post their AI made.
			me.GET("/audit", MeAudit)

			// Phase S3-B — cycle inspector. List + drill-down for
			// the user's per-app cycle artifacts (step outputs +
			// prompt audit + summary).
			me.GET("/cycles", MeCyclesList)
			me.GET("/cycles/:app/:loop/:ts", MeCycleDetail)
			// Grep a single cycle's run-log + issues (transcript + journal +
			// step errors) for a query string.
			me.GET("/cycles/:app/:loop/:ts/search", MeCycleLogSearch)
			// Per-run PROVENANCE — the versioned assets this run used.
			me.GET("/cycles/:app/:loop/:ts/provenance", MeCycleProvenance)
			// Dataset / casebook explorer for the app-overview page.
			me.GET("/apps/:app/datasets", MeAppDatasets)
			me.GET("/apps/:app/dataset-file", MeAppDatasetFile)
			me.GET("/apps/:app/data-file", MeAppDataFile) // an app's own data/sets/ file (direct, else as last saved)
			me.GET("/apps/:app/casebook", MeCasebook)
			// One case, analyst-safe (no ground truth) — the Studio case
			// browser's detail read. See MeCasebookCase for why this is a
			// route and not a readOnlyAppDataTools entry.
			me.GET("/apps/:app/casebook/:case_id", MeCasebookCase)
			// Per-case data↔metric mapping log (AI labeling/scoring records).
			me.GET("/apps/:app/casebook/case-log", MeCaseLog)
			// A case's full evaluation report (per-Q breakdown + cited evidence).
			me.GET("/apps/:app/case-report", MeCaseReport)
			// Live execution feed — tail journal.jsonl for a running cycle.
			me.GET("/apps/:app/cycle-log", MeCycleLog)
			// DB-backed, unlike cycle-log/runs/cycles above: identity has no
			// tenant disk, so this is the only path by which the Outputs tier
			// can see anything at all.
			me.GET("/apps/:app/latest-output", MeAppLatestOutput)
			// Variant trajectory tree (baseline → per-cycle variants → champion trunk).
			me.GET("/apps/:app/trajectory", MeTrajectory)
			// Trajectory control-signal channel (right-click "branch from here").
			me.POST("/apps/:app/trajectory/signal", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeTrajectorySignal)
			me.GET("/apps/:app/trajectory/signals", MeTrajectorySignals)
			// Goal-metric trajectory across cycles (improvement over iterations).
			me.GET("/apps/:app/loops/:loop/metric-series", MeLoopMetricSeries)
			// Branching-runtime ops + recommender (thin shims over the
			// lumid-trajectory CLI; HOME bound to the caller's tenant root).
			me.GET("/apps/:app/next-actions", MeNextActions)                                                                              // recommender: what to do next
			me.GET("/apps/:app/loops/:loop/lineage", MeLoopLineage)                                                                       // branch tree (parent_run_id edges)
			me.POST("/apps/:app/loops/:loop/enqueue", deprecatedRoute("/api/v1/me/agents/:agent/workflows/:workflow/run"), MeLoopEnqueue) // Phase C: fan-out variants → trajectory queue
			me.POST("/apps/:app/runs/:ts/promote", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeRunPromote)                     // mark chosen branch
			me.POST("/apps/:app/runs/:ts/discard", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeRunDiscard)                     // grey out a run
			// Hard-remove a single workflow (loop) from one of the caller's apps.
			me.DELETE("/apps/:app/loops/:loop", deprecatedRoute("/api/v1/me/agents/:agent/workflows/:workflow"), MeLoopDelete)
			// Direct workflow compose (composer wizard — instant, no chat LLM).
			me.POST("/workflows/compose", MeComposeWorkflow)
			// Server-truth validation of a composed draft (manifest_lint +
			// pipeline_shape) for the new-workflow wizard's validation card.
			me.POST("/workflows/validate", MeValidateWorkflow)
			// Engine-revamp human checkpoint — approve/revamp a cycle's
			// held actions; writes the engine's side files for next cycle.
			me.POST("/cycles/:app/:loop/:ts/review", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeCycleReview)

			// Workstream E — skills as a first-class surface: inventory
			// (used_by + versions + CI health), catalog discovery, detail.
			me.GET("/skills", MeSkills)
			me.GET("/skills/discover", MeSkillsDiscover)
			me.GET("/skills/:owner/:name", MeSkillDetail)

			// Phase S3-D — knowledge browser. Per-agent bank.jsonl
			// listing + paginated memories with kind filter.
			me.GET("/knowledge/agents", MeKnowledgeAgents)
			me.GET("/knowledge/agents/:id/memories", MeKnowledgeMemories)
			// Marketplace kind=agent consumption: delta-sync a published
			// bank into the caller's tenant KG (subscribe_bank intent).
			me.POST("/knowledge/subscriptions", MeKnowledgeSubscribe)

			// Approval queue — drafts produced by personal-agent's
			// email/draft + calendar/propose skills. The send action
			// enqueues an intent the picker drains (Gmail call lands
			// in the tenant context with their OAuth grant); edit +
			// dismiss are state-only updates.
			me.GET("/drafts", MeDraftsList)
			me.POST("/drafts/:id/send", MeDraftSend)
			me.POST("/drafts/:id/edit", MeDraftEdit)
			me.POST("/drafts/:id/dismiss", MeDraftDismiss)

			// Workflow surface — W1 (unifies xpio loops + n8n workflows).
			// /me/workflows ≈ "list everything you have running" across
			// runtimes; the per-slug detail returns the full definition.
			me.GET("/workflows", MeWorkflows)
			me.GET("/workflows/:slug", MeWorkflowDetail)
			me.POST("/workflows/import-from-n8n", MeImportFromN8n)

			// Runs — unified history across runtimes + SSE state-stream
			// for live "lights" in /studio/runs.
			me.GET("/runs", MeRuns)
			me.GET("/runs/:run_id", MeRunDetail)
			me.POST("/runs/:run_id/mark", deprecatedRoute("/api/v1/me/runs/:run_id/feedback"), MeRunMark)
			me.GET("/runs/stream", MeRunsStream)
			// Guide progress (me_guides.go): ticks show up on /runs/stream.
			me.GET("/guides/:app/:guide", MeGuideGet)
			me.PUT("/guides/:app/:guide/steps/:step", MeGuideStepPut)
			me.GET("/refs/resolve", MeRefsResolve)
			me.GET("/apps/:app/git", MeAppGit)
			me.GET("/apps/:app/repo/tree", MeAppRepoTree)
			me.GET("/apps/:app/repo/commits", MeAppRepoCommits)
			me.GET("/apps/:app/repo/commits/:sha", MeAppRepoCommit)
			me.POST("/apps/:app/git/sync", MeAppGitSync)

			// Fleet — P4. Cross-workflow rollup: per-workflow health +
			// 30d cost/tokens/learning, plus fleet totals.
			me.GET("/portfolio", MePortfolio)

			// Mind — the Improve surface (W4). Per-workflow report
			// cards (plain-English deltas) + on-demand skill evaluation.
			me.GET("/mind/workflow/:slug", MeMindWorkflow)
			me.GET("/mind/skills", MeMindSkills)
			me.POST("/mind/evaluate", MeMindEvaluate)
		}

		// Per-run refresh credential (run_credential.go). A tenant cycle trades
		// LUMID_RUN_REFRESH for its own 15-min lum.id bearer here, and hands it
		// back when the run ends. Authenticated by the credential itself.
		v1.POST("/run-credential/refresh", RunCredentialRefresh)
		v1.POST("/run-credential/revoke", RunCredentialRevoke)

		// The run-reporting slice of /internal: what a CYCLE calls. Bridge secret
		// exactly as before (daemon, operator cycles, old schedulers), OR a run
		// credential, in which case each handler refuses any write outside the
		// credential's own user (and app). Tenant cycles no longer get the
		// bridge secret, which let app code mint tokens for ANY user.
		runInternal := v1.Group("/internal", RequireBridgeOrRunCredential())
		{
			// Tier-1 caps: the cycle charges its own LLM / external calls.
			runInternal.POST("/usage/charge", InternalUsageCharge)
			// Would this take the user's app over its compute.budget? claude-proxy's
			// pre-call gate and a cycle's pre-spend check (internal_budget_verdict.go).
			runInternal.POST("/budget-verdict", InternalBudgetVerdict)
			// A detached Run-now posts its own result (bin/lumid-run-cycle).
			runInternal.POST("/me-intents/:id/result", InternalMeIntentResult)
			// ...and keeps its claim fresh while it runs, so a run longer than
			// staleClaimAfter is not re-queued and run a second time.
			runInternal.POST("/me-intents/:id/alive", InternalMeIntentAlive)
			// Trajectory control signals for installs identity cannot see —
			// the runner claims them at cycle start, appends them to its
			// signals.jsonl, then acks (app_runner._sync_identity_overlays).
			runInternal.POST("/app-signals/claim", InternalAppSignalsClaim)
			runInternal.POST("/app-signals/ack", InternalAppSignalsAck)
			// Cross-node run store — the cycle self-reports each run's metrics
			// here so the Studio trajectory/experiments surfaces (which can't
			// read the scheduler PVC) can reconstruct run history. App-agnostic.
			runInternal.POST("/app-runs", InternalAppRunRecord)
			// A run's steps as they go (LumidOS run_progress.py); the newest snapshot per run, in Redis.
			runInternal.POST("/app-run-progress", InternalAppRunProgress)
			// Experiment state, same reason as app-runs: the ledger is on the
			// scheduler volume and identity mounts none.
			runInternal.POST("/app-experiments", InternalAppExperimentRecord)
		}

		// Internal service-to-service surface. The scheduler/picker
		// (Python) calls /usage/charge at cycle-fire time + per LLM /
		// external-API call to atomically check-and-record against the
		// Tier-1 caps. Bridge-secret gated (X-Bridge-Secret header);
		// never reachable from the public surface.
		internal := v1.Group("/internal", RequireBridge())
		{
			// The scheduler daemon mints each TENANT cycle a per-run refresh
			// credential (run_credential.go) so the cycle never holds this secret.
			internal.POST("/run-credential", InternalRunCredentialMint)
			// xpcloud git events (CLAUDE-CODE.md section 8).
			internal.POST("/xpio/events", InternalXpioEvent)
			// The lum.id/data hub reports its job line; the answer carries the
			// line's supply and Services-page cancels (warehouse_line.go).
			internal.POST("/warehouse-line", InternalWarehouseLine)
			// Each scheduler shard pushes the sizes of the apps it keeps per
			// person (me_storage.go); /me/storage answers from them.
			internal.POST("/app-storage", InternalAppStorage)
			// DB-backed /me/apps intent queue — the scheduler picker claims
			// pending intents (atomic SKIP LOCKED) + posts results back.
			internal.POST("/me-intents/claim", InternalMeIntentsClaim)
			// (/me-intents/:id/result, /usage/charge, /budget-verdict, /app-signals/*, /app-runs
			// and /app-experiments are in runInternal above.)
			// Decrypted per-(user,app) secrets for the scheduler to inject
			// into the cycle env (pure-UI credential path).
			internal.POST("/app-secrets/fetch", InternalAppSecretsFetch)
			// The same pure-UI credential path for the FinData warehouse: the
			// sandbox opens the SQL connection on the user's behalf, so it
			// needs their minted password. Bridge-authed for the reason the
			// handler documents — this is the ONLY route that decrypts it, and
			// it must never be reachable with a user's own token.
			internal.POST("/findata-sql/fetch", InternalFindataSQLFetch)
			// Proposals, same reason as app-runs/app-experiments: the ledger is on
			// the scheduler volume and identity mounts none. Bridge-only — no
			// cycle-side caller posts here.
			internal.POST("/app-proposals", InternalAppProposalRecord)
			// The installed app's own spec — same reason again, but for the
			// DECLARATION rather than the results. Without it every read
			// surface describes the PUBLISHED bundle, so an experiment defined
			// through chat (which edits the install) stayed invisible to the
			// very tools that had just created it.
			internal.POST("/app-spec", InternalAppSpecRecord)
			internal.POST("/app-offers", InternalAppOffers)
			// A running service_command's progress ("14 of 36 questions"), best effort (round 12).
			internal.POST("/service-commands/progress", InternalServiceCommandProgress)
			// Claude Code quota reporter — each account's cron/stop-hook
			// POSTs here; no user session, only X-Bridge-Secret.
			internal.POST("/claude-quota/report", InternalClaudeQuotaReport)
			// Claude account-pool lease — claude-proxy (lum.id/claude) asks
			// for the healthiest pooled account's access token.
			internal.POST("/claude-token/lease", InternalClaudeTokenLease)
			// SoC LLM gateway key pool (soclaas) — claude-proxy rotates across
			// these for the SoC-routed models; see soc_keys.go.
			internal.GET("/soc-keys", InternalSocKeys)
			internal.POST("/soc-keys/bench", InternalSocKeyBench)
			internal.POST("/soc-keys/usage", InternalSocKeyUsage)
			internal.POST("/model-usage", InternalModelUsage)
			// Pool-wide account bench — claude-proxy reports a 401/403 here so
			// the cooldown applies across every proxy replica, not just the pod
			// that saw the failure.
			internal.POST("/claude-account/bench", InternalClaudeAccountBench)
			// Serving-path mid-life 401 — the proxy was refused on a token it
			// had just leased, which means the family was invalidated by
			// something other than our own rotation. Records the at-risk
			// signal while the account is STILL SERVING; the snapshot probe
			// discovers this minutes later, and only sometimes.
			internal.POST("/claude-account/mid-life-401", InternalClaudeAccountMidLife401)
			// Field-box fingerprint adoption — each proxy replica reports the
			// client version triples it saw, and reads back ONE aggregated
			// pool. Central because the replicas must present an identical
			// identity per box; adopting per-pod would split it during exactly
			// the version transitions that matter.
			internal.POST("/claude-fingerprint/observe", InternalClaudeFingerprintObserve)
			internal.GET("/claude-fingerprint/pool", InternalClaudeFingerprintPool)
			// Pool health for external monitoring (opsagent's claude_pool
			// dimension). DB-only — deliberately NOT the /admin/claude-quota
			// dashboard, which live-probes every account against Anthropic and
			// is far too expensive to run on a sweep interval.
			internal.GET("/claude-pool/health", InternalClaudePoolHealth)
			// Per-user "act as <sub>" bridge credential — claude-proxy mints one
			// to forward LumidOS tool calls to a backend as the resolved user,
			// without the client ever holding a broad backend PAT.
			internal.POST("/mint-user-token", InternalMintUserToken)
			// Batch user-existence check — the scheduler stops scheduling (and
			// the archive tool moves aside) tenant trees whose user is gone.
			// Unlike mint's 404, exists:false here is never a DB error.
			internal.POST("/users/exists", InternalUsersExists)
			// Claude session recording — claude-proxy posts each turn's full
			// request+response; stored delta-compacted (respects opt-out).
			internal.POST("/claude-transcript", InternalClaudeTranscript)
			// Loops dashboard feed — the lumid-scheduler daemon POSTs its live
			// loop/app state here every discovery pass; cached in Redis so
			// /admin/loops reflects the SCHEDULER's fs, not identity's empty one.
			internal.POST("/loops-summary", InternalLoopsSummary)
		}

		// Inbound webhook for Power Automate's Outlook bridge. The
		// path-segment <token> IS the auth; no Authorization header
		// (Power Automate's HTTP step can set them but the simpler
		// integration is URL-only). Per-user random secret, hashed
		// at rest. Lives outside /me on purpose — Power Automate
		// doesn't have a lum.id session.
		v1.POST("/inbox/power-automate/:token", InboxPowerAutomateReceive)

		// super_admin-only — billing/accounting/secrets endpoints.
		superAdmin := v1.Group("/admin", RequireSuperAdmin())
		{
			// Lightweight probe for nginx auth_request on /quota and other
			// super_admin-only pages. Returns 200 if the session cookie or
			// bearer token belongs to a super_admin, otherwise 401/403.
			superAdmin.GET("/super-check", SuperAdminCheck)
			// Use counts of superseded routes + chat tools: what VERBS.md stage 3
			// (remove after two releases with zero use) is decided on.
			superAdmin.GET("/deprecations", AdminDeprecations)
			superAdmin.GET("/oauth-clients", AdminOAuthClientsList)
			// Reset the per-user SHORT-window quota clock. super_admin, not admin:
			// it hands capacity back to users, which is a budget decision.
			superAdmin.POST("/claude-pool/reset-window", AdminClaudePoolResetWindow)
			// Add prepaid credit (sandboxes, GPU machines) to one person: handing out money.
			superAdmin.POST("/user-credits/:email/grant", AdminUserCreditGrant)
			// FIXED 2026-09-02 (security audit finding): these three used to sit
			// in adminQuota below, reachable by plain `admin`. That contradicted
			// BOTH the public docs (claude_pool.md's "Session recording" section:
			// "super_admin operators can read any user's [session] — full content
			// — treat the pool as operator-visible") AND this file's own
			// claude_transcript.go header comment ("(super_admin: all users)") —
			// only the actual route registration disagreed. Full recorded
			// session content is prompts, tool call args/results, file
			// contents and model responses for potentially every `user`-role
			// account; moved to super_admin to match the two other places that
			// already stated that intent, rather than picking the third,
			// more permissive one as the source of truth. `/claude-field-boxes`
			// (aggregate per-field-box traffic + health, no per-user content)
			// deliberately stayed in adminQuota below — it was never the thing
			// this finding was about.
			superAdmin.GET("/claude-sessions", AdminClaudeSessions)
			superAdmin.GET("/claude-sessions/:conv", AdminClaudeSessionDetail)
			superAdmin.DELETE("/claude-sessions/:conv", AdminClaudeSessionDelete)
			// New pool = a new named grant of subscription budget with its own
			// owner_sub — that's the same "hands out capacity" character as
			// reset-window above, so creation sits at super_admin. Every other
			// pool operation (view, update, delete, membership) is ordinary
			// structural administration over a pool that already exists and
			// stays admin-level in adminQuota below.
			superAdmin.POST("/claude-pools", AdminClaudePoolCreate)
			// Delegating pool-account management is the same "hand out
			// capacity" act as creating a pool or resetting a window, one
			// level removed — so it sits at the same gate, not at admin.
			superAdmin.POST("/claude-pools/:id/members/:user_sub/manager", AdminClaudePoolSetManager)
		}

		// admin + super_admin — Claude Code quota dashboard (/quota page) and
		// pool aggregate stats. Full per-user session TRANSCRIPT CONTENT is
		// super_admin-only — see the superAdmin group above, not here.
		adminQuota := v1.Group("/admin", RequireAdmin())
		{
			adminQuota.GET("/claude-quota", AdminClaudeQuota)
			adminQuota.GET("/claude-user-usage", AdminClaudeUserUsage)
			// Direct Anthropic API keys (not pooled accounts): per-key tokens + status.
			adminQuota.POST("/claude-api-usage", AdminClaudeAPIUsageIngest)
			adminQuota.GET("/claude-api-usage", AdminClaudeAPIUsage)
			adminQuota.POST("/claude-api-usage/clear", AdminClaudeAPIUsageClear)
			adminQuota.GET("/openrouter-balance", AdminOpenRouterBalance)
			adminQuota.GET("/vast-balance", AdminVastBalance)
			adminQuota.GET("/user-credits", AdminUserCredits) // what each person has left (lum.id/code, Users tab)
			adminQuota.GET("/onprem-gpu-stats", AdminOnpremGpuStats)
			adminQuota.GET("/claude-account-users", AdminClaudeAccountUsers)
			adminQuota.POST("/claude-token", AdminClaudeTokenAdd)
			adminQuota.DELETE("/claude-token/:email", AdminClaudeTokenDelete)
			// SoC LLM gateway key pool (lum.id/code "SoC API keys" panel).
			adminQuota.GET("/soc-keys", AdminSocKeysList)
			adminQuota.GET("/soc-keys/usage", AdminSocKeysUsage)
			adminQuota.GET("/model-usage", AdminModelUsage)
			adminQuota.GET("/token-totals", AdminTokenTotals) // all-time tokens, every source (lum.id/code header)
			adminQuota.POST("/soc-keys", AdminSocKeyAdd)
			adminQuota.DELETE("/soc-keys/:id", AdminSocKeyDelete)
			adminQuota.POST("/soc-keys/:id/reset", AdminSocKeyReset)
			// Forensic snapshots taken at quarantine and at each re-add that
			// clears one — survives the re-add that would otherwise erase them.
			adminQuota.GET("/claude-token/:email/history", AdminClaudeTokenHistory)
			// Pause/resume a pooled account (graceful drain). ADMIN, not
			// super_admin, and deliberately the same level as the DELETE above:
			// an admin can already remove an account from the pool outright, so
			// putting a REVERSIBLE pause behind a higher bar made the safe
			// control harder to reach than the destructive one. It is also not
			// the reset-window case — that HANDS OUT budget, which is why that
			// one is super_admin; this only stops an account taking new work.
			adminQuota.POST("/claude-account/drain", AdminClaudeAccountDrain)
			// Label-only update — move an account between field boxes without
			// re-adding it (which would mean re-running `claude auth login`).
			adminQuota.PATCH("/claude-token/:email", AdminClaudeTokenLabel)
			// Per-field-box traffic + via_relay health — aggregate, not
			// per-user session content, so this stays admin-level.
			adminQuota.GET("/claude-field-boxes", AdminClaudeFieldBoxes)

			// Claude pool CRUD — splits the single shared account pool into
			// named ClaudePools (own accounts + member users). ADMIN, not
			// super_admin: this is structural administration exactly like the
			// account add/remove/drain above, and this codebase's own
			// precedent (the DELETE/drain pairing above) is that a destructive
			// op sits at the SAME gate as its reversible sibling, not above
			// it. See claude_pool_admin.go's file header. Creation itself is
			// the one exception — POST /claude-pools lives in the superAdmin
			// group above, not here.
			adminQuota.GET("/claude-pools", AdminClaudePoolList)
			adminQuota.PATCH("/claude-pools/:id", AdminClaudePoolUpdate)
			adminQuota.DELETE("/claude-pools/:id", AdminClaudePoolDelete)
			adminQuota.GET("/claude-pools/:id/members", AdminClaudePoolMembers)
			adminQuota.POST("/claude-pools/:id/members", AdminClaudePoolAddMember)
			adminQuota.DELETE("/claude-pools/:id/members/:user_sub", AdminClaudePoolRemoveMember)
			adminQuota.POST("/claude-pools/:id/members/:user_sub/primary", AdminClaudePoolSetPrimary)
		}
	}
}
