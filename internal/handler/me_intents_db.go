package handler

// DB-backed queue for /api/v1/me/apps intents. See models/me_app_intent.go
// for why this replaced the pod-local file queue on UKS.
//
// Producer  : insertIntent (called by writeIntent / writeIntentDirect).
// Consumer  : the scheduler-side me_intent_picker over the two X-Bridge-Secret
//             endpoints below (claim → run → result). The atomic claim uses
//             SELECT ... FOR UPDATE SKIP LOCKED so two pickers never double-run
//             a row.

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// meIntentIDRe validates an intent id (UUIDs, plus legacy shapes).
var meIntentIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// actionsNeedingBearer — intents whose picker step clones/pushes the caller's
// xp.io repos, so they need a short-lived user JWT to see PRIVATE repos. Public
// installs work without one; minting is best-effort.
var actionsNeedingBearer = map[string]bool{
	"install":        true,
	"update":         true,
	"publish_app":    true,
	"subscribe_bank": true,
	"add_skill":      true,
	// Git-backed edits commit AS the user (CLAUDE-CODE.md section 1), so the
	// scheduler needs their bearer to push, and their name/email to author.
	"patch_experiment":   true,
	"experiment_control": true, // experiments/<id>.yaml is a file of its own: its status is a commit
	"patch_loop":         true,
	"app_file_write":     true,
	"remove_loop":        true, // a trash-icon delete on a git install is the user's commit
	"sync_install":       true, // clones main or the published tag of the installed repo
	"run_loop":           true, // cycle's auto_publish pushes to the user's xpcloud repo
}

const (
	claimBatchSize  = 16               // max intents claimed per picker poll
	staleClaimAfter = 10 * time.Minute // claimed-but-not-completed → re-queue (picker crash)
	// maxClaimAttempts bounds that re-queue. staleClaimAfter assumes the PICKER
	// died for reasons unrelated to the intent, so retrying is free. When the
	// intent's own work is what kills the picker, that assumption inverts and
	// the retry becomes a poison pill: claim → crash → re-queue → claim, every
	// staleClaimAfter, forever, taking every other in-flight loop with it each
	// time. Observed 2026-08-12: one venue-link-matcher.match_cycle run_loop
	// intent OOM-killed lumid-scheduler 13 times over ~2h before an operator
	// killed it by hand.
	//
	// 3 is enough to ride out genuine picker crashes (pod eviction, rollout,
	// node drain) while capping a self-inflicted loop at three blast radii.
	maxClaimAttempts = 3
	// intentResultMax: the largest result body kept, below the MEDIUMTEXT
	// result column's 16 MiB.
	intentResultMax = 15 << 20
)

// insertIntent enqueues an intent and returns its id. `payload` may carry a
// "bearer" key (agent path pre-mints one); it's split into its own column so
// it never reaches the browser via MeIntentGet. When absent and the action
// needs xpcloud auth, we mint one here so UI-driven installs of the caller's
// PRIVATE repos can clone (this is why plain /me/apps installs of a private
// repo used to 404 even before the queue was broken).
func insertIntent(action, userSub string, payload map[string]any) (string, error) {
	return insertIntentTx(common.DB, action, userSub, payload)
}

// insertIntentTx is insertIntent inside the caller's transaction (db), so an
// intent and what points at it are committed together.
func insertIntentTx(db *gorm.DB, action, userSub string, payload map[string]any) (string, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	bearer, _ := payload["bearer"].(string)
	delete(payload, "bearer")
	if bearer == "" && actionsNeedingBearer[action] {
		if tok, err := xpcloudUserJWT(userSub); err == nil {
			bearer = tok // best-effort — a miss just means private clones 404 with a clear error
		}
	}
	if commitsAsUser[action] {
		addCommitIdentity(db, userSub, payload)
	}
	pj, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	row := models.MeAppIntent{
		ID:      uuid.New().String(),
		Action:  action,
		UserSub: userSub,
		Payload: string(pj),
		Bearer:  bearer,
		Status:  "pending",
	}
	if err := db.Create(&row).Error; err != nil {
		return "", err
	}
	if action == "uninstall" {
		if app, _ := payload["app"].(string); app != "" {
			clearGuideProgress(db, userSub, app)
		}
	}
	return row.ID, nil
}

// clearGuideProgress forgets every guide tick the user has for app. An uninstall
// ends that install's story: its ticks (a copy made, workflows added, "done in
// Claude Code") described an app and a fork that may be gone, and a fresh install
// must start the guide from the top (12-20: a reset account showed the own-copy
// step ticked from a deleted fork). Best effort: a store without the table is fine.
func clearGuideProgress(db *gorm.DB, userSub, app string) {
	if db == nil {
		return
	}
	db.Where("user_sub = ? AND app = ?", userSub, app).Delete(&models.MeGuideProgress{})
}

type claimedIntent struct {
	IntentID string         `json:"intent_id"`
	Action   string         `json:"action"`
	UserSub  string         `json:"user_sub"`
	Payload  map[string]any `json:"payload"` // bearer merged back in for the picker
}

// InternalMeIntentsClaim — POST /api/v1/internal/me-intents/claim (X-Bridge-Secret).
// Re-queues stale claims, then atomically claims up to claimBatchSize pending
// intents (FOR UPDATE SKIP LOCKED), returning them with bearer merged into
// payload for the picker.
func InternalMeIntentsClaim(c *gin.Context) {
	// Burn out poison pills BEFORE re-queueing, so an intent that has already
	// had maxClaimAttempts goes to `failed` instead of round-tripping again.
	// Ordering matters: re-queue first and the offender is pending again before
	// anything counts it.
	stale := time.Now().Add(-staleClaimAfter)
	if res := common.DB.Model(&models.MeAppIntent{}).
		Where("status = ? AND claimed_at < ? AND attempts >= ?", "claimed", stale, maxClaimAttempts).
		Updates(map[string]any{
			"status": "failed",
			"result": `{"ok":false,"error":"abandoned after ` +
				strconv.Itoa(maxClaimAttempts) +
				` claims without a result — the picker died every time it ran this intent, ` +
				`so it is being treated as the cause rather than a victim"}`,
			"completed_at": time.Now(),
		}); res.Error == nil && res.RowsAffected > 0 {
		log.Printf("me-intents: abandoned %d poison-pill intent(s) after %d claims with no result",
			res.RowsAffected, maxClaimAttempts)
	}

	// Re-queue crashed claims first (best effort, own statement).
	common.DB.Model(&models.MeAppIntent{}).
		Where("status = ? AND claimed_at < ?", "claimed", stale).
		Updates(map[string]any{"status": "pending", "claimed_at": nil})
	// A command service cancelled before the scheduler took it never starts.
	sweepCancelledServiceCommands()

	var claimed []claimedIntent
	err := common.DB.Transaction(func(tx *gorm.DB) error {
		var rows []models.MeAppIntent
		if err := tx.
			Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
			Where("status = ?", "pending").
			// Read intents first: a request is blocked on each one
			// (me_read_intent.go), while every other action is fire-and-poll.
			Order(clause.OrderBy{Expression: clause.Expr{
				SQL:                "CASE WHEN action IN ? THEN 0 ELSE 1 END, created_at asc",
				Vars:               []any{readIntentActions},
				WithoutParentheses: true,
			}}).
			Limit(claimBatchSize).
			Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		ids := make([]string, 0, len(rows))
		for i := range rows {
			ids = append(ids, rows[i].ID)
		}
		// attempts is incremented in the SAME statement that claims, so a picker
		// that dies before reporting still leaves the count advanced — that is
		// precisely the case the poison-pill guard needs to see.
		if err := tx.Model(&models.MeAppIntent{}).Where("id IN ?", ids).
			Updates(map[string]any{
				"status":     "claimed",
				"claimed_at": time.Now(),
				"attempts":   gorm.Expr("attempts + 1"),
			}).Error; err != nil {
			return err
		}
		for i := range rows {
			var p map[string]any
			if rows[i].Payload != "" {
				_ = json.Unmarshal([]byte(rows[i].Payload), &p)
			}
			if p == nil {
				p = map[string]any{}
			}
			if rows[i].Bearer != "" {
				p["bearer"] = rows[i].Bearer
			}
			// An lqt-mailbox deploy needs an `lqt:strategy`-SCOPED PAT, which the
			// login JWT in `bearer` is not — see lqt_strategy_pat.go. Merged here,
			// never persisted, exactly like `bearer`.
			attachLQTStrategyPAT(rows[i].Action, rows[i].UserSub, p)
			// A command service runs as its CALLER: their bearer is minted now,
			// at claim time, for this one run (me_measure_command.go). Merged
			// here, never persisted.
			if rows[i].Action == serviceCommandAction {
				attachServiceCommandBearer(rows[i].UserSub, p)
			}
			claimed = append(claimed, claimedIntent{
				IntentID: rows[i].ID,
				Action:   rows[i].Action,
				UserSub:  rows[i].UserSub,
				Payload:  p,
			})
		}
		return nil
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "claim: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{"intents": claimed},
	})
}

// ── Retryable write conflicts ────────────────────────────────────────────────
//
// MySQL 1213 (deadlock) and 1205 (lock wait timeout) are RETRYABLE BY DESIGN —
// the server's own message says "try restarting transaction". They are not
// failures of the request, they are the server picking a victim so someone can
// make progress, and the victim is expected to come back.
//
// This path had no retry, so a deadlock surfaced as a 500 and the cycle's
// result was DISCARDED. Measured 2026-08-31: a home-k3s cycle Job ran
// successfully, produced a real digest, posted its result, and got
//
//	me_intents_db.go:216 Error 1213 (40001): Deadlock found when trying to get
//	lock; try restarting transaction
//
// The intent stayed un-completed, the run never reached me_app_runs, and every
// surface that reads it (studio trajectory, experiments, the cohort-submissions
// reviewer view) showed silence. The work was done and then thrown away.
//
// The contention is structural, not incidental: InternalMeIntentsClaim holds
// `FOR UPDATE SKIP LOCKED` over me_app_intents while draining, and this handler
// updates the same rows as cycles finish. Concurrent drains and completions
// will keep meeting.
//
// Matched on the error TEXT rather than a typed *mysql.MySQLError because the
// driver is an indirect dependency here; promoting it to direct for two error
// numbers would churn go.mod/go.sum in a repo other sessions share. Both the
// numeric code and the server's wording are matched, so a driver that reformats
// one still trips the other.
const (
	meIntentTxAttempts = 4
	meIntentTxBackoff  = 25 * time.Millisecond
)

func isRetryableTxConflict(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, needle := range []string{
		"Error 1213", "Deadlock found", "try restarting transaction",
		"Error 1205", "Lock wait timeout exceeded",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// retryTxConflict runs fn until it succeeds, fails for a non-retryable reason,
// or the attempt budget is spent. Backoff is jittered so two victims of the
// same deadlock do not retry in lockstep and deadlock again.
//
// General-purpose despite living in this file (named/tuned for its original
// me_app_intents contention) — also used by AdminClaudePoolAddMember, whose
// UPDATE-then-INSERT-on-a-different-pool_id shape hits the identical MySQL
// 1213 class under concurrent same-user-different-pool calls (caught by a
// stress test, not by the original review). The "[me-intents]" log prefix
// stays literal in each call site's own message — `what` — rather than in
// this function, so a reader sees which feature actually hit the conflict.
func retryTxConflict(what string, fn func() error) error {
	var err error
	for attempt := 1; attempt <= meIntentTxAttempts; attempt++ {
		if err = fn(); !isRetryableTxConflict(err) {
			if attempt > 1 && err == nil {
				log.Printf("%s succeeded on attempt %d after a retryable conflict", what, attempt)
			}
			return err
		}
		if attempt == meIntentTxAttempts {
			break
		}
		// 25ms, 50ms, 100ms — plus up to 100% jitter.
		backoff := meIntentTxBackoff << (attempt - 1)
		time.Sleep(backoff + time.Duration(rand.Int63n(int64(backoff)+1)))
	}
	log.Printf("%s exhausted %d attempts against a retryable conflict: %v", what, meIntentTxAttempts, err)
	return err
}

// InternalMeIntentAlive — POST /api/v1/internal/me-intents/:id/alive (bridge
// secret or the intent's own run credential). A detached Run-now
// (bin/lumid-run-cycle) calls it every couple of minutes while it runs, so a
// claim that is still working is never taken for a dead picker.
//
// Without it, staleClaimAfter re-queued EVERY Run-now longer than 10 minutes
// and the scheduler ran it again, up to maxClaimAttempts times: on 2026-12-10
// My Serving Lab's GPU check (a 25-minute RTX 5080 measurement) started a
// second run, and a second GPU job, exactly 10 minutes after the first.
//
// Only a row still `claimed` is touched; anything else answers 409 (it was
// re-queued or already finished) and the caller just stops asking.
func InternalMeIntentAlive(c *gin.Context) {
	id := c.Param("id")
	if !meIntentIDRe.MatchString(id) {
		fail(c, http.StatusBadRequest, 1400, "invalid intent id")
		return
	}
	cred := runCredentialOf(c)
	if cred != nil && (cred.IntentID == "" || cred.IntentID != id) {
		fail(c, http.StatusForbidden, 1403, "run credential is bound to another intent")
		return
	}
	q := common.DB.Model(&models.MeAppIntent{}).Where("id = ? AND status = ?", id, "claimed")
	if cred != nil {
		q = q.Where("user_sub = ?", cred.UserID)
	}
	res := q.Update("claimed_at", time.Now())
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, 1500, "alive: "+res.Error.Error())
		return
	}
	if res.RowsAffected == 0 {
		fail(c, http.StatusConflict, 1409, "intent is not claimed")
		return
	}
	// A service_command whose measurement was cancelled, timed out or settled
	// is told to stop (LumidOS polls this every couple of minutes and kills the
	// command on cancel: true); its bearer can spend nothing more either way.
	if stop, why := commandCancelled(id); stop {
		ok_(c, "alive", gin.H{"intent_id": id, "cancel": true, "why": why})
		return
	}
	ok_(c, "alive", gin.H{"intent_id": id})
}

// InternalMeIntentResult — POST /api/v1/internal/me-intents/:id/result
// (X-Bridge-Secret). Body is the picker's result envelope (arbitrary JSON).
// Marks the row done|failed (via installResultOK) and stores the result for
// MeIntentGet + the My-Apps pending-card status.
func InternalMeIntentResult(c *gin.Context) {
	id := c.Param("id")
	if !meIntentIDRe.MatchString(id) {
		fail(c, http.StatusBadRequest, 1400, "invalid intent id")
		return
	}
	// A run credential may report only the Run-now intent it was minted for,
	// and only for its own user (the user predicate is added to the UPDATE).
	cred := runCredentialOf(c)
	if cred != nil && (cred.IntentID == "" || cred.IntentID != id) {
		fail(c, http.StatusForbidden, 1403, "run credential is bound to another intent")
		return
	}
	// The result column is MEDIUMTEXT (16 MiB) and prod runs strict mode, so a
	// bigger result would be a failed UPDATE nobody reads. Over the cap it is
	// recorded as a failure in words (and a command's measurement fails with
	// the same words) instead.
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, intentResultMax+1))
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid result body")
		return
	}
	var result map[string]any
	if len(raw) <= intentResultMax {
		if err := json.Unmarshal(raw, &result); err != nil {
			fail(c, http.StatusBadRequest, 1400, "invalid result body")
			return
		}
	}
	rb, _ := json.Marshal(result)
	if len(raw) > intentResultMax || len(rb) > intentResultMax {
		n := int64(len(raw))
		if len(raw) > intentResultMax {
			rest, _ := io.Copy(io.Discard, c.Request.Body)
			n += rest
		}
		if len(rb) > len(raw) {
			n = int64(len(rb))
		}
		why := fmt.Sprintf("the results were too large to keep: %.1f MB (at most %d MB are kept)",
			float64(n)/(1<<20), intentResultMax>>20)
		rb, _ = json.Marshal(map[string]any{"ok": false, "error": why})
		q := common.DB.Model(&models.MeAppIntent{}).Where("id = ?", id)
		if cred != nil {
			q = q.Where("user_sub = ?", cred.UserID)
		}
		if res := q.Updates(map[string]any{"status": "failed", "result": string(rb), "completed_at": time.Now()}); res.Error == nil &&
			res.RowsAffected > 0 {
			var action string
			common.DB.Model(&models.MeAppIntent{}).Where("id = ?", id).Pluck("action", &action)
			if action == serviceCommandAction {
				appCommandSettleIntent(id, rb)
			}
		}
		fail(c, http.StatusRequestEntityTooLarge, 1413, why)
		return
	}
	status := "failed"
	if ok, _ := installResultOK(rb); ok {
		status = "done"
	}
	var rowsAffected int64
	err = retryTxConflict("[me-intents] intent result "+id, func() error {
		q := common.DB.Model(&models.MeAppIntent{}).Where("id = ?", id)
		if cred != nil {
			q = q.Where("user_sub = ?", cred.UserID)
		}
		res := q.
			Updates(map[string]any{"status": status, "result": string(rb), "completed_at": time.Now()})
		rowsAffected = res.RowsAffected
		return res.Error
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "result: "+err.Error())
		return
	}
	if rowsAffected == 0 {
		fail(c, http.StatusNotFound, 1404, "intent not found")
		return
	}
	// A command service's result settles its measurement (me_measure_command.go).
	var action string
	common.DB.Model(&models.MeAppIntent{}).Where("id = ?", id).Pluck("action", &action)
	if action == serviceCommandAction {
		appCommandSettleIntent(id, rb)
	}
	// A finished sync_install tells the person's Studio stream it landed (or
	// why not), so the git badge stops saying "updating" (xpio_sync_done.go).
	if action == "sync_install" {
		announceSyncDone(id)
	}
	ok_(c, "recorded", gin.H{"intent_id": id, "status": status})
}

// commitsAsUser: intents whose scheduler side writes git as the caller.
var commitsAsUser = map[string]bool{
	"patch_experiment": true, "patch_loop": true, "app_file_write": true, "sync_install": true,
	"remove_loop": true, "experiment_control": true,
}

// commitAuthor is the git author for a user: username, else display name,
// else the local part of the email.
func commitAuthor(u models.User) (name, email string) {
	name = strings.TrimSpace(u.Name)
	if u.Username != nil && *u.Username != "" {
		name = *u.Username
	}
	if name == "" {
		name, _, _ = strings.Cut(u.Email, "@")
	}
	return name, u.Email
}

// addCommitIdentity sets payload user_name/user_email (never overriding a
// value the caller already set). A missing user leaves the payload as is.
func addCommitIdentity(db *gorm.DB, userSub string, payload map[string]any) {
	var u models.User
	if db == nil || db.Select("id", "email", "name", "username").Where("id = ?", userSub).First(&u).Error != nil {
		return
	}
	setCommitIdentity(payload, u)
}

func setCommitIdentity(payload map[string]any, u models.User) {
	name, email := commitAuthor(u)
	if _, ok := payload["user_name"]; !ok {
		payload["user_name"] = name
	}
	if _, ok := payload["user_email"]; !ok {
		payload["user_email"] = email
	}
}
