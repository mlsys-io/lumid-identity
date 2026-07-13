package handler

// Interview mode — human-in-the-loop escalation/audit queue for xpio apps.
//
// An app cycle can raise an interview when it hits a decision it can't (or
// shouldn't) make unattended: an escalation ("I'm 62% sure this is spam —
// confirm?") or an audit checkpoint ("about to send this draft — ok?"). The
// question lands as a pending MeInterview row; the user answers from the
// Studio UI; the app claims the answered rows on its next cycle and acks
// them once folded in.
//
// Three internal (X-Bridge-Secret) endpoints are the app's side:
//
//	POST /api/v1/internal/interviews/enqueue {user_sub, app, dedupe_key, ...}
//	     → {enqueued, deduped, interview_id}  (dedupe on user_sub+app+dedupe_key)
//	POST /api/v1/internal/interviews/claim   {user_sub, app}
//	     → {interviews: [...answered rows...]} (read-only, oldest first)
//	POST /api/v1/internal/interviews/ack     {user_sub, ids}
//	     → {consumed: <int>}  (answered → consumed, at-least-once delivery)
//
// Three user (currentUserID) endpoints are the Studio UI's side:
//
//	GET  /api/v1/me/interviews?app=&status=&kind=  → {interviews: [...]}
//	POST /api/v1/me/interviews/:id/answer {decision, answer, note} → {ok}
//	POST /api/v1/me/interviews/answer-batch {answers: [...]} → {results: [...]}
//
// See models.MeInterview for the HA rationale + lifecycle.

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// interviewDedupeTTL is how long a resolved (answered/consumed) interview
// suppresses re-enqueue of the same (user_sub, app, dedupe_key). Past this a
// consumed row is re-openable so a recurring question can be asked again.
const interviewDedupeTTL = 30 * 24 * time.Hour

// parseInterviewJSON unmarshals a stored JSON string back to an object for
// the response, returning nil on empty/invalid so the field renders as null
// rather than a double-encoded string.
func parseInterviewJSON(raw string) any {
	if raw == "" {
		return nil
	}
	var parsed any
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return nil
	}
	return parsed
}

// ---------------------------------------------------------------------------
// Internal (bridge) handlers
// ---------------------------------------------------------------------------

// InternalInterviewEnqueue — POST /api/v1/internal/interviews/enqueue
// (X-Bridge-Secret). The app raises a question. Deduped on
// (user_sub, app, dedupe_key): a still-open or recently-resolved key is a
// no-op; a long-consumed key re-opens as fresh pending.
func InternalInterviewEnqueue(c *gin.Context) {
	var body struct {
		UserSub        string          `json:"user_sub" binding:"required"`
		App            string          `json:"app"      binding:"required"`
		DedupeKey      string          `json:"dedupe_key" binding:"required"`
		Loop           string          `json:"loop"`
		Kind           string          `json:"kind"`
		Question       string          `json:"question"`
		Options        []string        `json:"options"`
		Payload        json.RawMessage `json:"payload"`
		TentativeLabel string          `json:"tentative_label"`
		Confidence     *float64        `json:"confidence"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !slugRe.MatchString(body.App) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	if body.UserSub == "" || body.DedupeKey == "" {
		fail(c, http.StatusBadRequest, 1400, "user_sub and dedupe_key required")
		return
	}

	// Lazy prune: sweep long-consumed rows so the table stays bounded. Best-
	// effort — a failure here never blocks the enqueue.
	cutoff := time.Now().Add(-interviewDedupeTTL)
	_ = common.DB.Where("status = 'consumed' AND consumed_at < ?", cutoff).
		Delete(&models.MeInterview{}).Error

	kind := body.Kind
	if kind == "" {
		kind = "escalation"
	}
	optionsStr := ""
	if len(body.Options) > 0 {
		if b, err := json.Marshal(body.Options); err == nil {
			optionsStr = string(b)
		}
	}
	payloadStr := ""
	if len(body.Payload) > 0 {
		payloadStr = string(body.Payload)
	}

	var existing models.MeInterview
	found := common.DB.
		Where("user_sub = ? AND app = ? AND dedupe_key = ?", body.UserSub, body.App, body.DedupeKey).
		First(&existing).Error == nil

	if found {
		// Still open → don't re-ask.
		if existing.Status == "pending" {
			ok(c, "ok", gin.H{"enqueued": false, "deduped": true, "interview_id": existing.ID})
			return
		}
		// Recently resolved → don't reopen. answered_at anchors the window
		// (consumed rows carry answered_at from when the user answered).
		if existing.AnsweredAt != nil && existing.AnsweredAt.After(cutoff) {
			ok(c, "ok", gin.H{"enqueued": false, "deduped": true, "interview_id": existing.ID})
			return
		}
		// Long-resolved consumed row → re-open as fresh pending, keeping the id.
		if err := common.DB.Model(&models.MeInterview{}).
			Where("id = ?", existing.ID).
			Updates(map[string]any{
				"loop":            body.Loop,
				"kind":            kind,
				"question":        body.Question,
				"options":         optionsStr,
				"payload":         payloadStr,
				"tentative_label": body.TentativeLabel,
				"confidence":      body.Confidence,
				"status":          "pending",
				"decision":        "",
				"answer":          "",
				"note":            "",
				"answered_at":     nil,
				"consumed_at":     nil,
			}).Error; err != nil {
			fail(c, http.StatusInternalServerError, 1500, "reopen: "+err.Error())
			return
		}
		ok(c, "ok", gin.H{"enqueued": true, "deduped": false, "interview_id": existing.ID})
		return
	}

	row := models.MeInterview{
		ID:             uuid.NewString(),
		UserSub:        body.UserSub,
		App:            body.App,
		DedupeKey:      body.DedupeKey,
		Loop:           body.Loop,
		Kind:           kind,
		Question:       body.Question,
		Options:        optionsStr,
		Payload:        payloadStr,
		TentativeLabel: body.TentativeLabel,
		Confidence:     body.Confidence,
		Status:         "pending",
	}
	if err := common.DB.Create(&row).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "enqueue: "+err.Error())
		return
	}
	ok(c, "ok", gin.H{"enqueued": true, "deduped": false, "interview_id": row.ID})
}

// InternalInterviewClaim — POST /api/v1/internal/interviews/claim
// (X-Bridge-Secret). Returns the user's answered-but-not-yet-consumed
// interviews for one app, oldest first. Read-only: the app acks separately
// after folding the answers in (claim → fold → ack = at-least-once).
func InternalInterviewClaim(c *gin.Context) {
	var body struct {
		UserSub string `json:"user_sub" binding:"required"`
		App     string `json:"app"      binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !slugRe.MatchString(body.App) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	var rows []models.MeInterview
	if err := common.DB.
		Where("user_sub = ? AND app = ? AND status = 'answered'", body.UserSub, body.App).
		Order("created_at ASC").
		Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "lookup: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		out = append(out, gin.H{
			"id":              r.ID,
			"dedupe_key":      r.DedupeKey,
			"kind":            r.Kind,
			"payload":         parseInterviewJSON(r.Payload),
			"tentative_label": r.TentativeLabel,
			"decision":        r.Decision,
			"answer":          r.Answer,
			"note":            r.Note,
			"answered_at":     r.AnsweredAt,
		})
	}
	ok(c, "ok", gin.H{"interviews": out})
}

// InternalInterviewAck — POST /api/v1/internal/interviews/ack
// (X-Bridge-Secret). Marks answered rows consumed once the app has folded
// them into its cycle. Atomic per-id, scoped to user_sub, idempotent.
func InternalInterviewAck(c *gin.Context) {
	var body struct {
		UserSub string   `json:"user_sub" binding:"required"`
		IDs     []string `json:"ids"      binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	now := time.Now()
	consumed := 0
	for _, id := range body.IDs {
		if id == "" {
			continue
		}
		res := common.DB.Model(&models.MeInterview{}).
			Where("id = ? AND user_sub = ? AND status = 'answered'", id, body.UserSub).
			Updates(map[string]any{"status": "consumed", "consumed_at": &now})
		if res.Error == nil && res.RowsAffected > 0 {
			consumed++
		}
	}
	ok(c, "ok", gin.H{"consumed": consumed})
}

// ---------------------------------------------------------------------------
// User handlers
// ---------------------------------------------------------------------------

// MeInterviewsList — GET /api/v1/me/interviews?app=&status=&kind=
// Lists the caller's interviews, newest first, capped at 200. All statuses
// by default (the ops layer passes status=pending explicitly).
func MeInterviewsList(c *gin.Context) {
	userID, okAuth := currentUserID(c)
	if !okAuth {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	q := common.DB.Model(&models.MeInterview{}).Where("user_sub = ?", userID)
	if app := c.Query("app"); app != "" {
		q = q.Where("app = ?", app)
	}
	if status := c.Query("status"); status != "" {
		q = q.Where("status = ?", status)
	}
	if kind := c.Query("kind"); kind != "" {
		q = q.Where("kind = ?", kind)
	}
	var rows []models.MeInterview
	if err := q.Order("created_at DESC").Limit(200).Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "lookup: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		out = append(out, gin.H{
			"id":              r.ID,
			"app":             r.App,
			"loop":            r.Loop,
			"kind":            r.Kind,
			"question":        r.Question,
			"options":         parseInterviewJSON(r.Options),
			"payload":         parseInterviewJSON(r.Payload),
			"tentative_label": r.TentativeLabel,
			"confidence":      r.Confidence,
			"status":          r.Status,
			"decision":        r.Decision,
			"answer":          r.Answer,
			"note":            r.Note,
			"created_at":      r.CreatedAt,
			"answered_at":     r.AnsweredAt,
		})
	}
	ok(c, "ok", gin.H{"interviews": out})
}

// answerInterview atomically flips one pending interview to answered for the
// caller. Returns true iff a row was actually flipped (race-safe via the
// status='pending' guard). Decision must already be validated.
func answerInterview(userID, id, decision, answer, note string, now time.Time) bool {
	res := common.DB.Model(&models.MeInterview{}).
		Where("id = ? AND user_sub = ? AND status = 'pending'", id, userID).
		Updates(map[string]any{
			"status":      "answered",
			"decision":    decision,
			"answer":      answer,
			"note":        note,
			"answered_at": &now,
		})
	return res.Error == nil && res.RowsAffected > 0
}

func validInterviewDecision(d string) bool {
	return d == "accept" || d == "reject" || d == "correct"
}

// MeInterviewAnswer — POST /api/v1/me/interviews/:id/answer
// Body {decision, answer, note}. Atomically flips pending → answered.
func MeInterviewAnswer(c *gin.Context) {
	userID, okAuth := currentUserID(c)
	if !okAuth {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	var body struct {
		Decision string `json:"decision"`
		Answer   string `json:"answer"`
		Note     string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !validInterviewDecision(body.Decision) {
		fail(c, http.StatusBadRequest, 1400, "decision must be accept|reject|correct")
		return
	}
	if !answerInterview(userID, id, body.Decision, body.Answer, body.Note, time.Now()) {
		fail(c, http.StatusNotFound, 1404, "interview not found or already answered")
		return
	}
	ok(c, "ok", gin.H{"ok": true})
}

// MeInterviewAnswerBatch — POST /api/v1/me/interviews/answer-batch
// Body {answers: [{id, decision, answer, note}]}. Per-id atomic flip scoped
// to the caller; returns {results: [{id, ok}]}.
func MeInterviewAnswerBatch(c *gin.Context) {
	userID, okAuth := currentUserID(c)
	if !okAuth {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body struct {
		Answers []struct {
			ID       string `json:"id"`
			Decision string `json:"decision"`
			Answer   string `json:"answer"`
			Note     string `json:"note"`
		} `json:"answers"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	now := time.Now()
	results := make([]gin.H, 0, len(body.Answers))
	for _, a := range body.Answers {
		flipped := false
		if a.ID != "" && validInterviewDecision(a.Decision) {
			flipped = answerInterview(userID, a.ID, a.Decision, a.Answer, a.Note, now)
		}
		results = append(results, gin.H{"id": a.ID, "ok": flipped})
	}
	ok(c, "ok", gin.H{"results": results})
}
