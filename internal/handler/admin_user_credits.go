package handler

// Everyone's prepaid credit (sandboxes and GPU machines) on lum.id/code, Users tab:
//
//	GET  /api/v1/admin/user-credits               admin        who has how much left
//	POST /api/v1/admin/user-credits/:email/grant  super_admin  add credit to one person
//
// The money lives in the broker's ledger. This is the server-side hop with the bridge
// secret, like the sandbox roster (me_fleet_sbx_roster.go, same env). The person is looked
// up in our own users table, so the broker is told a user id, not an address typed by someone.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	userCreditsTimeout = 10 * time.Second
	userCreditMaxGrant = 1000.0 // the broker's own limit for one grant
	userCreditMaxNote  = 200
)

var userCreditKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)

// userCreditTargetFn finds the person credit goes to; a variable so tests run without a database.
var userCreditTargetFn = func(email string) (models.User, error) {
	var u models.User
	err := common.DB.Select("id", "email", "email_verified", "status").Where("email = ?", email).First(&u).Error
	return u, err
}

// AdminUserCredits lists what every account has left. Routed under RequireAdmin.
func AdminUserCredits(c *gin.Context) {
	who, secret, ok := userCreditsGate(c)
	if !ok {
		return
	}
	status, body, err := userCreditsCall(ginReqCtx(c), secret, who, http.MethodGet, "/api/v1/lumid/credits", nil)
	if err != nil || status != http.StatusOK {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[user-credits] list: broker answered %d: %v", status, err)
		}
		fail(c, http.StatusBadGateway, 1502, "credit is unavailable right now")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/json; charset=utf-8", body)
}

// AdminUserCreditGrant adds credit to one person. Routed under RequireSuperAdmin.
func AdminUserCreditGrant(c *gin.Context) {
	who, secret, ok := userCreditsGate(c)
	if !ok {
		return
	}
	if who.Role != "super_admin" {
		fail(c, http.StatusForbidden, 1005, "super_admin required")
		return
	}
	var b struct {
		AmountUSD      float64 `json:"amount_usd"`
		Note           string  `json:"note"`
		IdempotencyKey string  `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1001, "invalid JSON body")
		return
	}
	b.Note = strings.TrimSpace(b.Note)
	switch {
	case !(b.AmountUSD >= 0.01 && b.AmountUSD <= userCreditMaxGrant):
		fail(c, http.StatusBadRequest, 1001, "the amount must be between $0.01 and $1,000")
		return
	case !userCreditKeyRE.MatchString(b.IdempotencyKey):
		fail(c, http.StatusBadRequest, 1001, "idempotency_key is required")
		return
	case len(b.Note) > userCreditMaxNote:
		fail(c, http.StatusBadRequest, 1001, "the note can be at most 200 characters")
		return
	}
	u, err := userCreditTargetFn(strings.TrimSpace(c.Param("email")))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, 1404, "no lum.id user with that email")
		return
	}
	if err != nil {
		log.Printf("[user-credits] user lookup: %v", err)
		fail(c, http.StatusInternalServerError, 1500, "could not look up that user")
		return
	}
	req, _ := json.Marshal(map[string]any{
		"sub": u.ID, "email": u.Email, "email_verified": u.EmailVerified,
		"amount_usd": b.AmountUSD, "note": b.Note, "idempotency_key": b.IdempotencyKey,
	})
	// The grant must not be cut off half way because the browser went away; the key makes a retry safe.
	status, body, err := userCreditsCall(context.WithoutCancel(ginReqCtx(c)), secret, who, http.MethodPost, "/api/v1/lumid/credits/grants", req)
	if err != nil {
		log.Printf("[user-credits] grant: %v", err)
		fail(c, http.StatusBadGateway, 1502, "the credit service did not answer; try again, a repeat is not added twice")
		return
	}
	if status != http.StatusCreated {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(body, &p)
		if status == http.StatusConflict && p.Code == "duplicate" {
			fail(c, http.StatusConflict, 1409, "this credit was already added")
			return
		}
		if status == http.StatusBadRequest && p.Detail != "" {
			fail(c, http.StatusBadRequest, 1001, p.Detail)
			return
		}
		log.Printf("[user-credits] grant: broker answered %d %s", status, p.Code)
		fail(c, http.StatusBadGateway, 1502, "credit could not be added right now")
		return
	}
	log.Printf("[user-credits] %s added $%.2f to user %s", who.Sub, b.AmountUSD, u.ID)
	c.Data(http.StatusCreated, "application/json; charset=utf-8", body)
}

func userCreditsGate(c *gin.Context) (sbxRosterCaller, string, bool) {
	who, authed := sbxRosterCallerFn(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return who, "", false
	}
	if !who.Admin {
		fail(c, http.StatusForbidden, 1403, "admin only")
		return who, "", false
	}
	secret := strings.TrimSpace(os.Getenv("SBX_LUMID_BRIDGE_SECRET"))
	if secret == "" {
		fail(c, http.StatusServiceUnavailable, 1503, "credit is not set up here yet")
		return who, "", false
	}
	return who, secret, true
}

// userCreditsCall sends one bridge request; the caller's own Authorization is never copied.
func userCreditsCall(ctx context.Context, secret string, who sbxRosterCaller, method, path string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, userCreditsTimeout)
	defer cancel()
	base := strings.TrimRight(envStr("SBX_BROKER_URL", sbxRosterDefaultBase), "/")
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("bad broker url")
	}
	req.Header.Set("X-Bridge-Secret", secret)
	req.Header.Set("X-Lumid-Sub", who.Sub)
	req.Header.Set("X-Lumid-Email", who.Email)
	req.Header.Set("X-Lumid-Role", who.Role)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return 0, nil, err // url.Error names only the URL, never headers
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, sbxRosterMaxBody))
	return resp.StatusCode, b, err
}
