package handler

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// GET /api/v1/me/fleet/sbx-roster — the sandbox-server roster for Studio's
// "Sandbox servers at every site" panel. Admin only. The browser cannot call
// the broker (no CORS, bridge-only trust), so identity does the hop server
// side: it sends the broker's lum.id bridge headers (X-Bridge-Secret plus the
// caller's sub and email) to GET /api/sbx/roster and passes the JSON through
// unchanged. X-Lumid-Role carries the caller's lum.id role, read here from our
// own users table: the broker shows the roster to every lum.id admin.
//
// Config (all optional; unset secret = 503 "not set up here"):
//
//	SBX_LUMID_BRIDGE_SECRET  the broker's bridge secret (same value lumid-mcp
//	                         sends; Secret lumid-mcp-bridge, key SBX_LUMID_BRIDGE_SECRET)
//	SBX_BROKER_URL           default http://lumid-broker.lumid.svc.cluster.local
const (
	sbxRosterDefaultBase = "http://lumid-broker.lumid.svc.cluster.local"
	sbxRosterTimeout     = 5 * time.Second
	sbxRosterTTL         = 30 * time.Second
	sbxRosterMaxBody     = 4 << 20
)

type sbxRosterCaller struct {
	Sub, Email string
	Role       string
	Verified   bool
	Admin      bool
}

// sbxRosterCallerFn resolves the signed-in caller; a variable so tests run
// without a database.
var sbxRosterCallerFn = func(c *gin.Context) (sbxRosterCaller, bool) {
	sub, authed := currentUserID(c)
	if !authed {
		return sbxRosterCaller{}, false
	}
	var u models.User
	if err := common.DB.Select("id", "email", "email_verified", "role").Where("id = ?", sub).First(&u).Error; err != nil {
		return sbxRosterCaller{Sub: sub}, true
	}
	return sbxRosterCaller{Sub: sub, Email: u.Email, Role: u.Role, Verified: u.EmailVerified, Admin: isAdminRole(u.Role)}, true
}

var sbxRosterCache = struct {
	sync.Mutex
	m map[string]sbxRosterEntry
}{m: map[string]sbxRosterEntry{}}

type sbxRosterEntry struct {
	body []byte
	at   time.Time
}

func MeFleetSbxRoster(c *gin.Context) {
	who, authed := sbxRosterCallerFn(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	if !who.Admin {
		fail(c, http.StatusForbidden, 1403, "admin only")
		return
	}
	secret := strings.TrimSpace(os.Getenv("SBX_LUMID_BRIDGE_SECRET"))
	if secret == "" {
		fail(c, http.StatusServiceUnavailable, 1503, "sandbox roster is not set up here yet")
		return
	}
	if b, ok := sbxRosterCached(who.Sub); ok {
		c.Data(http.StatusOK, "application/json; charset=utf-8", b)
		return
	}
	body, err := sbxRosterFetch(ginReqCtx(c), secret, who)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			// err never carries headers or the secret (see sbxRosterFetch).
			log.Printf("[sbx-roster] broker unavailable: %v", err)
		}
		fail(c, http.StatusBadGateway, 1502, "sandbox roster is unavailable right now")
		return
	}
	sbxRosterCache.Lock()
	sbxRosterCache.m[who.Sub] = sbxRosterEntry{body: body, at: time.Now()}
	sbxRosterCache.Unlock()
	c.Data(http.StatusOK, "application/json; charset=utf-8", body)
}

func sbxRosterCached(sub string) ([]byte, bool) {
	sbxRosterCache.Lock()
	defer sbxRosterCache.Unlock()
	e, ok := sbxRosterCache.m[sub]
	if !ok || time.Since(e.at) > sbxRosterTTL {
		delete(sbxRosterCache.m, sub)
		return nil, false
	}
	return e.body, true
}

// sbxRosterFetch builds a fresh request: the caller's Authorization header is
// never copied (the broker answers 403 to one).
func sbxRosterFetch(ctx context.Context, secret string, who sbxRosterCaller) ([]byte, error) {
	base := strings.TrimRight(envStr("SBX_BROKER_URL", sbxRosterDefaultBase), "/")
	ctx, cancel := context.WithTimeout(ctx, sbxRosterTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/sbx/roster", nil)
	if err != nil {
		return nil, errors.New("bad broker url")
	}
	req.Header.Set("X-Bridge-Secret", secret)
	req.Header.Set("X-Lumid-Sub", who.Sub)
	req.Header.Set("X-Lumid-Email", who.Email)
	if who.Verified {
		req.Header.Set("X-Lumid-Email-Verified", "true")
	}
	if who.Admin { // MeFleetSbxRoster refuses anyone else before this
		req.Header.Set("X-Lumid-Role", who.Role)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		// url.Error text names only the URL, never headers.
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("broker answered " + resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, sbxRosterMaxBody))
	if err != nil {
		return nil, err
	}
	return b, nil
}
