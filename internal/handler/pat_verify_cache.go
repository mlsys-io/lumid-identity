package handler

// Two caches that take argon2id off the per-request path WITHOUT changing what
// a PAT is allowed to do or for how long.
//
// WHY. Every native lm_pat_live_* check ran argon2id (t=2, 64 MiB, 4 lanes):
// ~77 ms of CPU on a dev-box core, and identity runs under a 500m CPU limit, so
// under CFS throttling one verify costs roughly 150–300 ms of wall time and
// allocates 64 MiB. A trivial PAT-authed GET /api/v1/user paid it once (~0.27 s
// server time measured from Singapore); a Studio chat turn paid it THREE times
// before its first SSE byte (currentUserID, then currentUserRole and
// poolAccessFor each re-resolving the same bearer) — most of the ~1.0 s to the
// `route` event. /oauth/introspect, which every consumer calls, paid it too.
//
// 1. patVerifyCache — remembers only the RESULT OF THE KDF: "this cleartext
//    matches row R whose stored hash is H". It never answers whether the token
//    is usable. findPATRow still reads the row from the DB on every request
//    (the same single indexed query as before), and lookupPAT/introspect still
//    check revoked_at and expires_at exactly as before (introspect also checks
//    the owner; lookupPAT never did and relies on suspension revoking the
//    user's PATs), so a revoke, expiry or suspension takes effect on the
//    very next request — the cache adds ZERO staleness to revocation. A hit is
//    only honoured when the freshly read row still has the same id AND the same
//    stored hash; a row that was deleted or re-hashed falls back to argon2id.
//    Failures are never cached, so a wrong token still pays the full KDF.
//
//    Keys are HMAC-SHA256(per-process random key, cleartext), so the map never
//    holds a cleartext token or a value reusable outside this process.
//
// 2. per-request auth memo — currentUserIDFor stores its answer on the
//    gin.Context, so the second and third resolution of the SAME bearer in the
//    SAME request reuse it. Scope is one request; nothing crosses requests.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

const (
	// The cached fact (cleartext ↔ row hash) is immutable, so the TTL only
	// bounds memory and how long an idle token's fingerprint lingers.
	patVerifyTTL = 10 * time.Minute
	// Distinct live PATs per pod are in the hundreds; on overflow the map is
	// dropped wholesale (the cost of a miss is one argon2id, i.e. today).
	patVerifyMax = 4096
)

type patVerifyEntry struct {
	rowID string
	hash  string
	at    time.Time
}

var (
	patVerifyMu  sync.Mutex
	patVerifyMap = map[[32]byte]patVerifyEntry{}
	patVerifyKey = func() []byte {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			panic("pat verify cache: no entropy: " + err.Error())
		}
		return k
	}()
	// patVerifyNow is swappable in tests.
	patVerifyNow = time.Now
)

func patFingerprint(tok string) [32]byte {
	m := hmac.New(sha256.New, patVerifyKey)
	m.Write([]byte(tok))
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

// matchArgonRow returns the row among rows (all argon2id, same lookup_key)
// whose hash matches tok. kdf reports whether argon2id had to run.
func matchArgonRow(tok string, rows []models.Token) (row *models.Token, ok bool, kdf bool) {
	if len(rows) == 0 {
		return nil, false, false
	}
	fp := patFingerprint(tok)
	now := patVerifyNow()
	patVerifyMu.Lock()
	e, hit := patVerifyMap[fp]
	patVerifyMu.Unlock()
	if hit && now.Sub(e.at) < patVerifyTTL {
		for i := range rows {
			if rows[i].ID == e.rowID && rows[i].Hash == e.hash {
				return &rows[i], true, false
			}
		}
	}
	for i := range rows {
		if argon2idVerify(tok, rows[i].Hash) {
			patVerifyMu.Lock()
			if len(patVerifyMap) >= patVerifyMax {
				patVerifyMap = map[[32]byte]patVerifyEntry{}
			}
			patVerifyMap[fp] = patVerifyEntry{rowID: rows[i].ID, hash: rows[i].Hash, at: now}
			patVerifyMu.Unlock()
			return &rows[i], true, true
		}
	}
	return nil, false, len(rows) > 0
}

// ── per-request memo ────────────────────────────────────────────────────────

const ctxAuthMemoKey = "lumid.auth.memo"

type authMemo struct {
	tok  [32]byte // patFingerprint of the bearer, never the bearer itself
	aud  string
	uid  string
	ok   bool
	kind string // jwt | pat | pat-kdf | none
}

func audKey(audiences []string) string { return strings.Join(audiences, "\x00") }

func loadAuthMemo(c *gin.Context, tok [32]byte, aud string) (authMemo, bool) {
	if c == nil {
		return authMemo{}, false
	}
	v, ok := c.Get(ctxAuthMemoKey)
	if !ok {
		return authMemo{}, false
	}
	m, ok := v.(authMemo)
	if !ok || m.tok != tok || m.aud != aud {
		return authMemo{}, false
	}
	return m, true
}

func storeAuthMemo(c *gin.Context, m authMemo) {
	if c != nil {
		c.Set(ctxAuthMemoKey, m)
	}
}

// authKindOf reports how this request's bearer was resolved, for timing logs:
// "jwt", "pat" (KDF skipped), "pat-kdf" (argon2id ran), "none", or "".
func authKindOf(c *gin.Context) string {
	if c == nil {
		return ""
	}
	v, ok := c.Get(ctxAuthMemoKey)
	if !ok {
		return ""
	}
	m, _ := v.(authMemo)
	return m.kind
}
