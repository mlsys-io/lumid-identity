package handler

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// POST /api/v1/identity/user-by-username   {"username": "alice"}
//
//	->  {"exists": bool, "user_id": "<OIDC sub>", "email": "...", "email_verified": bool, "username": "...", "status": "..."}
//
// Who asks: the sbx SSH gateway (lumid-broker ADR 0055). The front door hands it the lum.id username a person typed
// after `ssh`; the broker needs the account behind it (the sub, to EnsureAccount) before it mints that person's
// SSH sandbox key. user_id is users.id, the same value every token carries as `sub`.
//
// Its OWN secret (LUMID_USER_LOOKUP_SECRET, header X-User-Lookup-Secret), not the ssh-key-owner, sandbox-role or
// bridge secret: this reveals an e-mail from a name. Unset secret = 503 (closed), wrong or missing = 401.
//
// Usernames are stored lowercase and match ^[a-z][a-z0-9_-]{1,31}$ (usernameRe); anything else, or over 64 bytes,
// is 400 without touching the DB. The match is exact: MySQL's default collation is case-insensitive, so the row
// is re-compared byte for byte. Unknown name = 200 {"exists": false}, never 404. status is returned as stored
// (active | suspended | pending) so the caller can refuse; this endpoint does not decide.
func RequireUserLookupSecret() gin.HandlerFunc {
	return func(c *gin.Context) {
		want := os.Getenv("LUMID_USER_LOOKUP_SECRET")
		if want == "" {
			fail(c, http.StatusServiceUnavailable, 1503, "user lookup not configured")
			c.Abort()
			return
		}
		got := c.GetHeader("X-User-Lookup-Secret")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			fail(c, http.StatusUnauthorized, 1401, "invalid user lookup secret")
			c.Abort()
			return
		}
		c.Next()
	}
}

const userByUsernameMaxName = 64

type userByUsernameBody struct {
	Username string `json:"username"`
}

func UserByUsername(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var b userByUsernameBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body") // never echo the body or the parser error
		return
	}
	if len(b.Username) == 0 || len(b.Username) > userByUsernameMaxName || !usernameRe.MatchString(b.Username) {
		fail(c, http.StatusBadRequest, 1400, "username must be 2-32 characters: lowercase letters, digits, - and _")
		return
	}
	var u models.User
	err := common.DB.Select("id", "email", "email_verified", "username", "status").
		Where("username = ?", b.Username).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		ok(c, "ok", gin.H{"exists": false})
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "user lookup failed") // never a verdict on a failed query
		return
	}
	if u.Username == nil || *u.Username != b.Username { // case-insensitive collation hit: not this name
		ok(c, "ok", gin.H{"exists": false})
		return
	}
	ok(c, "ok", gin.H{
		"exists": true, "user_id": u.ID, "email": u.Email, "email_verified": u.EmailVerified,
		"username": *u.Username, "status": u.Status,
	})
}
