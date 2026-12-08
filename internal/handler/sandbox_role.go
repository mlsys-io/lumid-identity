package handler

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// POST /api/v1/identity/sandbox-role   {"email": "..."}  ->  {"exists": bool, "role": "admin"|"user"|..., "status": "..."}
//
// Who asks: sandbox-control at every site (home, office, NUS), on its SSH path. `ctl new` over SSH carries
// no lum.id token -- the gateway vouches for a username by key, and sandbox-control maps that to an email --
// so the web path's userinfo role was invisible there and admin over SSH meant "email on the site's own
// ADMIN_EMAILS". A lum.id admin missing from one site's list was refused that site's admin-only GPUs
// (2026-12-08: eyuansu71@gmail.com, `ctl new --host s0 --gpu 2` at NUS). This answers the one question that
// path needs, from the same users.role userinfo reports.
//
// Its own secret (SANDBOX_ROLE_SECRET), NOT the bridge secret: the bridge also mints user tokens, and this
// one is held by on-prem clusters, including NUS's. Leaking it reveals one account's role, nothing more.
// It lives under /identity/ because lum.id's nginx already proxies that prefix publicly and /internal not
// at all; NUS reaches lum.id over the internet.
//
// A suspended or pending account answers role "" -- no tier -- whatever its stored role.
func RequireSandboxRoleSecret() gin.HandlerFunc {
	return func(c *gin.Context) {
		want := os.Getenv("SANDBOX_ROLE_SECRET")
		if want == "" {
			fail(c, http.StatusServiceUnavailable, 1503, "sandbox role lookup not configured")
			c.Abort()
			return
		}
		got := c.GetHeader("X-Sandbox-Role-Secret")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			fail(c, http.StatusUnauthorized, 1401, "invalid sandbox role secret")
			c.Abort()
			return
		}
		c.Next()
	}
}

type sandboxRoleBody struct {
	Email string `json:"email"`
}

func SandboxRole(c *gin.Context) {
	var b sandboxRoleBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(b.Email))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}
	var u models.User
	err := common.DB.Select("role", "status").Where("LOWER(email) = ?", email).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		ok(c, "ok", gin.H{"exists": false, "role": "", "status": ""})
		return
	}
	if err != nil {
		// Never a verdict on a failed query; the caller treats this as "not admin" (fail closed).
		fail(c, http.StatusServiceUnavailable, 1503, "user lookup failed")
		return
	}
	role := u.Role
	if u.Status != "" && u.Status != "active" {
		role = ""
	}
	ok(c, "ok", gin.H{"exists": true, "role": role, "status": u.Status})
}
