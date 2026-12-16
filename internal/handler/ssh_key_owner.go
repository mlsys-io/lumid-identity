package handler

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// POST /api/v1/identity/ssh-key-owner   {"fingerprint": "SHA256:..."}
//
//	->  {"exists": bool, "user_id": "...", "email": "...", "username": "...", "role": "admin"|"user"|..., "status": "..."}
//
// username is the person's ONE lum.id login name (users.username, the posix_username sites read), or "" if they have not
// chosen one. The front door passes it to the site gateways, which key sandboxes by it.
//
// Who asks: the SSH front door (deploy_infra k8s-lift/sandbox-control/FRONT-DOOR-DESIGN.md). sshd hands its
// AuthorizedKeysCommand the offered key's fingerprint; the front door needs "whose key is this?" to pin the
// forced command to that user. SSH keys are otherwise readable only by their owner's own bearer
// (GET /api/v1/user/ssh-keys), so nothing could answer this before.
//
// Its OWN secret (SSH_KEY_OWNER_SECRET), not the sandbox-role or bridge secret: this reveals the e-mail behind
// a public key, which sandbox-role does not, and only the front door should hold it. Fails closed: an unknown
// key, a missing user and a suspended account all read as "not allowed" (exists=false or role "").
//
// The fingerprint is the stored form: unpadded base64 SHA-256 of the key blob. sshd prints it as
// "SHA256:<that>", so the prefix and any '=' padding are accepted and dropped. Column is uniqueIndex, so a
// key has at most one owner.
func RequireSSHKeyOwnerSecret() gin.HandlerFunc {
	return func(c *gin.Context) {
		want := os.Getenv("SSH_KEY_OWNER_SECRET")
		if want == "" {
			fail(c, http.StatusServiceUnavailable, 1503, "ssh key owner lookup not configured")
			c.Abort()
			return
		}
		got := c.GetHeader("X-Ssh-Key-Owner-Secret")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			fail(c, http.StatusUnauthorized, 1401, "invalid ssh key owner secret")
			c.Abort()
			return
		}
		c.Next()
	}
}

var fingerprintRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}$`)

// normalizeFingerprint returns the stored form, or "" if s is not a SHA-256 fingerprint.
func normalizeFingerprint(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimRight(s, "=")
	if !fingerprintRE.MatchString(s) {
		return ""
	}
	return s
}

type sshKeyOwnerBody struct {
	Fingerprint string `json:"fingerprint"`
}

func SSHKeyOwner(c *gin.Context) {
	var b sshKeyOwnerBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	fp := normalizeFingerprint(b.Fingerprint)
	if fp == "" {
		fail(c, http.StatusBadRequest, 1400, "fingerprint must be SHA256:<43 base64 chars>")
		return
	}
	none := gin.H{"exists": false, "user_id": "", "email": "", "username": "", "role": "", "status": ""}
	var k models.SSHKey
	err := common.DB.Select("user_id").Where("fingerprint = ?", fp).First(&k).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		ok(c, "ok", none)
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "key lookup failed") // never a verdict on a failed query
		return
	}
	var u models.User
	err = common.DB.Select("id", "email", "username", "role", "status").Where("id = ?", k.UserID).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		ok(c, "ok", none)
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "user lookup failed")
		return
	}
	role := u.Role
	if u.Status != "" && u.Status != "active" {
		role = "" // suspended or pending: no tier, whatever the stored role
	}
	username := ""
	if u.Username != nil {
		username = *u.Username
	}
	ok(c, "ok", gin.H{"exists": true, "user_id": u.ID, "email": u.Email, "username": username, "role": role, "status": u.Status})
}
