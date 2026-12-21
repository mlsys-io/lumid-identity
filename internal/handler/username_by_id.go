package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// POST /api/v1/identity/username-by-id   {"user_id": "<users.id>"}   ->   {"username": "alice"}
//
// Who asks: the sbx broker's legacy-site adapter (lumid-broker ADR 0058). A broker account id is "acct_" plus the
// lum.id user id without dashes, so the broker can recover the user id but not the username that names the person's
// box and home at the old sites; this is the reverse of user-by-username.
//
// Auth: the SAME secret as user-by-username (LUMID_USER_LOOKUP_SECRET, header X-User-Lookup-Secret,
// RequireUserLookupSecret): the broker already holds it for the SSH gateway, and this route reveals strictly less
// (a name the caller could already read off the front door; no e-mail, status or role).
//
// user_id is a UUID, dashed (36) or bare (32 hex, as inside an acct_ id); anything else is 400 before the DB is
// touched. One id per call, a primary-key read: there is no batch and no listing. Unknown user, a user with no
// username, or a suspended or pending user are all 404 with the same body, so the route cannot probe account
// state. A failed query is 503, never a 404.
const usernameByIDDashedLen = 36

type usernameByIDBody struct {
	UserID string `json:"user_id"`
}

func UsernameByID(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var b usernameByIDBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body") // never echo the body or the parser error
		return
	}
	if n := len(b.UserID); n != 32 && n != usernameByIDDashedLen {
		fail(c, http.StatusBadRequest, 1400, "user_id must be a UUID")
		return
	}
	id, err := uuid.Parse(b.UserID)
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "user_id must be a UUID")
		return
	}
	var u models.User
	err = common.DB.Select("id", "username", "status").Where("id = ?", id.String()).First(&u).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusServiceUnavailable, 1503, "user lookup failed") // never a verdict on a failed query
		return
	}
	if err != nil || u.ID != id.String() || u.Username == nil || *u.Username == "" || u.Status != "active" {
		fail(c, http.StatusNotFound, 1404, "not found")
		return
	}
	ok(c, "ok", gin.H{"username": *u.Username})
}
