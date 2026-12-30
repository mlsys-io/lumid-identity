package handler

// Signing in a Claude Code terminal (docs/architecture/CLAUDE-CODE.md section 12.6): the person types /lumid:login, opens a page on
// lum.id, sees the same short code there, and presses Approve. The terminal then gets a "Claude Code" token
// without anybody copying one.
//
//	POST /identity/claude-code/login/start        no sign-in; {machine} -> device_code, user_code, verify_url
//	POST /identity/claude-code/login/poll         no sign-in; {device_code} -> pending | denied | approved + token, once
//	GET  /identity/claude-code/login/:code        signed-in browser ONLY; what is asked
//	POST /identity/claude-code/login/:code        signed-in browser ONLY, from our own page; {approve}
//
// The token is made when the terminal collects it, so its clear text is never stored. It is the same token as the
// "claude_code" preset: mcp + xp:git, 90 days, listed and revocable on the token page.
//
// Under /identity/ because the front nginx of lum.id passes on only the paths it lists.
//
// Redis, 10 minutes, never extended:
//
//	ccl:dev:<sha256(device_code)>   hash {code, machine, at, state, sub}
//	ccl:code:<user_code>            -> sha256(device_code)

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	ccLoginTTL        = 10 * time.Minute
	ccLoginPollSec    = 3
	ccLoginStartLimit = 30  // a minute, for each address
	ccLoginPollLimit  = 600 // a minute, for each address: 30 terminals behind one router
	ccLoginBodyMax    = 2 << 10
	// No vowels and no look-alikes, so that a code is neither a word nor misread. 20^8 codes.
	ccLoginAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
)

var (
	ccLoginCodeRe   = regexp.MustCompile(`^[` + ccLoginAlphabet + `]{4}-[` + ccLoginAlphabet + `]{4}$`)
	ccLoginDeviceRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func registerCCLoginRoutes(v1 *gin.RouterGroup) {
	g := v1.Group("/identity/claude-code/login", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, ccLoginBodyMax)
		c.Next()
	})
	g.POST("/start", meRateLimitWith("rl:ccl:start:", ccLoginStartLimit, terminalRedisWait), CCLoginStart)
	g.POST("/poll", meRateLimitWith("rl:ccl:poll:", ccLoginPollLimit, terminalRedisWait), CCLoginPoll)
	g.GET("/:code", meRateLimitWith("rl:ccl:page:", ccLoginStartLimit, terminalRedisWait), CCLoginShow)
	g.POST("/:code", meRateLimitWith("rl:ccl:page:", ccLoginStartLimit, terminalRedisWait), CCLoginAnswer)
}

func ccLoginDevKey(hash string) string  { return "ccl:dev:" + hash }
func ccLoginCodeKey(code string) string { return "ccl:code:" + code }
func ccLoginHash(device string) string {
	sum := sha256.Sum256([]byte(device))
	return hex.EncodeToString(sum[:])
}

func ccLoginBase() string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("CC_LOGIN_BASE_URL")), "/"); v != "" {
		return v
	}
	return "https://lum.id"
}

func ccLoginNewCode() (string, error) {
	out := make([]byte, 0, 9)
	one := make([]byte, 1)
	for len(out) < 9 {
		if len(out) == 4 {
			out = append(out, '-')
			continue
		}
		if _, err := rand.Read(one); err != nil {
			return "", err
		}
		if n := int(one[0]); n < 240 { // 12 * 20: no letter comes up more often
			out = append(out, ccLoginAlphabet[n%20])
		}
	}
	return string(out), nil
}

// ── scripts: two replicas serve this, so check and write are one step ─────────

// KEYS dev code | ARGV hash code machine now ttl. 0 when the code is taken.
var ccLoginStartScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 1 then return {0} end
redis.call('HSET', KEYS[1], 'code', ARGV[2], 'machine', ARGV[3], 'at', ARGV[4], 'state', 'pending')
redis.call('EXPIRE', KEYS[1], ARGV[5])
redis.call('SET', KEYS[2], ARGV[1], 'EX', ARGV[5])
return {1}`)

// KEYS dev | ARGV state sub. Only a pending one can be answered, and only once.
var ccLoginAnswerScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'state') ~= 'pending' then return {0} end
redis.call('HSET', KEYS[1], 'state', ARGV[1], 'sub', ARGV[2])
return {1}`)

// KEYS dev. Hands an answer out once: the record is gone before the token is made.
var ccLoginTakeScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'state', 'sub', 'machine', 'code')
if not v[1] then return {'gone'} end
if v[1] ~= 'pending' then redis.call('DEL', KEYS[1], 'ccl:code:' .. v[4]) end
return {v[1], v[2] or '', v[3] or ''}`)

func failCCLoginStore(c *gin.Context) {
	c.Header("Retry-After", "20")
	fail(c, http.StatusServiceUnavailable, 1503, "signing in is not available right now; try again shortly")
}

func failCCLoginGone(c *gin.Context) {
	fail(c, http.StatusNotFound, 1404, "this code has ended or was already used; type /lumid:login again")
}

// ── the terminal's side ──────────────────────────────────────────────────────

func CCLoginStart(c *gin.Context) {
	var body struct {
		Machine string `json:"machine"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1001, "invalid body")
		return
	}
	machine := strings.TrimSpace(cleanLabel(body.Machine, 60))
	if machine == "" {
		machine = "a computer without a name"
	}
	device, err := randHex(32)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "rng")
		return
	}
	for range 3 {
		code, err := ccLoginNewCode()
		if err != nil {
			fail(c, http.StatusInternalServerError, 1500, "rng")
			return
		}
		hash := ccLoginHash(device)
		got, err := termEval(c.Request.Context(), ccLoginStartScript, []string{ccLoginDevKey(hash), ccLoginCodeKey(code)},
			hash, code, machine, time.Now().Unix(), int(ccLoginTTL.Seconds()))
		if err != nil || len(got) == 0 {
			failCCLoginStore(c)
			return
		}
		if luaInt(got[0]) == 1 {
			ok_(c, "started", gin.H{
				"device_code": device, "user_code": code,
				"verify_url": ccLoginBase() + "/studio/account/connect/claude-code?code=" + code,
				"interval":   ccLoginPollSec, "expires_in": int(ccLoginTTL.Seconds()),
			})
			return
		}
	}
	failCCLoginStore(c)
}

func CCLoginPoll(c *gin.Context) {
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || !ccLoginDeviceRe.MatchString(body.DeviceCode) {
		fail(c, http.StatusBadRequest, 1001, "invalid body")
		return
	}
	got, err := termEval(c.Request.Context(), ccLoginTakeScript, []string{ccLoginDevKey(ccLoginHash(body.DeviceCode))})
	if err != nil || len(got) == 0 {
		failCCLoginStore(c)
		return
	}
	switch luaStr(got[0]) {
	case "pending":
		ok_(c, "pending", gin.H{"state": "pending", "interval": ccLoginPollSec})
	case "denied":
		ok_(c, "denied", gin.H{"state": "denied"})
	case "approved":
		sub, machine := luaStr(got[1]), luaStr(got[2])
		req, source, _, why := ccLoginToken(sub, machine)
		if why != "" {
			fail(c, http.StatusForbidden, 1005, why)
			return
		}
		exp := time.Now().AddDate(0, 0, req.TTLDays)
		token, row, err := mintPATForUser(sub, req.Name, req.Scopes, &exp, source)
		if err != nil {
			log.Printf("[cc-login] mint for %s: %v", sub, err)
			fail(c, http.StatusInternalServerError, 1500, "could not make the token; type /lumid:login again")
			return
		}
		log.Printf("[cc-login] token %s made for user %s", row.ID, sub)
		ok_(c, "approved", gin.H{"state": "approved", "token": token, "name": row.Name, "expires_at": exp})
	default:
		failCCLoginGone(c)
	}
}

// ccLoginToken is the token this sign-in makes, or why sub may not have it.
func ccLoginToken(sub, machine string) (req patMintReq, source string, u models.User, why string) {
	req = patMintReq{Name: "Claude Code, " + machine, Preset: patPresetClaudeCode}
	source, err := applyPATPreset(&req)
	if err != nil {
		return req, "", u, err.Error()
	}
	if err := common.DB.Where("id = ?", sub).First(&u).Error; err != nil || u.Status != "active" {
		return req, "", u, "your account is not active"
	}
	var existing []models.Token
	common.DB.Where("user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())", sub).Find(&existing)
	for _, s := range req.Scopes {
		if !canGrant(u, existing, s) {
			return req, "", u, "your account may not make a Claude Code token"
		}
	}
	return req, source, u, ""
}

// ── the person's side ────────────────────────────────────────────────────────

type ccLoginAsk struct {
	hash, machine, state string
	at                   int64
}

var errCCLoginGone = errors.New("no such code")

func ccLoginFind(ctx context.Context, code string) (ccLoginAsk, error) {
	if common.Redis == nil {
		return ccLoginAsk{}, errNoRedis
	}
	ctx, cancel := context.WithTimeout(ctx, terminalRedisWait)
	defer cancel()
	hash, err := common.Redis.Get(ctx, ccLoginCodeKey(code)).Result()
	if errors.Is(err, redis.Nil) {
		return ccLoginAsk{}, errCCLoginGone
	}
	if err != nil {
		return ccLoginAsk{}, err
	}
	m, err := common.Redis.HGetAll(ctx, ccLoginDevKey(hash)).Result()
	if err != nil {
		return ccLoginAsk{}, err
	}
	if m["state"] == "" {
		return ccLoginAsk{}, errCCLoginGone
	}
	at, _ := strconv.ParseInt(m["at"], 10, 64)
	return ccLoginAsk{hash: hash, machine: m["machine"], state: m["state"], at: at}, nil
}

// ccLoginAsked answers for itself when there is nothing to show.
func ccLoginAsked(c *gin.Context) (ccLoginAsk, bool) {
	code := strings.ToUpper(c.Param("code"))
	if !ccLoginCodeRe.MatchString(code) {
		failCCLoginGone(c)
		return ccLoginAsk{}, false
	}
	ask, err := ccLoginFind(c.Request.Context(), code)
	switch {
	case errors.Is(err, errCCLoginGone):
		failCCLoginGone(c)
	case err != nil:
		failCCLoginStore(c)
	default:
		return ask, true
	}
	return ccLoginAsk{}, false
}

func CCLoginShow(c *gin.Context) {
	if _, ok := terminalCaller(c, callersBrowserOnly); !ok {
		return
	}
	ask, ok := ccLoginAsked(c)
	if !ok {
		return
	}
	left := max(0, ask.at+int64(ccLoginTTL.Seconds())-time.Now().Unix())
	ok_(c, "ok", gin.H{"machine": ask.machine, "state": ask.state, "started_at": time.Unix(ask.at, 0).UTC().Format(time.RFC3339), "expires_in": left})
}

// ccLoginFromOurPage: the login cookie is sent with requests from any website (it is SameSite=None), so the cookie
// alone does not show that the person pressed Approve on lum.id. A browser always says where a POST came from.
func ccLoginFromOurPage(c *gin.Context) bool {
	kind, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	return err == nil && kind == "application/json" && c.GetHeader("Origin") == ccLoginBase()
}

func CCLoginAnswer(c *gin.Context) {
	if !ccLoginFromOurPage(c) {
		fail(c, http.StatusForbidden, 1403, "open the page on lum.id to answer this")
		return
	}
	sub, ok := terminalCaller(c, callersBrowserOnly)
	if !ok {
		return
	}
	var body struct {
		Approve *bool `json:"approve"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Approve == nil {
		fail(c, http.StatusBadRequest, 1001, "invalid body")
		return
	}
	ask, ok := ccLoginAsked(c)
	if !ok {
		return
	}
	state := "denied"
	if *body.Approve {
		state = "approved"
		if _, _, _, why := ccLoginToken(sub, ask.machine); why != "" {
			fail(c, http.StatusForbidden, 1005, why)
			return
		}
		if !checkPATMintRate(c.Request.Context(), sub) {
			fail(c, http.StatusTooManyRequests, 1429, "too many tokens made in the last hour; try again later")
			return
		}
	}
	got, err := termEval(c.Request.Context(), ccLoginAnswerScript, []string{ccLoginDevKey(ask.hash)}, state, sub)
	if err != nil || len(got) == 0 {
		failCCLoginStore(c)
		return
	}
	if luaInt(got[0]) != 1 {
		failCCLoginGone(c)
		return
	}
	ok_(c, state, gin.H{"state": state})
}
