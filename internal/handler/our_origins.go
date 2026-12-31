package handler

import (
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// ourOrigins are the websites whose pages may call this API with the person's
// login cookie. ME_CORS_ALLOWED_ORIGINS (comma-separated) replaces the list.
func ourOrigins() map[string]bool {
	allowed := os.Getenv("ME_CORS_ALLOWED_ORIGINS")
	if allowed == "" {
		allowed = "https://xp.io,https://lum.id,https://lumid.market,https://lumid.market:2443,http://localhost:3000,http://localhost:5173,http://localhost:13080"
	}
	set := map[string]bool{}
	for _, o := range strings.Split(allowed, ",") {
		if o = strings.TrimSpace(o); o != "" {
			set[o] = true
		}
	}
	return set
}

// WritesFromOurPages refuses a write that a browser sends for somebody else's
// website. The login cookie is SameSite=None, so it comes with every such
// request, and pages under *.sbx.lum.id (people's sandboxes) count as the same
// site anyway. CORS does not stop these: it hides the answer, and a form or a
// text/plain POST is sent without asking first.
//
// A browser says where a write came from in Origin, which a page cannot change.
// Servers and command-line tools send none and pass. So does a request with its
// own Authorization header: another website cannot add one without asking CORS.
//
// IDENTITY_ORIGIN_CHECK=off turns it off.
func WritesFromOurPages() gin.HandlerFunc {
	ours := ourOrigins()
	off := strings.EqualFold(os.Getenv("IDENTITY_ORIGIN_CHECK"), "off")
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		if off || strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") || fromOurPage(c.Request, ours) {
			c.Next()
			return
		}
		log.Printf("identity: refused a write from another website: %s %s origin=%.120q", c.Request.Method, c.FullPath(), c.GetHeader("Origin"))
		c.Abort()
		fail(c, http.StatusForbidden, 1403, "this request came from another website; open lum.id and try again")
	}
}

func fromOurPage(r *http.Request, ours map[string]bool) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") != "cross-site"
	}
	if ours[origin] {
		return true
	}
	// The page's own address, such as https://nightly.lum.id. "null" (a
	// sandboxed frame or a local file) has no host.
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}
