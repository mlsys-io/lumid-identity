package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// With nothing cached and a compute already running, a request must be refused at once, not start a second week-long
// scan (2026-12-17: 22 of them pinned the data node after a restart).
func TestAdminClaudeUserUsageRefusesASecondComputeWhileNothingIsCached(t *testing.T) {
	gin.SetMode(gin.TestMode)
	claudeUserUsageMu.Lock()
	oldData, oldAt, oldBusy := claudeUserUsageData, claudeUserUsageAt, claudeUserUsageBusy
	claudeUserUsageData, claudeUserUsageBusy = nil, true
	claudeUserUsageMu.Unlock()
	defer func() {
		claudeUserUsageMu.Lock()
		claudeUserUsageData, claudeUserUsageAt, claudeUserUsageBusy = oldData, oldAt, oldBusy
		claudeUserUsageMu.Unlock()
	}()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/admin/claude-user-usage", nil)
	AdminClaudeUserUsage(c)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %s)", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	claudeUserUsageMu.Lock()
	still := claudeUserUsageBusy
	claudeUserUsageMu.Unlock()
	if !still {
		t.Fatal("the running compute's busy flag was cleared by the refused request")
	}
}
