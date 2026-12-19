package handler

import (
	"encoding/json"
	"strings"
	"testing"
)

// The MCP bridge forwards email_verified to the runmesh broker, which overwrites
// accounts.email_verified with it. "Not said" must therefore stay distinct from "no".
func TestIntrospectEmailVerifiedIsTriState(t *testing.T) {
	b, _ := json.Marshal(IntrospectResponse{Active: true})
	if strings.Contains(string(b), "email_verified") {
		t.Fatalf("unknown must be omitted, got %s", b)
	}
	f, tr := false, true
	b, _ = json.Marshal(IntrospectResponse{Active: true, EmailVerified: &f})
	if !strings.Contains(string(b), `"email_verified":false`) {
		t.Fatalf("explicit false must be kept, got %s", b)
	}
	b, _ = json.Marshal(IntrospectResponse{Active: true, EmailVerified: &tr})
	if !strings.Contains(string(b), `"email_verified":true`) {
		t.Fatalf("true must be kept, got %s", b)
	}
}
