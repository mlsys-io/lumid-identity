package handler

import (
	"os"
	"testing"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// A patch handed to a grader as an artifact must come back byte for byte: git refuses one whose last
// newline was cut ("corrupt patch at line N"), which scored an onboarding run 0.
func TestArtifactContentIsKeptByteForByte(t *testing.T) {
	if os.Getenv("TEST_MYSQL_DSN") == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	setupClaudePoolTestDB(t)
	if err := common.DB.AutoMigrate(&models.MeArtifact{}); err != nil {
		t.Fatal(err)
	}
	patch := "diff --git a/x b/x\n+y\n"
	out, ok := toolSaveArtifact("artifact-verbatim-0001", map[string]any{"title": "  p  ", "content": patch, "kind": "code"})
	if !ok {
		t.Fatalf("save: %v", out)
	}
	id, _ := out["id"].(string)
	t.Cleanup(func() { common.DB.Delete(&models.MeArtifact{}, "id = ?", id) })
	var row models.MeArtifact
	if err := common.DB.First(&row, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if row.Content != patch {
		t.Fatalf("content = %q, want %q", row.Content, patch)
	}
	if row.Title != "p" {
		t.Fatalf("title = %q (titles are still trimmed)", row.Title)
	}
	if out, ok := toolSaveArtifact("artifact-verbatim-0001", map[string]any{"title": "p", "content": " \n ", "kind": "code"}); ok {
		t.Fatalf("blank content was saved: %v", out)
	}
}
