package handler

import (
	"strings"
	"testing"

	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

// The prune ran "… ORDER BY updated_at DESC OFFSET 200" — MySQL Error 1064 —
// on every chat save, so it never removed anything (2026-12-01). Render the
// statement with the MySQL dialect (dry run, no connection) and check it.
func TestChatPruneQueryIsValidMySQL(t *testing.T) {
	db, err := gorm.Open(mysql.New(mysql.Config{DSN: "u:p@tcp(127.0.0.1:1)/x", SkipInitializeWithVersion: true}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	stmt := chatPruneQuery(db, "sub-1", 200).Pluck("id", &ids).Statement
	sql := stmt.SQL.String()
	if !strings.Contains(sql, "LIMIT") || !strings.Contains(sql, "OFFSET") {
		t.Fatalf("an OFFSET needs a LIMIT in MySQL; got %q", sql)
	}
	if strings.Index(sql, "LIMIT") > strings.Index(sql, "OFFSET") {
		t.Fatalf("LIMIT must come before OFFSET; got %q", sql)
	}
	if !strings.Contains(sql, "ORDER BY updated_at DESC") || !strings.Contains(sql, "user_sub = ?") {
		t.Fatalf("keeps the newest per user; got %q", sql)
	}
}
