package handler

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// The daily run count holds for everybody but a super_admin, whose runs are still counted.
func TestDailyRunCountByRole(t *testing.T) {
	db := runCredDB(t)
	oldRefusal := common.StorageRefusal
	t.Cleanup(func() { common.StorageRefusal = oldRefusal })
	common.StorageRefusal = nil
	full := func(t *testing.T, role string) string { // somebody who ran 100 times today
		t.Helper()
		sub := uuid.NewString()
		if role != "" {
			sub = runCredUser(t, db, "cap", "active")
			if err := db.Model(&models.User{}).Where("id = ?", sub).Update("role", role).Error; err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { db.Where("user_sub = ?", sub).Delete(&models.UsageEvent{}) })
		evs := make([]models.UsageEvent, common.DefaultCyclesDaily)
		for i := range evs {
			evs[i] = models.UsageEvent{UserSub: sub, Ts: time.Now().UTC(), Kind: "cycle_start"}
		}
		if err := db.Create(&evs).Error; err != nil {
			t.Fatal(err)
		}
		return sub
	}
	start := func(t *testing.T, on *gorm.DB, sub string) (common.ChargeRes, int64) {
		t.Helper()
		res, err := common.CheckAndCharge(on, common.ChargeReq{UserSub: sub, Kind: "cycle_start"})
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		db.Model(&models.UsageEvent{}).Where("user_sub = ?", sub).Count(&n)
		return res, n
	}

	super := full(t, "super_admin")
	if res, n := start(t, db, super); !res.Allowed || n != 101 || res.Today.Cycles != 101 || res.Limits.CyclesDaily != 0 {
		t.Errorf("super_admin: %+v, %d recorded", res, n)
	}
	if res, _ := common.CheckAndCharge(db, common.ChargeReq{UserSub: super, Kind: "cycle_llm", InputTokens: common.DefaultLLMTokensDaily + 1}); res.Allowed {
		t.Error("super_admin: the token cap is gone too")
	}
	common.StorageRefusal = func(string) (bool, string) { return true, "too much stored" }
	if res, n := start(t, db, super); res.Allowed || res.DenyReason != "quota_exceeded_storage" || n != 101 {
		t.Errorf("super_admin over storage: %+v, %d recorded", res, n)
	}
	common.StorageRefusal = nil

	for _, role := range []string{"user", "admin", ""} { // "": nobody we know
		if res, n := start(t, db, full(t, role)); res.Allowed || res.DenyReason != "quota_exceeded_cycles_daily" || n != 100 || res.Limits.CyclesDaily != 100 {
			t.Errorf("role %q: %+v, %d recorded", role, res, n)
		}
	}

	// A super_admin whose role cannot be read right now keeps the cap.
	broken, err := gorm.Open(db.Dialector, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	if err := broken.Callback().Row().After("gorm:row").Register("no_users", func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "FROM users") {
			failed++
			_ = tx.AddError(errors.New("users cannot be read"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if res, n := start(t, broken, full(t, "super_admin")); failed == 0 || res.Allowed || n != 100 {
		t.Errorf("unreadable role (%d failures): %+v, %d recorded", failed, res, n)
	}
}
