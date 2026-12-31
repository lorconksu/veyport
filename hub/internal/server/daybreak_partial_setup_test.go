package server

import (
	"testing"
	"time"

	"github.com/wyiu/veyport/hub/internal/auth"
	"github.com/wyiu/veyport/hub/internal/model"
	"github.com/wyiu/veyport/hub/internal/store"
)

func TestDaybreakPartialProtectedSetupOnMFAPersistenceFailure(t *testing.T) {
	f := newLifecycleFixture(t)
	if _, err := f.s.store.DB().Exec("INSERT INTO user_roles(user_id,role) VALUES(?,'original-reader')", f.viewerID); err != nil {
		t.Fatal(err)
	}
	u := managementUser(t, f)
	temporary := "TemporaryRecovery!1234"
	hash, err := auth.HashPassword(temporary)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.store.ResetLocalTOTPBreakGlass(store.PasswordResetTarget{UserID: u.ID, ExpectedGeneration: u.TokenGeneration}, hash, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	login := lifecycleRequest(t, f.s, "POST", "/api/auth/login", "", model.LoginRequest{Username: lifecycleViewerName, Password: temporary})
	if login.Code != 200 {
		t.Fatalf("login %d %s", login.Code, login.Body.String())
	}
	setupToken := managementJSON(t, login)["setup_token"].(string)
	setup := lifecycleRequest(t, f.s, "POST", "/api/auth/totp/setup", setupToken, nil)
	if setup.Code != 200 {
		t.Fatalf("setup %d %s", setup.Code, setup.Body.String())
	}
	secret := managementJSON(t, setup)["secret"].(string)
	if _, err := f.s.store.DB().Exec("CREATE TRIGGER daybreak_mfa_failure BEFORE UPDATE OF totp_enabled ON users WHEN NEW.totp_enabled=1 BEGIN SELECT RAISE(ABORT,'synthetic MFA failure'); END"); err != nil {
		t.Fatal(err)
	}
	replacement := "PermanentRecovery!1234"
	done := lifecycleRequest(t, f.s, "POST", "/api/auth/totp/enable", setupToken, model.TOTPEnableRequest{Code: validTOTPCode(t, secret, f.s.now()), NewPassword: replacement})
	after := managementUser(t, f)
	t.Logf("response=%d hash_rotated=%v must_change=%v mfa_enabled=%v", done.Code, auth.ComparePassword(after.PasswordHash, replacement), after.MustChangePassword, after.TOTPEnabled)
	if done.Code == 200 || !auth.ComparePassword(after.PasswordHash, temporary) || !after.MustChangePassword || after.TOTPEnabled {
		t.Fatal("setup failure consumed credential")
	}
	if after.TokenGeneration != u.TokenGeneration+1 {
		t.Fatal("failure advanced generation")
	}
	var grants int
	if err := f.s.store.DB().QueryRow("SELECT COUNT(*) FROM local_break_glass_recoveries WHERE user_id=? AND password_pending=1 AND token_generation=?", u.ID, after.TokenGeneration).Scan(&grants); err != nil || grants != 1 {
		t.Fatal("failure consumed authority")
	}
	if _, err := f.s.store.DB().Exec("DROP TRIGGER daybreak_mfa_failure"); err != nil {
		t.Fatal(err)
	}
	// A failed write must leave the same setup snapshot usable on the next code.
	retryAt := f.s.now().Add(30 * time.Second)
	f.s.SetClock(func() time.Time { return retryAt })
	retry := lifecycleRequest(t, f.s, "POST", "/api/auth/totp/enable", setupToken, model.TOTPEnableRequest{Code: validTOTPCode(t, secret, f.s.now()), NewPassword: replacement})
	if retry.Code != 200 {
		t.Fatalf("retry %d %s", retry.Code, retry.Body.String())
	}
}
