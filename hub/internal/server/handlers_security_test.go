package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wyiu/veyport/hub/internal/auth"
	"github.com/wyiu/veyport/hub/internal/model"
)

func quickSecurityUser(t *testing.T, s *Server, id string, role model.Role) (*model.User, string, string, string) {
	t.Helper()
	secret := "JBSWY3DPEHPK3PXP"
	u := &model.User{ID: id, Username: id, Email: id + "@test.invalid", Role: role, TOTPSecret: &secret, TOTPEnabled: true}
	if err := s.store.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	access, refresh, session := sessionTokenPair(t, s, id)
	return u, access, refresh, session
}
func securityCall(s *Server, method, path, token string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec
}
func TestSecurityJWTClaimsCannotGrantLiveAuthority(t *testing.T) {
	s := testServer(t)
	u, _, _, sid := quickSecurityUser(t, s, "live-viewer", model.RoleViewer)
	forged, _, err := auth.GenerateSessionTokenPair(s.jwtSecret, u.ID, "admin", 0, sid)
	if err != nil {
		t.Fatal(err)
	}
	response := securityCall(s, "GET", "/api/users", forged, nil)
	if response.Code != http.StatusForbidden {
		t.Fatalf("stale role claim authorized: %d %s", response.Code, response.Body.String())
	}
	response = securityCall(s, "GET", "/api/auth/me", forged, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"roles":["viewer"]`) || strings.Contains(response.Body.String(), "operations.admin") {
		t.Fatalf("live roles response: %d %s", response.Code, response.Body.String())
	}
}
func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestNoLegacyResetBypass(t *testing.T) {
	s := testServer(t)
	_, admin, _, _ := quickSecurityUser(t, s, "operations-admin", model.RoleAdmin)
	u, _, _, _ := quickSecurityUser(t, s, "security-principal", model.RoleAuditor)
	if _, err := s.store.DB().Exec("INSERT INTO user_roles(user_id,role) VALUES(?,'security-officer')", u.ID); err != nil {
		t.Fatal(err)
	}
	response := securityCall(s, "PUT", "/api/users/"+u.ID+"/role", admin, []byte(`{"role":"viewer"}`))
	if response.Code != 403 {
		t.Fatalf("legacy role bypass: %d %s", response.Code, response.Body.String())
	}
	response = securityCall(s, "POST", "/api/auth/totp/disable", admin, mustMarshal(t, model.TOTPDisableRequest{UserID: u.ID}))
	if response.Code != 403 {
		t.Fatalf("legacy MFA reset bypass: %d %s", response.Code, response.Body.String())
	}
}
func decodeResult(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("response JSON: %v (%s)", err, raw)
	}
}
