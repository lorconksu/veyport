package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wyiu/veyport/hub/internal/model"
	"github.com/wyiu/veyport/hub/internal/store"
)

func TestStandardExecutionHistoryRedactsAndChecksLiveRole(t *testing.T) {
	s := testServer(t)
	_, reader, _, _ := quickSecurityUser(t, s, "auditor", model.RoleAuditor)
	_, viewer, _, _ := quickSecurityUser(t, s, "viewer", model.RoleViewer)
	e := &model.Execution{ID: "failed", ActorID: "operator", ActorName: "operator", NodeID: "node", NodeName: "node", CommandSHA256: store.SecurityDigest([]byte("private")), CommandLength: 7}
	if err := s.store.CreateExecution(e); err != nil {
		t.Fatal(err)
	}
	if err := s.store.FinishExecution(e.ID, "launch_failed", nil, "", "private failure"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/executions?actor_id=operator&node_id=node&state=launch_failed&policy_version=standard-v1&evidence_state=local", "/api/executions/failed"} {
		rec := securityCall(s, "GET", path, reader, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), e.CommandSHA256) || !strings.Contains(rec.Body.String(), `"preparation":null`) {
			t.Fatalf("lost history: %d %s", rec.Code, rec.Body.String())
		}
		for _, field := range []string{"private", "originals", "enhanced", "admission_", "script_sha256", "policy_sha256"} {
			if strings.Contains(rec.Body.String(), field) {
				t.Fatalf("unexpected metadata %q", field)
			}
		}
		if rec := securityCall(s, "GET", path, viewer, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer read %s: %d", path, rec.Code)
		}
	}
	if rec := securityCall(s, "GET", "/api/executions?limit=1&limit=100", reader, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous filters returned %d", rec.Code)
	}
}

func TestRetiredAuditRoutesAreAbsent(t *testing.T) {
	s := testServer(t)
	_, admin, _, _ := quickSecurityUser(t, s, "admin", model.RoleAdmin)
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/audit-policy"}, {"POST", "/api/audit-policy/test"},
		{"GET", "/api/security/changes"}, {"GET", "/api/security/principals"},
		{"POST", "/api/security/changes/preview"}, {"POST", "/api/security/step-up"}, {"POST", "/api/security/secrets"},
		{"POST", "/api/executions/job/original-access"}, {"GET", "/api/audit-originals/handle"},
	} {
		if rec := securityCall(s, route.method, route.path, admin, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s returned %d", route.method, route.path, rec.Code)
		}
	}
}
