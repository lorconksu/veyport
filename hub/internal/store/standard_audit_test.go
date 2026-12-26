package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wyiu/veyport/hub/internal/store"
)

func TestOnlyStandaloneStandardCanOpen(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
	}{
		{"active", "UPDATE audit_policy_state SET state='enhanced'"},
		{"setup", "UPDATE audit_policy_state SET state='setup_pending'"},
		{"applying", "UPDATE audit_policy_state SET state='applying'"},
		{"recovery", "UPDATE audit_policy_state SET state='recovery_required'"},
		{"pending version", "UPDATE audit_policy_state SET pending_version=1"},
		{"pending request", "UPDATE audit_policy_state SET pending_change='pending'"},
		{"missing state", "DELETE FROM audit_policy_state"},
		{"changed payload", "UPDATE audit_policy_versions SET payload='{}'"},
		{"changed digest", "UPDATE audit_policy_versions SET digest=printf('%064d',0)"},
		{"changed request", "UPDATE audit_policy_versions SET request_id='applied'"},
		{"historical enrollment", "INSERT INTO audit_policy_versions(version,payload,digest) SELECT 2,payload,digest FROM audit_policy_versions"},
		{"pending change", `INSERT INTO security_changes(id,revision,requester_id,requester_person,requester_generation,expected_version,digest,reason,payload,state,created_at,expires_at)
			VALUES('c',1,'u','p',0,1,printf('%064d',0),'test','{}','requested',0,1)`},
		{"protected execution", "UPDATE executions SET enhanced=1"},
		{"pending evidence", `INSERT INTO execution_evidence_recovery(event_id,execution_id,policy_version,record_sha256,envelope,min_retain_until,created_at,next_attempt_at)
			VALUES('event','job',1,'digest','{}','never','today','later')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hub.db")
			st, err := store.New(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.CreateExecution(persistenceExecution("job")); err != nil {
				t.Fatal(err)
			}
			managementExec(t, st, tc.sql)
			if reopened, err := store.New(path); !errors.Is(err, store.ErrPolicyIntegrity) {
				if reopened != nil {
					reopened.Close()
				}
				t.Fatalf("unsafe store open returned %v", err)
			}
			// A failed startup must not have reconciled open executions.
			assertPersistenceState(t, st, "job", "submitted", 1, 0)
			if tc.name != "protected execution" && tc.name != "pending evidence" {
				if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
					t.Fatalf("live admission returned %v", err)
				}
				if err := st.UpdateAuditSettings(st.GetAuditSettings()); !errors.Is(err, store.ErrProtectedChange) {
					t.Fatalf("live settings mutation returned %v", err)
				}
			}
		})
	}
}

func TestEnrollmentMarkerRefusesDatabaseRestore(t *testing.T) {
	for _, mode := range []string{"default", "explicit", "override", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			state := filepath.Join(base, ".veyport-security")
			dir := ""
			if mode == "explicit" || mode == "override" {
				dir = filepath.Join(base, "custom")
				if mode == "explicit" {
					state = dir
				} else if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "installation-id"), []byte("old-standard"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(base, "hub.db")
			st, err := store.NewWithSecurityStateDir(path, dir)
			if err != nil {
				t.Fatalf("legacy Standard install refused: %v", err)
			}
			defer st.Close()
			marker := filepath.Join(state, "enhanced-enrollment.json")
			if mode == "symlink" {
				err = os.Symlink(filepath.Join(state, "missing"), marker)
			} else {
				err = os.WriteFile(marker, []byte("damaged"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
				t.Fatalf("live admission %v", err)
			}
			if _, err := store.NewWithSecurityStateDir(path, dir); !errors.Is(err, store.ErrPolicyIntegrity) {
				t.Fatalf("restored database accepted: %v", err)
			}
			if _, err := os.Lstat(marker); err != nil {
				t.Fatal("marker changed", err)
			}
		})
	}
}

func TestExplicitSecurityDirectoryMustRemainMounted(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "hub.db")
	initial, err := store.New(path)
	if err != nil {
		t.Fatalf("fresh install: %v", err)
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"private-volume", ".veyport-security"} {
		dir := filepath.Join(base, name)
		if _, err := store.NewWithSecurityStateDir(path, dir); !errors.Is(err, store.ErrPolicyIntegrity) {
			t.Fatalf("restored database opened without %q: %v", dir, err)
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		st, err := store.NewWithSecurityStateDir(path, dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
			t.Fatalf("admission after security volume disappeared: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
