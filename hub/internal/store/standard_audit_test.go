package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wyiu/veyport/hub/internal/model"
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
				} else if err := os.WriteFile(filepath.Join(dir, "installation-id"), []byte("legacy-id"), 0600); err != nil {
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
		if err := os.WriteFile(filepath.Join(dir, "installation-id"), []byte("legacy-id"), 0600); err != nil {
			t.Fatal(err)
		}
		st, err := store.NewWithSecurityStateDir(path, dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dir, dir+"-unmounted"); err != nil {
			t.Fatal(err)
		}
		if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
			t.Fatalf("admission after security volume disappeared: %v", err)
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
			t.Fatalf("admission with empty mountpoint: %v", err)
		}
		if _, err := store.NewWithSecurityStateDir(path, dir); !errors.Is(err, store.ErrPolicyIntegrity) {
			t.Fatalf("database opened with empty mountpoint: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExplicitSecurityDirectoryRequiresPrivateInstallationID(t *testing.T) {
	for _, mode := range []string{"public-id", "symlink", "directory", "empty", "oversized", "invalid", "public-dir"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "state")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, "installation-id")
			var err error
			switch mode {
			case "public-id":
				err = os.WriteFile(name, []byte("real"), 0644)
			case "symlink":
				if err = os.WriteFile(filepath.Join(base, "real"), []byte("id"), 0600); err == nil {
					err = os.Symlink(filepath.Join(base, "real"), name)
				}
			case "directory":
				err = os.Mkdir(name, 0700)
			case "empty":
				err = os.WriteFile(name, nil, 0600)
			case "oversized":
				err = os.WriteFile(name, []byte(strings.Repeat("a", 129)), 0600)
			case "invalid":
				err = os.WriteFile(name, []byte("id\n"), 0600)
			case "public-dir":
				if err = os.WriteFile(name, []byte("id"), 0600); err == nil {
					err = os.Chmod(dir, 0755)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if st, err := store.NewWithSecurityStateDir(filepath.Join(base, "hub.db"), dir); !errors.Is(err, store.ErrPolicyIntegrity) {
				if st != nil {
					st.Close()
				}
				t.Fatalf("unverified identity accepted: %v", err)
			}
		})
	}
}

func TestPartialRestoreChecksStandardExecutionHistoryBeforeReconciliation(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		refuse       bool
	}{
		{"standard", "policy_version='standard-v1'", false},
		{"initial", "policy_version='1'", false},
		{"blank", "policy_version=''", false},
		{"unconfirmed", "evidence_state='completion_unconfirmed'", false},
		{"later standard", "policy_version='2'", true},
		{"outside scope", "policy_version='123'", true},
		{"orphaned receipt", "admission_receipt='legacy-receipt'", true},
		{"admission digest", "admission_record_sha256='hash'", true},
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
			managementExec(t, st, "UPDATE executions SET enhanced=0,"+tc.change)
			reopened, err := store.New(path)
			if reopened != nil {
				defer reopened.Close()
			}
			if !tc.refuse {
				if err != nil {
					t.Fatalf("Standard execution prevented restart: %v", err)
				}
				return
			}
			if !errors.Is(err, store.ErrPolicyIntegrity) {
				t.Fatalf("unsafe partial restore returned %v", err)
			}
			assertPersistenceState(t, st, "job", "submitted", 1, 0)
		})
	}
}

func TestPartialRestoreRejectsIsolatedGovernanceAndExecutionTraces(t *testing.T) {
	for _, tc := range []struct{ name, mutation, wantState string }{
		{"identity grant", "UPDATE security_identity_links SET granting_request='legacy'", "submitted"},
		{"role grant", "UPDATE user_roles SET granting_request='legacy'", "submitted"},
		{"admission event", "UPDATE execution_events SET event_type='admitted'", "submitted"},
		{"admission state", "UPDATE executions SET state='admitted'", "admitted"},
		{"pending", "UPDATE executions SET evidence_state='pending'", "submitted"},
		{"confirmed", "UPDATE executions SET evidence_state='confirmed'", "submitted"},
		{"permanent gap", "UPDATE executions SET evidence_state='permanently_incomplete'", "submitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hub.db")
			st, err := store.New(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			newLifecycleUser(t, st, "actor", "actor", model.RoleViewer)
			if err := st.CreateExecution(persistenceExecution("job")); err != nil {
				t.Fatal(err)
			}
			managementExec(t, st, tc.mutation)
			if reopened, err := store.New(path); !errors.Is(err, store.ErrPolicyIntegrity) {
				if reopened != nil {
					reopened.Close()
				}
				t.Fatalf("accepted isolated prior enrollment trace: %v", err)
			}
			assertPersistenceState(t, st, "job", tc.wantState, 1, 0)
		})
	}
}

func TestSQLiteURIChecksLiteralAndDatabaseMarkerLocations(t *testing.T) {
	for _, tc := range []struct{ name, uri, markerDir string }{
		{"literal", "file:data/hub.db?cache=shared", "file:data"},
		{"database", "file:data/hub.db?cache=shared", "data"},
		{"encoded parent", "file:db%20dir/hub.db", "db dir"},
		{"encoded literal", "file:db%20dir/hub.db", "file:db%20dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			for _, dir := range []string{"data", "db dir"} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.New(tc.uri)
			if err != nil {
				t.Fatalf("fresh URI refused: %v", err)
			}
			defer st.Close()
			state := filepath.Join(tc.markerDir, ".veyport-security")
			if err := os.MkdirAll(state, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "enhanced-enrollment.json"), []byte("legacy"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := st.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
				t.Fatalf("live marker ignored: %v", err)
			}
			if reopened, err := store.New(tc.uri); !errors.Is(err, store.ErrPolicyIntegrity) {
				if reopened != nil {
					reopened.Close()
				}
				t.Fatalf("accepted marker in %s: %v", state, err)
			}
		})
	}
}
