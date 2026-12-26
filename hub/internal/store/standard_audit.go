package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var ErrPolicyIntegrity = errors.New("standalone Standard audit state could not be verified. Preserve the database and use a compatible Hub for prior Enhanced or pending policies")

// Migration 025 created this exact, digestless record for standalone installations.
const initialStandardPolicy = `{"profile":"standard","actors":[],"nodes":[],"runtime_seconds":3600,"retention_hours":24,"destination":"","credential_ref":"","trust_key_ids":[],"qualification_sha256":""}`

// Check migration 025 independently so an old enrolled database can still be
// opened by its previous Hub without any intervening schema changes.
func checkBeforeMigration(q securityQuerier) error {
	ctx := context.Background()
	var present bool
	if err := q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('audit_policy_versions','audit_policy_state','security_changes'))").Scan(&present); err != nil {
		return err
	}
	if !present {
		return nil
	}
	return verifyStandardPolicy(ctx, q)
}

type legacySecurityDir struct {
	path     string
	required bool
}

func legacySecurityDirs(dbPath, dir string) []legacySecurityDir {
	var dirs []legacySecurityDir
	if dir != "" {
		// An explicitly selected directory might be on a separate volume.
		// A missing mount must not look like an installation without a marker.
		dirs = append(dirs, legacySecurityDir{path: filepath.Clean(dir), required: true})
	}
	if dbPath != ":memory:" {
		name, _, _ := strings.Cut(strings.TrimPrefix(dbPath, "file:"), "?")
		adjacent := filepath.Join(filepath.Dir(name), ".veyport-security")
		if len(dirs) == 0 || dirs[0].path != adjacent {
			dirs = append(dirs, legacySecurityDir{path: adjacent})
		}
	}
	return dirs
}

// A restored Standard database may predate the installation's enrollment.
// Even a malformed marker or dangling symlink must block that downgrade.
func (s *Store) checkLegacyEnrollment() error {
	for _, dir := range s.securityStateDirs {
		info, err := os.Lstat(dir.path)
		if !dir.required && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return fmt.Errorf("%w: cannot verify security directory %q", ErrPolicyIntegrity, dir.path)
		}
		marker := filepath.Join(dir.path, "enhanced-enrollment.json")
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: check enrollment marker %q", ErrPolicyIntegrity, marker)
		}
	}
	return nil
}

// CheckStandardAudit is also used at live authorization boundaries. Every
// post-initial version, even a later Standard policy, follows enrollment.
// Read all conditions in one SQLite snapshot, without repairing any state.
func (s *Store) CheckStandardAudit() error {
	if err := s.checkStandardAudit(context.Background(), s.db); err != nil {
		// This error can reach SSH and web clients. Keep filesystem paths and
		// storage failures confined to startup diagnostics.
		return ErrPolicyIntegrity
	}
	return nil
}

func (s *Store) checkStandardAudit(ctx context.Context, q securityQuerier) error {
	if err := s.checkLegacyEnrollment(); err != nil {
		return err
	}
	return verifyStandardPolicy(ctx, q)
}

func verifyStandardPolicy(ctx context.Context, q securityQuerier) error {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT
  EXISTS(SELECT 1 FROM audit_policy_state WHERE id=1 AND active_version=1
   AND state='standard' AND pending_version IS NULL AND pending_change='')
  AND EXISTS(SELECT 1 FROM audit_policy_versions WHERE version=1
   AND CAST(payload AS BLOB)=CAST(? AS BLOB) AND digest='' AND request_id='')
  AND NOT EXISTS(SELECT 1 FROM audit_policy_versions WHERE version<>1)
  AND NOT EXISTS(SELECT 1 FROM security_changes WHERE state IN
   ('requested','partially_approved','approved','applying','applied'))
`, initialStandardPolicy).Scan(&ok)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPolicyIntegrity, err)
	}
	if !ok {
		return ErrPolicyIntegrity
	}
	return ctx.Err()
}

// Check once at open for archived execution or original-access state, including
// a partial restore that lost its policy history. Avoid scanning executions in
// the per-frame terminal check.
func (s *Store) checkLegacyEvidence() error {
	var evidence bool
	err := s.db.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM executions WHERE enhanced<>0)
 OR EXISTS(SELECT 1 FROM execution_evidence_recovery)
 OR EXISTS(SELECT 1 FROM execution_evidence_confirmations)
 OR EXISTS(SELECT 1 FROM original_access)
 OR EXISTS(SELECT 1 FROM original_read_evidence)
 OR EXISTS(SELECT 1 FROM original_read_confirmations)
 OR EXISTS(SELECT 1 FROM security_evidence)
 OR EXISTS(SELECT 1 FROM security_password_recoveries)
 OR EXISTS(SELECT 1 FROM security_mfa_recoveries)`).Scan(&evidence)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPolicyIntegrity, err)
	}
	if evidence {
		return ErrPolicyIntegrity
	}
	return nil
}

// RequirePolicyRecovery permanently blocks admissions and closes existing
// shells under the same local authorization boundary as an ordered send.
func (s *Store) RequirePolicyRecovery() error {
	return s.changeInteractivePolicy(func() error {
		_, err := s.db.Exec("UPDATE audit_policy_state SET state='recovery_required' WHERE id=1")
		return err
	})
}
