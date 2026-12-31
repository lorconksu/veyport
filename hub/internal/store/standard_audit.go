package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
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
	addAdjacent := func(name string) {
		adjacent := filepath.Join(filepath.Dir(name), ".veyport-security")
		for _, existing := range dirs {
			if existing.path == adjacent {
				return
			}
		}
		dirs = append(dirs, legacySecurityDir{path: adjacent})
	}
	// Previous Hubs used filepath.Dir on the literal --db argument, even
	// for :memory: (the working directory) and SQLite file: URIs.
	addAdjacent(dbPath)
	// SQLite receives a file: URI even when the operator passed a bare path.
	// Check both the unexpanded path and the on-disk parent before opening it.
	name, _, _ := strings.Cut(strings.TrimPrefix(dbPath, "file:"), "?")
	name, _, _ = strings.Cut(name, "#")
	addAdjacent(name)
	if strings.HasPrefix(name, "//localhost/") {
		name = strings.TrimPrefix(name, "//localhost")
	}
	if decoded, err := url.PathUnescape(name); err == nil {
		addAdjacent(decoded)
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
		if err := dir.checkEnrollment(); err != nil {
			return fmt.Errorf("%w: cannot verify legacy security state in %q", ErrPolicyIntegrity, dir.path)
		}
	}
	return nil
}

// The previous Hub created one private ID, with this exact syntax, before
// any enrollment. Verify it and the marker relative to the same open directory.
// No new identity may be created if a restored installation lost its volume.
var legacyInstallationID = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")

func (dir legacySecurityDir) checkEnrollment() error {
	root, err := os.OpenRoot(dir.path)
	if err != nil {
		return err
	}
	defer root.Close()
	if dir.required {
		info, err := root.Stat(".")
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return ErrPolicyIntegrity
		}
		f, err := root.OpenFile("installation-id", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err = f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return ErrPolicyIntegrity
		}
		raw, err := io.ReadAll(io.LimitReader(f, 129))
		if err != nil || !legacyInstallationID.Match(raw) {
			return ErrPolicyIntegrity
		}
	}
	if _, err := root.Lstat("enhanced-enrollment.json"); !errors.Is(err, os.ErrNotExist) {
		return ErrPolicyIntegrity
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
// the per-frame terminal check. Out-of-scope jobs were marked enhanced=0
// but still captured the installation's numeric policy version. A value of 1
// or the older standard-v1 default is compatible with standalone operation.
func (s *Store) checkLegacyEvidence() error {
	var evidence bool
	err := s.db.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM security_identity_links WHERE granting_request<>'')
 OR EXISTS(SELECT 1 FROM user_roles WHERE granting_request<>'')
 OR EXISTS(SELECT 1 FROM execution_events WHERE event_type='admitted')
 OR EXISTS(SELECT 1 FROM executions WHERE enhanced<>0
    OR state='admitted' OR evidence_state IN ('pending','confirmed','permanently_incomplete')
    OR CAST(policy_version AS INTEGER)>1
    OR admission_event_id<>'' OR admission_receipt<>'' OR admission_record_sha256<>'' OR admission_disposition<>''
    OR script_sha256<>'' OR script_length<>0)
 OR EXISTS(SELECT 1 FROM execution_dispatches WHERE receipt_sha256<>'')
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
