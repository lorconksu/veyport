package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/wyiu/veyport/hub/internal/model"
)

var ErrProtectedChange = errors.New("protected account or audit state cannot be changed in this version")
var ErrSecurityConflict = errors.New("security state changed; create a new request")

func SecurityDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func (s *Store) UserRoles(userID string) ([]model.Role, error) {
	rows, err := s.db.Query("SELECT role FROM user_roles WHERE user_id=? AND role IN ('admin','auditor','viewer') ORDER BY role", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := []model.Role{}
	for rows.Next() {
		var r model.Role
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}
func (s *Store) PersonForUser(userID string) (string, error) {
	var id string
	err := s.db.QueryRow("SELECT person_id FROM security_identity_links WHERE user_id=?", userID).Scan(&id)
	return id, err
}
func (s *Store) IsProtectedUser(userID string) (bool, error) {
	var n int
	err := s.db.QueryRow(protectedPersonSQL, userID, userID, userID, userID, userID).Scan(&n)
	return n > 0, err
}
func (s *Store) GuardSecurityUserMutation(userID string) error {
	p, err := s.IsProtectedUser(userID)
	if err != nil {
		return err
	}
	if p {
		return ErrProtectedChange
	}
	return nil
}

type securityQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func requireLocalPassword(ctx context.Context, q securityQuerier, user string) error {
	var provider model.AuthProvider
	if err := q.QueryRowContext(ctx, "SELECT auth_provider FROM users WHERE id=?", user).Scan(&provider); err != nil {
		return err
	}
	if provider != model.AuthProviderLocal {
		return ErrLocalPasswordOnly
	}
	return nil
}

const protectedPersonSQL = `SELECT (SELECT COUNT(*) FROM user_roles r JOIN security_identity_links l ON l.user_id=r.user_id WHERE r.role IN ('security-officer','security-approver','original-reader') AND l.person_id=(SELECT person_id FROM security_identity_links WHERE user_id=?))+(SELECT COUNT(*) FROM security_nominations n JOIN security_changes c ON c.id=n.request_id WHERE (n.user_id=? OR n.person_id=(SELECT person_id FROM security_identity_links WHERE user_id=?)) AND c.state IN ('requested','partially_approved','approved','applying'))+(SELECT COUNT(*) FROM security_changes c WHERE c.state IN ('requested','partially_approved','approved','applying') AND (? IN (json_extract(c.payload,'$.change.role.user_id'),json_extract(c.payload,'$.change.person.user_id'),json_extract(c.payload,'$.change.recovery.user_id')) OR c.state='applying' AND ? IN (c.requester_id,c.applier_id)))`

func guardSecurityPrincipal(ctx context.Context, q securityQuerier, user string) error {
	var n int
	if err := q.QueryRowContext(ctx, protectedPersonSQL, user, user, user, user, user).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrProtectedChange
	}
	return nil
}
func (s *Store) securityUserWrite(user string, mfaSetup bool, fn func(context.Context, *sql.Conn) error) error {
	return s.withImmediateTx(func(ctx context.Context, conn *sql.Conn) error {
		if err := guardMFASetup(ctx, conn, user, mfaSetup); err != nil {
			return err
		}
		return fn(ctx, conn)
	})
}

func guardMFASetup(ctx context.Context, conn *sql.Conn, user string, mfaSetup bool, boundary ...time.Time) error {
	guard := guardSecurityPrincipal(ctx, conn, user)
	if guard != nil {
		if !errors.Is(guard, ErrProtectedChange) || !mfaSetup {
			return guard
		}
		var allowed bool
		now := time.Now()
		if len(boundary) != 0 {
			now = boundary[0]
		}
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users u WHERE u.id=? AND NOT u.totp_enabled AND u.disabled_at IS NULL AND
		 EXISTS(SELECT 1 FROM local_break_glass_recoveries r JOIN audit_logs a ON a.id=r.audit_id WHERE r.user_id=u.id AND u.auth_provider='local' AND r.token_generation=u.token_generation AND r.password_hash=u.password_hash AND unixepoch(r.expires_at)>? AND a.action='user.totp_reset' AND a.outcome='success' AND a.actor_type='system' AND a.user_id=u.id AND a.target=u.id)
		)`, user, now.Unix()).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return guard
		}
	}
	return nil
}

// CompleteBreakGlassPasswordRecovery consumes only the temporary credential
// bound to an audited, unexpired local shell reset.
func (s *Store) CompleteBreakGlassPasswordRecovery(snapshot PasswordRecoverySnapshot, newHash string, now time.Time, history int, entry model.AuditEntry, authority ...PasswordChangeAuthority) (int, error) {
	var generation int
	err := s.withImmediateTxClock(now, func(ctx context.Context, conn *sql.Conn, clock func() time.Time) error {
		recheck, err := s.guardPasswordChangeAuthority(ctx, conn, snapshot.UserID, authority, clock)
		if err != nil {
			return err
		}
		now := clock()
		deadline, err := s.completeBreakGlassPasswordRecoveryConn(ctx, conn, snapshot, newHash, now, history, entry)
		if err != nil {
			return err
		}
		if err := conn.QueryRowContext(ctx, "SELECT token_generation FROM users WHERE id=?", snapshot.UserID).Scan(&generation); err != nil {
			return err
		}
		finalNow := clock()
		if err := deadline(finalNow); err != nil {
			return err
		}
		return recheck(finalNow)
	})
	return generation, err
}

func (s *Store) completeBreakGlassPasswordRecoveryConn(ctx context.Context, conn *sql.Conn, snapshot PasswordRecoverySnapshot, newHash string, now time.Time, history int, entry model.AuditEntry) (func(time.Time) error, error) {
	user, currentHash := snapshot.UserID, snapshot.PasswordHash
	if err := requireLocalPassword(ctx, conn, user); err != nil {
		return nil, err
	}
	deadline, err := passwordRecoveryDeadlineRecheck(ctx, conn, snapshot, now)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "UPDATE users SET password_hash=?,must_change_password=0,temp_password_expires_at=NULL,token_generation=token_generation+1,ssh_credential_generation=ssh_credential_generation+1,updated_at=datetime('now') WHERE id=?", newHash, user); err != nil {
		return nil, err
	}
	// Advance only a still-live shell grant that authorized this credential.
	if _, err := conn.ExecContext(ctx, `UPDATE local_break_glass_recoveries SET password_pending=0,password_hash=?,token_generation=(SELECT token_generation FROM users WHERE id=?) WHERE user_id=? AND password_hash=? AND token_generation=(SELECT token_generation-1 FROM users WHERE id=?) AND password_pending=1 AND unixepoch(expires_at)>?`, newHash, user, user, currentHash, user, now.Unix()); err != nil {
		return nil, err
	}
	_, err = conn.ExecContext(ctx, "UPDATE api_tokens SET revoked_at=datetime('now') WHERE user_id=? AND revoked_at IS NULL", user)
	if err != nil {
		return nil, err
	}
	if err := appendPasswordHistoryConn(ctx, conn, user, currentHash, true, history, now); err != nil {
		return nil, err
	}
	if err := revokePasswordAuthorityConn(ctx, conn, user, entry.UserID, now); err != nil {
		return nil, err
	}
	if err := logAuditConn(ctx, conn, entry); err != nil {
		return nil, err
	}
	return deadline, nil
}

func passwordRecoveryDeadlineRecheck(ctx context.Context, conn *sql.Conn, snapshot PasswordRecoverySnapshot, now time.Time) (func(time.Time) error, error) {
	var temporary string
	var breakGlass sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT u.temp_password_expires_at,
	 (SELECT r.expires_at FROM local_break_glass_recoveries r JOIN audit_logs a ON a.id=r.audit_id WHERE r.user_id=u.id AND r.password_hash=u.password_hash AND r.token_generation=u.token_generation AND r.password_pending=1 AND a.action='user.totp_reset' AND a.outcome='success' AND a.actor_type='system' AND a.user_id=u.id AND a.target=u.id LIMIT 1)
	 FROM users u WHERE u.id=? AND u.auth_provider='local' AND u.password_hash=? AND u.security_revision=? AND u.token_generation=? AND u.must_change_password AND u.disabled_at IS NULL`, snapshot.UserID, snapshot.PasswordHash, snapshot.SecurityRevision, snapshot.TokenGeneration).Scan(&temporary, &breakGlass)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrProtectedChange
		}
		return nil, err
	}
	temporaryExpiry := parseSQLiteTimeValue(temporary)
	breakGlassExpiry := parseSQLiteTime(breakGlass)
	recheck := func(at time.Time) error {
		if temporaryExpiry.IsZero() || !at.Before(temporaryExpiry) {
			return ErrTemporaryPasswordExpired
		}
		if breakGlassExpiry == nil || !at.Before(*breakGlassExpiry) {
			return ErrProtectedChange
		}
		return nil
	}
	if err := recheck(now); err != nil {
		return nil, err
	}
	return recheck, nil
}

func mfaSetupDeadlineRecheck(ctx context.Context, conn *sql.Conn, user string, now time.Time) (func(time.Time) error, error) {
	guard := guardSecurityPrincipal(ctx, conn, user)
	if guard == nil {
		return func(time.Time) error { return nil }, nil
	}
	if !errors.Is(guard, ErrProtectedChange) {
		return nil, guard
	}
	var breakGlass sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT
	 (SELECT r.expires_at FROM local_break_glass_recoveries r JOIN audit_logs a ON a.id=r.audit_id WHERE r.user_id=u.id AND r.token_generation=u.token_generation AND r.password_hash=u.password_hash AND a.action='user.totp_reset' AND a.outcome='success' AND a.actor_type='system' AND a.user_id=u.id AND a.target=u.id LIMIT 1)
	 FROM users u WHERE u.id=? AND NOT u.totp_enabled AND u.disabled_at IS NULL`, user).Scan(&breakGlass)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrProtectedChange
		}
		return nil, err
	}
	breakGlassExpiry := parseSQLiteTime(breakGlass)
	recheck := func(at time.Time) error {
		if breakGlassExpiry == nil || !at.Before(*breakGlassExpiry) {
			return ErrProtectedChange
		}
		return nil
	}
	if err := recheck(now); err != nil {
		return nil, err
	}
	return recheck, nil
}

func (s *Store) ProtectedLDAPPrincipals() (bool, error) {
	return protectedLDAPPrincipals(context.Background(), s.db)
}
func protectedLDAPPrincipals(ctx context.Context, q securityQuerier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users u WHERE u.auth_provider='ldap' AND (EXISTS(SELECT 1 FROM user_roles r JOIN security_identity_links l ON l.user_id=r.user_id WHERE r.role IN ('security-officer','security-approver','original-reader') AND l.person_id=(SELECT person_id FROM security_identity_links WHERE user_id=u.id)) OR EXISTS(SELECT 1 FROM security_nominations n JOIN security_changes c ON c.id=n.request_id WHERE n.user_id=u.id AND c.state IN ('requested','partially_approved','approved','applying')))`).Scan(&n)
	return n > 0, err
}
func (s *Store) UpdateLegacyLDAPConfig(values map[string]string) error {
	return s.withImmediateTx(func(ctx context.Context, conn *sql.Conn) error {
		protected, err := protectedLDAPPrincipals(ctx, conn)
		if err != nil {
			return err
		}
		if protected {
			return ErrProtectedChange
		}
		for key, value := range values {
			if !strings.HasPrefix(key, "ldap.") {
				return ErrSecurityConflict
			}
			if _, err := conn.ExecContext(ctx, "INSERT INTO _config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value); err != nil {
				return err
			}
		}
		return nil
	})
}
