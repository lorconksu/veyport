// Package authorization evaluates live database authority.
package authorization

import (
	"errors"
	"time"

	"github.com/wyiu/veyport/hub/internal/account"
	"github.com/wyiu/veyport/hub/internal/model"
	"github.com/wyiu/veyport/hub/internal/store"
)

var ErrDenied = errors.New("security capability required")

type Service struct {
	Store *store.Store
	Now   func() time.Time
}

func New(st *store.Store) *Service {
	return &Service{Store: st, Now: func() time.Time { return time.Now().UTC() }}
}
func (s *Service) Effective(userID string) (model.EffectiveCapabilities, error) {
	e := model.EffectiveCapabilities{UserID: userID, Roles: []model.Role{}, Capabilities: []string{}}
	u, err := s.Store.GetUserByID(userID)
	if err != nil {
		return e, ErrDenied
	}
	policy, err := s.Store.AccountPolicy()
	if err != nil {
		return e, ErrDenied
	}
	state := account.Evaluate(account.InputFromUser(u), s.Now(), policy)
	if _, refuse := account.Refusal(state); refuse {
		return e, ErrDenied
	}
	e.Roles, err = s.Store.UserRoles(userID)
	if err != nil {
		return e, err
	}
	e.PersonID, err = s.Store.PersonForUser(userID)
	if err != nil {
		return e, err
	}
	caps := map[string]bool{"nodes.read": true}
	for _, r := range e.Roles {
		switch r {
		case model.RoleAdmin:
			caps["operations.admin"] = true
			caps["audit.read"] = true
		case model.RoleAuditor:
			caps["audit.read"] = true
		}
	}
	if caps["operations.admin"] || u.AuthProvider == model.AuthProviderLDAP && u.TerminalAccess {
		caps["terminal.execute"] = true
	}
	for _, c := range []string{"nodes.read", "operations.admin", "audit.read", "terminal.execute"} {
		if caps[c] {
			e.Capabilities = append(e.Capabilities, c)
		}
	}
	return e, nil
}

func (s *Service) GuardMutation(user string) error { return s.Store.GuardSecurityUserMutation(user) }
