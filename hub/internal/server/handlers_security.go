package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/wyiu/veyport/hub/internal/authorization"
	"github.com/wyiu/veyport/hub/internal/model"
	"github.com/wyiu/veyport/hub/internal/store"
)

func (s *Server) securityService() *authorization.Service {
	service := authorization.New(s.store)
	service.Now = s.now
	return service
}
func securityError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, store.ErrLocalPasswordOnly):
		respondError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, authorization.ErrDenied), errors.Is(err, store.ErrProtectedChange):
		status = http.StatusForbidden
	case errors.Is(err, store.ErrSecurityConflict):
		status = http.StatusConflict
	case errors.Is(err, store.ErrPolicyIntegrity):
		status = http.StatusServiceUnavailable
	}
	// Infrastructure errors are intentionally opaque, avoiding destination/credential leakage.
	if status == http.StatusBadRequest && !(strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "unsupported") || strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "bounded")) {
		respondError(w, http.StatusBadRequest, "security operation could not be completed")
		return
	}
	respondError(w, status, err.Error())
}
func (s *Server) populateAuthority(user *model.User) {
	e, err := s.securityService().Effective(user.ID)
	if err == nil {
		user.Roles = e.Roles
		user.Capabilities = e.Capabilities
		user.PersonID = e.PersonID
	}
}
