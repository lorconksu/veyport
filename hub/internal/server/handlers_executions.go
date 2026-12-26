package server

import (
	"net/http"

	"github.com/wyiu/veyport/hub/internal/model"
)

func executionView(e model.Execution) model.ExecutionView {
	var preparation *model.ExecutionPreparation
	if e.Preparation.PreparationID != "" {
		p := e.Preparation
		preparation = &p
	}
	// Remote error wording is not a structured redacted field. The stable
	// process/evidence state and exit status carry the investigable outcome.
	e.Reason = ""
	return model.ExecutionView{Execution: &e, Preparation: preparation}
}

func (s *Server) handleExecutionList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	allowed := map[string]bool{"limit": true, "offset": true, "actor_id": true, "node_id": true, "os_user": true, "policy_version": true, "state": true, "evidence_state": true}
	for name, values := range q {
		if !allowed[name] || len(values) != 1 || len(values[0]) > 256 {
			respondError(w, http.StatusBadRequest, "bounded execution filters required")
			return
		}
	}
	limit, offset := parsePagination(q, 50)
	if limit > 100 {
		limit = 100
	}
	f := model.ExecutionFilter{Limit: limit, Offset: offset, ActorID: q.Get("actor_id"), NodeID: q.Get("node_id"), OSUser: q.Get("os_user"), PolicyVersion: q.Get("policy_version"), State: q.Get("state"), EvidenceState: q.Get("evidence_state")}
	items, total, err := s.store.ListExecutions(f)
	if err != nil {
		respondError(w, http.StatusBadRequest, "execution list unavailable")
		return
	}
	views := make([]model.ExecutionView, 0, len(items))
	for _, e := range items {
		views = append(views, executionView(e))
	}
	respondJSON(w, http.StatusOK, map[string]any{"executions": views, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleExecutionDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	e, err := s.store.GetExecution(r.PathValue("id"))
	if err != nil {
		respondError(w, http.StatusNotFound, "execution not found")
		return
	}
	respondJSON(w, http.StatusOK, executionView(*e))
}
