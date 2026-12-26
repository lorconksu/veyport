package grpcserver

import (
	"context"
	"testing"
	"time"

	"github.com/wyiu/veyport/hub/internal/connmgr"
	"github.com/wyiu/veyport/hub/internal/model"
	pb "github.com/wyiu/veyport/proto/veyport/v1"
)

func TestDisconnectCleanupPreservesReplacementCapabilitiesAndExecutions(t *testing.T) {
	cm := connmgr.New()
	oldStream := &mockStream{}
	cm.Register("node", oldStream)
	es := NewExecutionSessions(NewTerminalSessions(), cm)
	caps := &pb.ExecutionCapabilities{ProtocolVersion: 1, StandardExec: true, BootId: "boot"}
	es.SetCapabilities("node", oldStream, caps)
	oldSession, err := es.Register("node", "old", "actor", "", []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	defer es.Remove("node", "old")
	if !cm.UnregisterIfCurrent("node", oldStream) {
		t.Fatal("old connection was not removed")
	}
	// Disconnect bookkeeping can pause here while a new authenticated control
	// stream registers and publishes its capabilities.
	newStream := &mockStream{}
	cm.Register("node", newStream)
	es.SetCapabilities("node", newStream, caps)
	newSession, err := es.Register("node", "new", "actor", "", []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	defer es.Remove("node", "new")
	es.EndConnection("node", oldStream, "agent disconnected")
	if !es.Supports("node") {
		t.Fatal("old disconnect erased replacement capabilities")
	}
	select {
	case <-oldSession.Done:
	default:
		t.Fatal("old disconnect retained its execution")
	}
	select {
	case <-newSession.Done:
		t.Fatal("old disconnect cancelled a replacement execution")
	default:
	}
	es.EndConnection("node", newStream, "agent disconnected")
	if es.Supports("node") {
		t.Fatal("current disconnect retained its capability")
	}
	select {
	case <-newSession.Done:
	default:
		t.Fatal("current disconnect retained its execution")
	}
}

func TestHandlerAsyncDisconnectPreservesReplacementExecutionRevocations(t *testing.T) {
	h, st := testHandler(t)
	h.notifier = nil
	if err := st.CreateServer(&model.Server{ID: "node", Name: "node", Status: "online", Labels: "{}"}); err != nil {
		t.Fatal(err)
	}
	h.terminals = NewTerminalSessions()
	h.executions = NewExecutionSessions(h.terminals, h.connMgr)
	oldStream := &mockStream{}
	h.connMgr.Register("node", oldStream)
	caps := &pb.ExecutionCapabilities{ProtocolVersion: 1, StandardExec: true, BootId: "boot"}
	h.executions.SetCapabilities("node", oldStream, caps)
	oldSession, err := h.executions.Register("node", "old", "actor", "", []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.executions.Remove("node", "old")
	st.DB().SetMaxOpenConns(1)
	if _, err := st.DB().Exec(`CREATE TABLE disconnect_markers (id INTEGER PRIMARY KEY); CREATE TRIGGER mark_disconnect AFTER UPDATE OF status ON servers WHEN NEW.status='offline' BEGIN INSERT INTO disconnect_markers(id) VALUES(NULL); END`); err != nil {
		t.Fatal(err)
	}
	blocked, err := st.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	finished := make(chan struct{})
	go func() { h.onAgentDisconnected("node", oldStream); close(finished) }()
	deadline := time.Now().Add(time.Second)
	for h.connMgr.GetConn("node") != nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if h.connMgr.GetConn("node") != nil {
		t.Fatal("disconnect did not reach blocked bookkeeping")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("disconnect cleanup waited on blocked durable bookkeeping")
	}
	newStream := &mockStream{}
	h.connMgr.Register("node", newStream)
	h.executions.SetCapabilities("node", newStream, caps)
	newSession, err := h.executions.Register("node", "new", "actor", "", []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.executions.Remove("node", "new")
	_ = blocked.Close()
	deadline = time.Now().Add(time.Second)
	for {
		var markers int
		server, serverErr := st.GetServerByID("node")
		markerErr := st.DB().QueryRow("SELECT COUNT(*) FROM disconnect_markers").Scan(&markers)
		if serverErr == nil && markerErr == nil && markers == 1 && server.Status == "online" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("asynchronous disconnect bookkeeping did not reconcile replacement: markers=%d server=%+v server_err=%v marker_err=%v", markers, server, serverErr, markerErr)
		}
		time.Sleep(time.Millisecond)
	}
	if !h.executions.Supports("node") {
		t.Fatal("old handler cleanup erased replacement capability")
	}
	server, err := st.GetServerByID("node")
	if err != nil || server.Status != "online" {
		t.Fatal("old disconnect made replacement node unavailable to CLI execution")
	}
	select {
	case <-newSession.Done:
		t.Fatal("old handler cleanup cancelled replacement execution")
	default:
	}
	select {
	case <-newSession.Revocations:
		t.Fatal("old terminal cleanup revoked replacement execution")
	default:
	}
	select {
	case <-oldSession.Revocations:
	default:
		t.Fatal("old terminal registration survived its disconnect")
	}
}
