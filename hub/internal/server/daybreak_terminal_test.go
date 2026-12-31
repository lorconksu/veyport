package server

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wyiu/veyport/hub/internal/auth"
	"github.com/wyiu/veyport/hub/internal/store"
	pb "github.com/wyiu/veyport/proto/veyport/v1"
)

type daybreakTerminalAgent struct {
	mockGRPCStream
	close chan struct{}
	once  sync.Once
}

func (a *daybreakTerminalAgent) Send(m *pb.HubMessage) error {
	if m.GetTerminalClose() != nil {
		a.once.Do(func() { close(a.close) })
		return nil
	}
	return a.mockGRPCStream.Send(m)
}

type daybreakStreamRecorder struct {
	*httptest.ResponseRecorder
	ready chan struct{}
	once  sync.Once
}

func (w *daybreakStreamRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.once.Do(func() { close(w.ready) })
}

func TestDaybreakExternalResetClosesBrowserTerminal(t *testing.T) {
	for _, output := range []bool{false, true} {
		t.Run(map[bool]string{false: "silent", true: "agent-output-only"}[output], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hub.db")
			s, token, node := testServerWithAgentAt(t, path)
			a := &daybreakTerminalAgent{mockGRPCStream: mockGRPCStream{pending: s.pending, serverID: node, terms: s.terminalSessions}, close: make(chan struct{})}
			s.connMgr.Register(node, a)
			id := createTerminalSessionForTest(t, s, token, node)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequest("GET", testServersPrefix+node+testTerminalSessionsSuffix+"/"+id+"/stream", nil).WithContext(ctx)
			req.Header.Set("Authorization", testBearerPrefix+token)
			rec := &daybreakStreamRecorder{ResponseRecorder: httptest.NewRecorder(), ready: make(chan struct{})}
			done := make(chan struct{})
			go func() { defer close(done); s.routes().ServeHTTP(rec, req) }()
			select {
			case <-rec.ready:
			case <-time.After(2 * time.Second):
				t.Fatal("stream not attached")
			}
			cli, err := store.New(path)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			claims, err := auth.ValidateToken(s.jwtSecret, token)
			if err != nil {
				t.Fatal(err)
			}
			user, err := cli.GetUserByID(claims.Subject)
			if err != nil {
				t.Fatal(err)
			}
			if err := cli.ResetLocalTOTPBreakGlass(store.PasswordResetTarget{UserID: user.ID, ExpectedGeneration: user.TokenGeneration}, "temporary", time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			timeout := time.NewTimer(3 * time.Second)
			defer timeout.Stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					if rec.Code != 200 || !strings.Contains(rec.Body.String(), "event: exit") {
						t.Fatalf("stream failed to signal exit: %d %s", rec.Code, rec.Body.String())
					}
					if s.terminalSessions.DeliverData(node, id, []byte("late")) {
						t.Fatal("closed browser stream accepted output")
					}
					select {
					case <-a.close:
					case <-time.After(time.Second):
						t.Fatal("agent shell not closed")
					}
					return
				case <-timeout.C:
					cancel()
					<-done
					t.Fatal("browser stream survived credential reset")
				case <-ticker.C:
					if output {
						s.terminalSessions.DeliverData(node, id, []byte("command output"))
					}
				}
			}
		})
	}
}
