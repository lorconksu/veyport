package sshgw

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wyiu/veyport/hub/internal/store"
	"golang.org/x/crypto/ssh"
)

func TestInvalidPolicyClosesSuppliedGatewayListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	t.Cleanup(func() { listener.Close() })
	f := newFixture(t, func(cfg *Config) {
		cfg.Listener = listener
		if err := cfg.Store.RequirePolicyRecovery(); err != nil {
			t.Fatal(err)
		}
	})
	if err := f.srv.Start(); !errors.Is(err, store.ErrPolicyIntegrity) {
		t.Fatalf("invalid policy started gateway: %v", err)
	}
	if f.srv.Ready() {
		t.Fatal("rejected configuration advertised a listening gateway")
	}
	select {
	case <-f.srv.ready:
	default:
		t.Fatal("failed startup did not signal attempt completion")
	}
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		connection.Close()
		t.Fatal("refused startup leaked its supplied listener")
	}
	if err := f.srv.Stop(context.Background()); err != nil {
		t.Fatalf("rejected gateway could not shut down: %v", err)
	}
}

func TestGatewayRefusesShellAndCommandAfterPolicyChange(t *testing.T) {
	for _, corruption := range []string{"UPDATE audit_policy_state SET state='setup_pending'", "UPDATE audit_policy_versions SET payload='{}'"} {
		t.Run(corruption, func(t *testing.T) {
			f := newFixture(t, nil)
			f.connectAgent()
			f.start()
			if _, err := f.store.DB().Exec(corruption); err != nil {
				t.Fatal(err)
			}
			client := f.mustDial(testUsername + "+" + testServerName)
			defer client.Close()
			for _, kind := range []string{reqShell, reqExec} {
				session, err := client.NewSession()
				if err != nil {
					t.Fatal(err)
				}
				if kind == reqExec {
					err = session.Start("synthetic-command-that-must-not-run")
				} else {
					err = session.Shell()
				}
				if err != nil {
					t.Fatalf("SSH submission acknowledgement failed: %v", err)
				}
				done := make(chan error, 1)
				go func() { done <- session.Wait() }()
				select {
				case err := <-done:
					var exit *ssh.ExitError
					if !errors.As(err, &exit) || exit.ExitStatus() == 0 {
						t.Fatalf("corrupted policy completed %s successfully: %v", kind, err)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("corrupted policy did not promptly refuse %s", kind)
				}
				session.Close()
			}
			for _, message := range f.agent.messages() {
				if message.GetTerminalOpenRequest() != nil || message.GetExecutionPrepare() != nil {
					t.Fatal("corrupted policy reached agent dispatch")
				}
			}
			if err := f.store.CheckStandardAudit(); !errors.Is(err, store.ErrPolicyIntegrity) {
				t.Fatalf("final local guard missed recomputed policy: %v", err)
			}
		})
	}
}
