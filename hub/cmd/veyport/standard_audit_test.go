package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/wyiu/veyport/hub/internal/store"
)

func TestServerChecksLegacyEnrollmentBeforeOpeningDatabase(t *testing.T) {
	originalArgs, originalFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = originalArgs, originalFlags }()
	db := filepath.Join(t.TempDir(), "new.db")
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "installation-id"), []byte("legacy-id"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "enhanced-enrollment.json"), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"veyport", "--db", db, "--security-state-dir", state, "--addr", "invalid-bind-address", "--grpc-addr", "127.0.0.1:0", "--ssh-addr", "127.0.0.1:0"}
	flag.CommandLine = flag.NewFlagSet("veyport", flag.ContinueOnError)
	if err := runServer(); !errors.Is(err, store.ErrPolicyIntegrity) {
		t.Fatalf("prior enrollment was not detected: %v", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatalf("database touched during refused upgrade: %v", err)
	}
}

func TestMemoryServerChecksLegacyWorkingDirectoryMarker(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".veyport-security", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(".veyport-security", "enhanced-enrollment.json"), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	originalArgs, originalFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = originalArgs, originalFlags }()
	os.Args = []string{"veyport", "--db", ":memory:", "--addr", "invalid-bind-address", "--grpc-addr", "127.0.0.1:0", "--ssh-addr", "127.0.0.1:0"}
	flag.CommandLine = flag.NewFlagSet("veyport", flag.ContinueOnError)
	if err := runServer(); !errors.Is(err, store.ErrPolicyIntegrity) {
		t.Fatalf("in-memory startup ignored enrollment: %v", err)
	}
}
