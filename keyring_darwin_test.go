//go:build darwin

package keyring

import (
	"strings"
	"syscall"
	"testing"
)

// With SetDetachWrites enabled, the security child of a write must run in its
// own process group, so signals sent to the caller's group don't reach it.
func TestSecurityWriteCommandProcessGroup(t *testing.T) {
	tests := []struct {
		name   string
		detach bool
	}{
		{"detached", true},
		{"default", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SetDetachWrites(tt.detach)
			t.Cleanup(func() { SetDetachWrites(false) })

			cmd := securityWriteCommand("-i")
			stdIn, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pgid, err := syscall.Getpgid(cmd.Process.Pid)
			_ = stdIn.Close()
			_ = cmd.Wait()
			if err != nil {
				t.Fatal(err)
			}

			if own := pgid != syscall.Getpgrp(); own != tt.detach {
				t.Errorf("child in its own process group = %v, want %v", own, tt.detach)
			}
		})
	}
}

// Writes must keep working when they run in a new process group.
func TestSetGetDeleteDetached(t *testing.T) {
	SetDetachWrites(true)
	t.Cleanup(func() { SetDetachWrites(false) })

	if err := Set(service, user, password); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got, err := Get(service, user); err != nil || got != password {
		t.Fatalf("Get: got %q, %v; want %q", got, err, password)
	}
	if err := Delete(service, user); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Get(service, user); err != ErrNotFound {
		t.Fatalf("Get after Delete: got %v, want ErrNotFound", err)
	}
}

// setCommand must accept commands up to 4095 bytes and reject longer ones:
// security -i reads at most 4095 bytes of a line, newline included (#153).
func TestSetCommandMaxLength(t *testing.T) {
	command, err := setCommandOfLen(t, 4095)
	if err != nil || len(command) != 4095 {
		t.Fatalf("got %d bytes, %v; want 4095 bytes, no error", len(command), err)
	}
	if _, err := setCommandOfLen(t, 4096); err != ErrSetDataTooBig {
		t.Fatalf("4096 bytes: got %v, want ErrSetDataTooBig", err)
	}
}

// setCommandOfLen calls setCommand with a service name padded so that the
// command is n bytes long.
func setCommandOfLen(t *testing.T, n int) (string, error) {
	t.Helper()
	short, err := setCommand("s", "user", "password")
	if err != nil {
		t.Fatal(err)
	}
	// Everything in the command except the one-character service name.
	overhead := len(short) - 1
	return setCommand(strings.Repeat("s", n-overhead), "user", "password")
}
