//go:build darwin

package keyring

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// os/exec starts the stdin copy only after successfully starting the child.
type cancelOnRead func()

func (cancel cancelOnRead) Read([]byte) (int, error) {
	cancel()
	return 0, io.EOF
}

func TestDarwinGetContext(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "security")
	err := os.WriteFile(fake, []byte(`#!/bin/sh
case "$3" in
  ok) echo go-keyring-base64:aGVsbG8= ;;
  missing) echo "could not be found" >&2; exit 1 ;;
  wait) exec /bin/sleep 10 ;;
  *) exit 2 ;;
esac
`), 0700)
	if err != nil {
		t.Fatal(err)
	}
	old := provider
	t.Cleanup(func() { provider = old })
	var cmd *exec.Cmd
	var cancelRead cancelOnRead
	provider = macOSXKeychain{readCommand: func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		cmd = exec.CommandContext(ctx, fake, args...)
		if cancelRead != nil {
			cmd.Stdin = cancelRead
		}
		return cmd
	}}

	if value, err := Get("ok", user); err != nil || value != "hello" {
		t.Fatalf("Get: got %q, %v", value, err)
	}
	if _, err := GetContext(context.Background(), "missing", user); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing item: got %v, want ErrNotFound", err)
	}
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if want == context.Canceled {
			cancelRead = cancelOnRead(cancel)
		}
		cmd = nil
		value, err := GetContext(ctx, "wait", user)
		cancel()
		cancelRead = nil
		if value != "" || !errors.Is(err, want) {
			t.Fatalf("got %q, %v; want empty value, %v", value, err, want)
		}
		if cmd == nil || cmd.ProcessState == nil || cmd.ProcessState.Success() {
			t.Fatal("read returned without stopping and reaping the child")
		}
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
