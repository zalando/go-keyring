//go:build darwin

package keyring

import (
	"strings"
	"testing"
)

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

func TestParseDumpKeychainBlob(t *testing.T) {
	for _, tt := range []struct{ line, want string }{
		{`    "acct"<blob>="plain"`, `plain`},
		{`    "acct"<blob>=""`, ``},
		{`    "acct"<blob>=<NULL>`, ``},
		{`    "acct"<blob>="a"b"`, `a"b`},
		{`    "acct"<blob>="x="y"`, `x="y`},
		{`    "acct"<blob>="0x41"`, `0x41`},
		{`    "acct"<blob>=0x6A6F73C3A9  "jos\303\251"`, `josé`},
		{`    "acct"<blob>=0xE794A8E688B7 `, `用户`},
		{`    "acct"<blob>=0x6261636B5C736C617368  "back\134slash"`, `back\slash`},
		{`    "acct"<blob>=0x610A62  "a\012b"`, "a\nb"},
		{`    "acct"<blob>=0xZZ`, ``},
		{`    "acct"`, ``},
	} {
		if got := parseDumpKeychainBlob(tt.line); got != tt.want {
			t.Errorf("parseDumpKeychainBlob(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}
