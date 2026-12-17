package ss

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

const testSession = dbus.ObjectPath("/session")

// TestNewSecretTextContent tests that valid UTF-8 strings get text/plain content type.
func TestNewSecretTextContent(t *testing.T) {
	secret := NewSecret(testSession, "plain text password")

	expected := "text/plain; charset=utf-8"
	if secret.ContentType != expected {
		t.Errorf("Expected content type %s, got %s", expected, secret.ContentType)
	}
}

// TestNewSecretBinaryContent tests that non-UTF-8 data gets application/octet-stream content type.
func TestNewSecretBinaryContent(t *testing.T) {
	secret := NewSecret(testSession, string([]byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe}))

	expected := "application/octet-stream"
	if secret.ContentType != expected {
		t.Errorf("Expected content type %s, got %s", expected, secret.ContentType)
	}
}

// TestNewSecretEmptyString tests that an empty string gets text/plain content type.
func TestNewSecretEmptyString(t *testing.T) {
	secret := NewSecret(testSession, "")

	expected := "text/plain; charset=utf-8"
	if secret.ContentType != expected {
		t.Errorf("Expected content type %s, got %s", expected, secret.ContentType)
	}
}

// TestNewSecretUnicodeContent tests that valid UTF-8 with non-ASCII chars gets text/plain content type.
func TestNewSecretUnicodeContent(t *testing.T) {
	secret := NewSecret(testSession, "passwort mit Ümlauten äöü")

	expected := "text/plain; charset=utf-8"
	if secret.ContentType != expected {
		t.Errorf("Expected content type %s, got %s", expected, secret.ContentType)
	}
}

// TestNewSecretValuePreserved tests that the secret value and session are stored correctly.
func TestNewSecretValuePreserved(t *testing.T) {
	input := "test secret"
	secret := NewSecret(testSession, input)

	if string(secret.Value) != input {
		t.Errorf("Expected value %s, got %s", input, string(secret.Value))
	}
	if secret.Session != testSession {
		t.Errorf("Expected session %s, got %s", testSession, secret.Session)
	}
}

// fakePrompt is a Secret Service prompt that completes with a fixed result,
// after emitting the signals in before.
type fakePrompt struct {
	conn      *dbus.Conn
	path      dbus.ObjectPath
	dismissed bool
	result    []dbus.ObjectPath
	before    []*dbus.Signal
}

func (p *fakePrompt) Prompt(windowID string) *dbus.Error {
	go func() {
		for _, signal := range p.before {
			_ = p.conn.Emit(signal.Path, signal.Name, signal.Body...)
		}
		_ = p.conn.Emit(p.path, promptInterface+".Completed", p.dismissed, dbus.MakeVariant(p.result))
	}()
	return nil
}

// fakeService is a Secret Service that always asks for a prompt to unlock.
type fakeService struct {
	prompt dbus.ObjectPath
}

func (s *fakeService) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return []dbus.ObjectPath{}, s.prompt, nil
}

// newTestSecretService starts a private D-Bus daemon serving a fake Secret
// Service whose unlock prompt emits the signals in before and then completes
// with the given result.
func newTestSecretService(t *testing.T, dismissed bool, result []dbus.ObjectPath, before ...*dbus.Signal) *SecretService {
	t.Helper()
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skip("dbus-daemon not found")
	}

	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	address = strings.TrimSpace(address)

	connect := func() *dbus.Conn {
		conn, err := dbus.Connect(address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	serviceConn := connect()
	promptPath := dbus.ObjectPath("/org/freedesktop/secrets/prompt/p1")
	if err := serviceConn.Export(&fakeService{prompt: promptPath}, servicePath, serviceInterface); err != nil {
		t.Fatal(err)
	}
	prompt := &fakePrompt{conn: serviceConn, path: promptPath, dismissed: dismissed, result: result, before: before}
	if err := serviceConn.Export(prompt, promptPath, promptInterface); err != nil {
		t.Fatal(err)
	}
	if _, err := serviceConn.RequestName(serviceName, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}

	conn := connect()
	return &SecretService{conn, conn.Object(serviceName, servicePath)}
}

// TestUnlockPromptDismissed tests that Unlock fails when the user dismisses
// the prompt, even if the prompt result names an object (as KWallet 6 does).
func TestUnlockPromptDismissed(t *testing.T) {
	svc := newTestSecretService(t, true, []dbus.ObjectPath{"/"})

	err := svc.Unlock(loginCollectionAlias)
	if !errors.Is(err, ErrPromptDismissed) {
		t.Errorf("Expected error %v, got %v", ErrPromptDismissed, err)
	}
}

// TestUnlockPromptAccepted tests that Unlock succeeds when the user accepts
// the prompt.
func TestUnlockPromptAccepted(t *testing.T) {
	svc := newTestSecretService(t, false, []dbus.ObjectPath{loginCollectionAlias})

	if err := svc.Unlock(loginCollectionAlias); err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
}

// startIsolatedDBus starts a private dbus-daemon with no activatable services.
func startIsolatedDBus(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skip("dbus-daemon not found")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "session.conf")
	cfg := fmt.Sprintf(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=%s</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
`, dir)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("dbus-daemon", "--config-file="+cfgPath, "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(address)
}

func TestNewSecretServiceNoSessionBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "nonexistent.sock"))

	_, err := NewSecretService()
	if !errors.Is(err, ErrNoSecretService) {
		t.Fatalf("Expected ErrNoSecretService, got %v", err)
	}
}

func TestNewSecretServiceNotOnBus(t *testing.T) {
	address := startIsolatedDBus(t)
	conn, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	_, err = newSecretService(conn)
	if !errors.Is(err, ErrNoSecretService) {
		t.Fatalf("Expected ErrNoSecretService, got %v", err)
	}
}

func TestNewSecretServiceOwnedOnBus(t *testing.T) {
	address := startIsolatedDBus(t)

	ownerConn, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ownerConn.Close() })
	if _, err := ownerConn.RequestName(serviceName, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}

	clientConn, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	svc, err := newSecretService(clientConn)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if svc == nil {
		t.Fatal("Expected non-nil SecretService")
	}
}

func TestWrapDBusError(t *testing.T) {
	tests := []struct {
		name               string
		err                error
		wantNoSecretSvcErr bool
	}{
		{
			name:               "nil",
			err:                nil,
			wantNoSecretSvcErr: false,
		},
		{
			name:               "ServiceUnknown value",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown", Body: []any{"not provided by any .service files"}},
			wantNoSecretSvcErr: true,
		},
		{
			name:               "ServiceUnknown pointer",
			err:                &dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"},
			wantNoSecretSvcErr: true,
		},
		{
			name:               "NameHasNoOwner",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"},
			wantNoSecretSvcErr: true,
		},
		{
			name:               "Spawn.ExecFailed",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.Spawn.ExecFailed"},
			wantNoSecretSvcErr: true,
		},
		{
			name:               "Spawn.ChildExited",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.Spawn.ChildExited"},
			wantNoSecretSvcErr: true,
		},
		{
			name:               "AccessDenied",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"},
			wantNoSecretSvcErr: false,
		},
		{
			name:               "NoReply",
			err:                dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"},
			wantNoSecretSvcErr: false,
		},
		{
			name:               "ErrPromptDismissed",
			err:                ErrPromptDismissed,
			wantNoSecretSvcErr: false,
		},
		{
			name:               "generic error",
			err:                errors.New("some error"),
			wantNoSecretSvcErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wrapDBusError(tt.err)
			if errors.Is(got, ErrNoSecretService) != tt.wantNoSecretSvcErr {
				t.Errorf("wrapDBusError(%v): errors.Is(ErrNoSecretService) = %v, want %v", tt.err, errors.Is(got, ErrNoSecretService), tt.wantNoSecretSvcErr)
			}
			if tt.err != nil && tt.wantNoSecretSvcErr {
				var dbusErr dbus.Error
				var dbusErrPtr *dbus.Error
				if !errors.As(got, &dbusErr) && !errors.As(got, &dbusErrPtr) {
					t.Errorf("wrapDBusError(%v) did not preserve underlying dbus.Error", tt.err)
				}
			}
		})
	}
}

// TestUnlockUnrelatedSignalFirst tests that Unlock keeps waiting for this
// prompt's Completed signal when an unrelated signal arrives first.
// NewSecretService uses the shared dbus.SessionBus() connection, so signals
// matched by an application's own match rules on that connection are
// delivered to the prompt channel too.
func TestUnlockUnrelatedSignalFirst(t *testing.T) {
	unrelated := &dbus.Signal{
		Path: dbus.ObjectPath("/com/example/app"),
		Name: "com.example.App.Changed",
		Body: []interface{}{"unrelated"},
	}
	svc := newTestSecretService(t, false, []dbus.ObjectPath{loginCollectionAlias}, unrelated)

	if err := svc.AddMatchSignal(dbus.WithMatchInterface("com.example.App")); err != nil {
		t.Fatal(err)
	}

	if err := svc.Unlock(loginCollectionAlias); err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
}
