//go:build (dragonfly && cgo) || (freebsd && cgo) || linux || netbsd || openbsd

package keyring_test

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

const subprocessEnvFlag = "GO_KEYRING_TEST_NO_SECRET_SERVICE_SUBPROCESS"

// startIsolatedDBus starts a private dbus-daemon with no activatable services
// so org.freedesktop.secrets is guaranteed not to be present or activatable.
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

func runNoSecretServiceSubprocess(t *testing.T, busAddress string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestNoSecretServiceSubprocess$")
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS=") || strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		subprocessEnvFlag+"=1",
		"DBUS_SESSION_BUS_ADDRESS="+busAddress,
		"XDG_RUNTIME_DIR="+t.TempDir(),
	)
	cmd.Env = env

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, out)
	}
}

func TestNoSecretServiceSubprocess(t *testing.T) {
	if os.Getenv(subprocessEnvFlag) != "1" {
		t.Skip("helper test invoked by integration tests")
	}

	if err := keyring.Set("test-service", "test-user", "test-password"); !errors.Is(err, keyring.ErrNoSecretService) {
		t.Errorf("Set: expected ErrNoSecretService, got %v", err)
	}
	if _, err := keyring.Get("test-service", "test-user"); !errors.Is(err, keyring.ErrNoSecretService) {
		t.Errorf("Get: expected ErrNoSecretService, got %v", err)
	}
	if err := keyring.Delete("test-service", "test-user"); !errors.Is(err, keyring.ErrNoSecretService) {
		t.Errorf("Delete: expected ErrNoSecretService, got %v", err)
	}
	if err := keyring.DeleteAll("test-service"); !errors.Is(err, keyring.ErrNoSecretService) {
		t.Errorf("DeleteAll: expected ErrNoSecretService, got %v", err)
	}
	if _, err := keyring.ListUsers("test-service"); !errors.Is(err, keyring.ErrNoSecretService) {
		t.Errorf("ListUsers: expected ErrNoSecretService, got %v", err)
	}
}

// TestNoSecretServiceIntegration runs end-to-end against the real Unix provider
// in a fresh subprocess (avoiding godbus's global session bus cache) to verify
// ErrNoSecretService when no session bus exists and when a session bus exists
// without org.freedesktop.secrets.
func TestNoSecretServiceIntegration(t *testing.T) {
	t.Run("no session bus", func(t *testing.T) {
		badAddr := "unix:path=" + filepath.Join(t.TempDir(), "nonexistent.sock")
		runNoSecretServiceSubprocess(t, badAddr)
	})

	t.Run("session bus without secret service", func(t *testing.T) {
		address := startIsolatedDBus(t)
		runNoSecretServiceSubprocess(t, address)
	})
}
