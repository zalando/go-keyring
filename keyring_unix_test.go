//go:build (dragonfly && cgo) || (freebsd && cgo) || linux || netbsd || openbsd

package keyring

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

const listUsersTestCase = "GO_KEYRING_LIST_USERS_TEST_CASE"

type listUsersTestService struct {
	items []dbus.ObjectPath
}

func (s *listUsersTestService) Unlock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return paths, "/", nil
}

func (s *listUsersTestService) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	if attributes["service"] != "list-users-test" {
		return nil, dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
	}
	return s.items, nil
}

type listUsersTestProperties struct {
	value interface{}
	err   *dbus.Error
}

func (p *listUsersTestProperties) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	return dbus.MakeVariant(p.value), p.err
}

func TestSecretServiceListUsers(t *testing.T) {
	testCase := os.Getenv(listUsersTestCase)
	if testCase == "" {
		runner, err := exec.LookPath("dbus-run-session")
		if err != nil {
			t.Skip("dbus-run-session is required")
		}
		// Isolate the cached session connection and never replace a user's Secret Service.
		for _, name := range []string{"read-error", "malformed-attributes", "success"} {
			t.Run(name, func(t *testing.T) {
				cmd := exec.Command(runner, "--", os.Args[0], "-test.run=^TestSecretServiceListUsers$", "-test.timeout=20s")
				cmd.Env = append(os.Environ(), listUsersTestCase+"="+name)
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("isolated Secret Service test failed: %v\n%s", err, output)
				}
			})
		}
		return
	}

	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close test bus: %v", err)
		}
	})
	export := func(value interface{}, path dbus.ObjectPath, iface string) {
		t.Helper()
		if err := conn.Export(value, path, iface); err != nil {
			t.Fatal(err)
		}
	}

	collection := dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	items := []dbus.ObjectPath{collection + "/one", collection + "/two", collection + "/three"}
	fake := &listUsersTestService{items: items}
	export(fake, "/org/freedesktop/secrets", "org.freedesktop.Secret.Service")
	export(fake, collection, "org.freedesktop.Secret.Collection")
	export(&listUsersTestProperties{value: []dbus.ObjectPath{collection}}, "/org/freedesktop/secrets", "org.freedesktop.DBus.Properties")
	export(&listUsersTestProperties{value: map[string]string{"username": "zoe"}}, items[0], "org.freedesktop.DBus.Properties")
	second := &listUsersTestProperties{value: map[string]string{"username": "amy"}}
	if testCase == "read-error" {
		second.err = dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{"test attributes denied"})
	} else if testCase == "malformed-attributes" {
		second.value = "not an attribute map"
	}
	export(second, items[1], "org.freedesktop.DBus.Properties")
	export(&listUsersTestProperties{value: map[string]string{"username": "zoe"}}, items[2], "org.freedesktop.DBus.Properties")
	reply, err := conn.RequestName("org.freedesktop.secrets", dbus.NameFlagDoNotQueue)
	if err != nil {
		t.Fatal(err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("test Secret Service could not own its name")
	}

	users, err := (secretServiceProvider{}).ListUsers("list-users-test")
	switch testCase {
	case "read-error":
		var busError dbus.Error
		if !errors.As(err, &busError) || busError.Name != "org.freedesktop.DBus.Error.AccessDenied" {
			t.Fatalf("expected original AccessDenied error, got users=%v, err=%v", users, err)
		}
	case "malformed-attributes":
		if err == nil || err.Error() != "failed to parse attributes" {
			t.Fatalf("expected attribute parse error, got users=%v, err=%v", users, err)
		}
	case "success":
		if err != nil || !reflect.DeepEqual(users, []string{"amy", "zoe"}) {
			t.Fatalf("expected sorted unique users, got users=%v, err=%v", users, err)
		}
		return
	default:
		t.Fatalf("unknown Secret Service test case: %q", testCase)
	}
	if users != nil {
		t.Fatalf("failed enumeration must not return partial users: %v", users)
	}
}
