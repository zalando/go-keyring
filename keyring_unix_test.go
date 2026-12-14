//go:build (dragonfly && cgo) || (freebsd && cgo) || linux || netbsd || openbsd

package keyring

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	dbus "github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

func TestMapSecretServiceError(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		if err := mapSecretServiceError(nil); err != nil {
			t.Fatalf("Expected nil, got %v", err)
		}
	})

	t.Run("ss.ErrNoSecretService", func(t *testing.T) {
		dbusErr := dbus.Error{
			Name: "org.freedesktop.DBus.Error.ServiceUnknown",
			Body: []any{"The name org.freedesktop.secrets was not provided by any .service files"},
		}
		wrapped := fmt.Errorf("%w: %w", ss.ErrNoSecretService, dbusErr)

		got := mapSecretServiceError(wrapped)
		if !errors.Is(got, ErrNoSecretService) {
			t.Fatalf("Expected errors.Is(err, ErrNoSecretService) to be true, got %v", got)
		}
		if !errors.Is(got, ss.ErrNoSecretService) {
			t.Fatalf("Expected errors.Is(err, ss.ErrNoSecretService) to be true, got %v", got)
		}
		var target dbus.Error
		if !errors.As(got, &target) || target.Name != dbusErr.Name {
			t.Fatalf("Expected underlying dbus.Error %q, got %v", dbusErr.Name, target)
		}
		if strings.Count(got.Error(), ErrNoSecretService.Error()) != 1 {
			t.Fatalf("Expected no duplicated prefix in error message, got %q", got.Error())
		}
	})

	t.Run("ErrNotFound preserved identically", func(t *testing.T) {
		got := mapSecretServiceError(ErrNotFound)
		if got != ErrNotFound {
			t.Fatalf("Expected exact ErrNotFound, got %v", got)
		}
	})

	t.Run("ss.ErrPromptDismissed not mapped to ErrNoSecretService", func(t *testing.T) {
		got := mapSecretServiceError(ss.ErrPromptDismissed)
		if errors.Is(got, ErrNoSecretService) {
			t.Fatalf("Did not expect ErrNoSecretService for ErrPromptDismissed")
		}
		if !errors.Is(got, ss.ErrPromptDismissed) {
			t.Fatalf("Expected ErrPromptDismissed, got %v", got)
		}
	})

	t.Run("generic error unchanged", func(t *testing.T) {
		orig := errors.New("collection locked")
		got := mapSecretServiceError(orig)
		if got != orig {
			t.Fatalf("Expected %v, got %v", orig, got)
		}
	})
}
