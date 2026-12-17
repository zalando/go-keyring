package keyring_test

import (
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

// TestErrNoSecretServicePublicAPI verifies that ErrNoSecretService is usable
// from external callers on all platforms via errors.Is without build tags,
// and that ErrNotFound continues to support direct equality comparison.
func TestErrNoSecretServicePublicAPI(t *testing.T) {
	t.Run("mocked ErrNoSecretService across all operations", func(t *testing.T) {
		keyring.MockInitWithError(keyring.ErrNoSecretService)
		defer keyring.MockRestore()

		if err := keyring.Set("svc", "user", "pass"); !errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("Set: expected ErrNoSecretService, got %v", err)
		}
		if _, err := keyring.Get("svc", "user"); !errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("Get: expected ErrNoSecretService, got %v", err)
		}
		if err := keyring.Delete("svc", "user"); !errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("Delete: expected ErrNoSecretService, got %v", err)
		}
		if err := keyring.DeleteAll("svc"); !errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("DeleteAll: expected ErrNoSecretService, got %v", err)
		}
		if _, err := keyring.ListUsers("svc"); !errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("ListUsers: expected ErrNoSecretService, got %v", err)
		}
	})

	t.Run("ErrNotFound remains distinct and preserves direct equality", func(t *testing.T) {
		keyring.MockInit()
		defer keyring.MockRestore()

		_, err := keyring.Get("svc", "missing-user")
		if err != keyring.ErrNotFound {
			t.Errorf("expected err == ErrNotFound, got %v", err)
		}
		if !errors.Is(err, keyring.ErrNotFound) {
			t.Errorf("expected errors.Is(err, ErrNotFound), got %v", err)
		}
		if errors.Is(err, keyring.ErrNoSecretService) {
			t.Errorf("expected ErrNotFound not to match ErrNoSecretService")
		}
	})
}
