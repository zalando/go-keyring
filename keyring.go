package keyring

import (
	"errors"
	"sync/atomic"
)

// provider set in the init function by the relevant os file e.g.:
// keyring_unix.go
var provider Keyring = fallbackServiceProvider{}

// restoreProvider is set by platform init to restore the real provider after MockInit
var restoreProvider func()

var (
	// ErrNotFound is the expected error if the secret isn't found in the
	// keyring.
	ErrNotFound = errors.New("secret not found in keyring")
	// ErrSetDataTooBig is returned if `Set` was called with too much data.
	// On MacOS: The combination of service, username & password should not exceed ~3000 bytes
	// On Windows: The service is limited to 32KiB while the password is limited to 2560 bytes
	// On Linux/Unix: There is no theoretical limit but performance suffers with big values (>100KiB)
	ErrSetDataTooBig = errors.New("data passed to Set was too big")
)

// Keyring provides a simple set/get interface for a keyring service.
type Keyring interface {
	// Set password in keyring for user.
	Set(service, user, password string) error
	// Get password from keyring given service and user name.
	Get(service, user string) (string, error)
	// Delete secret from keyring.
	Delete(service, user string) error
	// DeleteAll deletes all secrets for a given service
	DeleteAll(service string) error
	// ListUsers returns a list of all users for a given service
	ListUsers(service string) ([]string, error)
}

// Set password in keyring for user.
func Set(service, user, password string) error {
	return provider.Set(service, user, password)
}

// Get password from keyring given service and user name.
func Get(service, user string) (string, error) {
	return provider.Get(service, user)
}

// Delete secret from keyring.
func Delete(service, user string) error {
	return provider.Delete(service, user)
}

// DeleteAll deletes all secrets for a given service
func DeleteAll(service string) error {
	return provider.DeleteAll(service)
}

// ListUsers returns a list of all users for a given service
func ListUsers(service string) ([]string, error) {
	return provider.ListUsers(service)
}

// detachWrites is 1 when writes should run outside the caller's process group.
var detachWrites int32

// SetDetachWrites controls whether keyring writes run outside the caller's
// process group. It is disabled by default.
//
// On macOS, Set, Delete and DeleteAll run /usr/bin/security as a child
// process in the caller's process group. A signal sent to that group, such as
// Ctrl+C in a terminal, a terminal hangup, or a kill of the whole group, also
// stops the child and can interrupt a write that the caller has already
// decided to make. The caller cannot prevent this with os/signal.Notify,
// because handled signals are reset to their default action in child
// processes.
//
// When enabled, those children start in a new process group, so such signals
// only reach the caller. A signal sent to the child itself still stops it.
// Reads are not affected, so an interrupt still cancels a pending keychain
// prompt. On other platforms writes don't run a child process, and this has
// no effect.
func SetDetachWrites(enabled bool) {
	var v int32
	if enabled {
		v = 1
	}
	atomic.StoreInt32(&detachWrites, v)
}
