package keyring

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/danieljoos/wincred"
)

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func TestDecodeCredentialBlob(t *testing.T) {
	tests := []struct {
		name string
		blob []byte
		want string
	}{
		{"utf8", []byte("s3cret"), "s3cret"},
		{"utf8 non-ascii", []byte("pässwörd"), "pässwörd"},
		{"empty", nil, ""},
		{"utf16 ascii", utf16le("s3cret"), "s3cret"},
		{"utf16 non-ascii", utf16le("pässwörd"), "pässwörd"},
		{"utf16 cjk", utf16le("密码"), "密码"},
		{"utf16 surrogate pair", utf16le("key🔑"), "key🔑"},
		{"odd length", []byte("abc"), "abc"},
		{"unpaired surrogate", []byte{0x00, 0xd8, 0x41, 0x00}, "\x00\xd8A\x00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodeCredentialBlob(tt.blob); got != tt.want {
				t.Errorf("decodeCredentialBlob(%q) = %q, want %q", tt.blob, got, tt.want)
			}
		})
	}
}

// A secret stored as UTF-16LE, the way cmdkey and the Credential Manager UI
// store it, is returned as text.
func TestGetUTF16Secret(t *testing.T) {
	cred := wincred.NewGenericCredential(provider.(windowsKeychain).credName(service, user))
	cred.UserName = user
	cred.CredentialBlob = utf16le(password)
	if err := cred.Write(); err != nil {
		t.Fatalf("Should not fail, got: %s", err)
	}
	defer func() { _ = Delete(service, user) }()

	pw, err := Get(service, user)
	if err != nil {
		t.Errorf("Should not fail, got: %s", err)
	}
	if pw != password {
		t.Errorf("Expected password %s, got %s", password, pw)
	}
}

func TestSetValidation(t *testing.T) {
	const testSvc = "test-win-validation"

	tests := []struct {
		name     string
		service  string
		username string
		password string
		wantErr  error
	}{
		// Password positive & negative cases
		{
			name:     "password empty",
			service:  testSvc,
			username: "user-pw-empty",
			password: "",
		},
		{
			name:     "password utf8",
			service:  testSvc,
			username: "user-pw-utf8",
			password: "pässwörd🔑",
		},
		{
			name:     "password max length 2560",
			service:  testSvc,
			username: "user-pw-max",
			password: strings.Repeat("p", 2560),
		},
		{
			name:     "password exceeds max length 2561",
			service:  testSvc,
			username: "user-pw-too-long",
			password: strings.Repeat("p", 2561),
			wantErr:  ErrSetDataTooBig,
		},

		// Username positive & negative cases
		{
			name:     "username normal",
			service:  testSvc,
			username: "normal-user",
			password: "secret",
		},
		{
			name:     "username special chars and unicode",
			service:  testSvc,
			username: "user:name/üöä",
			password: "secret",
		},
		{
			name:     "username max length 256",
			service:  testSvc,
			username: strings.Repeat("u", 256),
			password: "secret",
		},
		{
			name:     "username exceeds max length 257",
			service:  testSvc,
			username: strings.Repeat("u", 257),
			password: "secret",
			wantErr:  ErrSetDataTooBig,
		},

		// Service positive & negative cases
		{
			name:     "service normal",
			service:  "test-win-svc-normal",
			username: "user",
			password: "secret",
		},
		{
			name:     "service special chars and unicode",
			service:  "test-win-svc:üöä",
			username: "user",
			password: "secret",
		},
		{
			name:     "service max length 256",
			service:  strings.Repeat("s", 256),
			username: "user",
			password: "secret",
		},
		{
			name:     "service exceeds max length 257",
			service:  strings.Repeat("s", 257),
			username: "user",
			password: "secret",
			wantErr:  ErrSetDataTooBig,
		},

		// Combined max boundary
		{
			name:     "combined max lengths",
			service:  strings.Repeat("s", 256),
			username: strings.Repeat("u", 256),
			password: strings.Repeat("p", 2560),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Set(tt.service, tt.username, tt.password)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Set() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			t.Cleanup(func() { _ = Delete(tt.service, tt.username) })
			if err != nil {
				t.Fatalf("Set() unexpected error: %v", err)
			}

			got, err := Get(tt.service, tt.username)
			if err != nil {
				t.Fatalf("Get() unexpected error: %v", err)
			}
			if got != tt.password {
				t.Errorf("Get() = %q (len %d), want %q (len %d)", got, len(got), tt.password, len(tt.password))
			}
		})
	}
}

func TestGetAndDeleteNotFound(t *testing.T) {
	tests := []struct {
		name     string
		service  string
		username string
	}{
		{
			name:     "non-existent username",
			service:  service,
			username: "non-existent-win-user",
		},
		{
			name:     "non-existent service",
			service:  "non-existent-win-service",
			username: user,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Get(tt.service, tt.username); !errors.Is(err, ErrNotFound) {
				t.Errorf("Get(%q, %q) error = %v, want %v", tt.service, tt.username, err, ErrNotFound)
			}
			if err := Delete(tt.service, tt.username); !errors.Is(err, ErrNotFound) {
				t.Errorf("Delete(%q, %q) error = %v, want %v", tt.service, tt.username, err, ErrNotFound)
			}
		})
	}
}

func TestEmptyServiceAndUsername(t *testing.T) {
	t.Run("DeleteAll empty service", func(t *testing.T) {
		if err := DeleteAll(""); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteAll(\"\") error = %v, want %v", err, ErrNotFound)
		}
	})

	t.Run("ListUsers empty service", func(t *testing.T) {
		users, err := ListUsers("")
		if err != nil {
			t.Fatalf("ListUsers(\"\") unexpected error: %v", err)
		}
		if len(users) != 0 {
			t.Errorf("ListUsers(\"\") = %v, want empty slice", users)
		}
	})

	t.Run("empty username set and omitted by ListUsers", func(t *testing.T) {
		const testSvc = "test-win-empty-user"
		if err := Set(testSvc, "", password); err != nil {
			t.Fatalf("Set() unexpected error: %v", err)
		}
		t.Cleanup(func() { _ = Delete(testSvc, "") })

		got, err := Get(testSvc, "")
		if err != nil {
			t.Fatalf("Get() unexpected error: %v", err)
		}
		if got != password {
			t.Errorf("Get() = %q, want %q", got, password)
		}

		users, err := ListUsers(testSvc)
		if err != nil {
			t.Fatalf("ListUsers() unexpected error: %v", err)
		}
		if len(users) != 0 {
			t.Errorf("ListUsers() = %v, want empty slice", users)
		}
	})
}
