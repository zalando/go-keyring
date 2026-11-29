package keyring

import (
	"errors"
	"testing"
	"time"
)

func TestGetTokenRenewal(t *testing.T) {
	original := provider
	mock := &mockProvider{}
	provider = mock
	t.Cleanup(func() { provider = original })
	const expired = `{"token":"old-token","expire":"2000-01-01T00:00:00Z"}`
	for _, tc := range []struct {
		name        string
		record      string
		replacement Token
		renewError  error
		saveError   error
		wantError   bool
		wantCalls   int
	}{
		{name: "expired renewal", record: expired, replacement: Token{Value: "new-token", Expire: time.Now().Add(time.Hour)}, wantCalls: 1},
		{name: "valid without renewal", record: `{"token":"valid-token","expire":"2099-01-01T00:00:00Z"}`},
		{name: "invalid metadata", record: `{"token":"old-token","expire":"invalid"}`, wantError: true},
		{name: "missing expiry", record: `{"token":"old-token"}`, wantError: true},
		{name: "cancelled", record: expired, renewError: errors.New("cancelled"), wantError: true, wantCalls: 1},
		{name: "invalid replacement", record: expired, replacement: Token{Value: "new-token", Expire: time.Now().Add(-time.Hour)}, wantError: true, wantCalls: 1},
		{name: "save failed", record: expired, replacement: Token{Value: "new-token", Expire: time.Now().Add(time.Hour)}, saveError: errors.New("write denied"), wantError: true, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock.mockError = nil
			if err := Set("github.com", "work", tc.record); err != nil {
				t.Fatal(err)
			}
			calls := 0
			token, err := GetToken("github.com", "work", func(service, user string) (Token, error) {
				calls++
				if service != "github.com" || user != "work" {
					t.Fatal("renewal selected the wrong account")
				}
				mock.mockError = tc.saveError
				return tc.replacement, tc.renewError
			})
			if (err != nil) != tc.wantError || calls != tc.wantCalls {
				t.Fatalf("renewal error=%v, calls=%d", err, calls)
			}
			if err != nil && token != (Token{}) {
				t.Fatal("failed renewal returned a token")
			}
			mock.mockError = nil
			stored, err := Get("github.com", "work")
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantError || tc.wantCalls == 0 {
				if stored != tc.record {
					t.Fatal("failed or unnecessary renewal modified the entry")
				}
			} else if token.Value != tc.replacement.Value {
				t.Fatal("replacement not returned")
			}
		})
	}
	if err := Set("github.com", "work", expired); err != nil {
		t.Fatal(err)
	}
	if _, err := GetToken("github.com", "work", nil); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected explicit expiry error without callback, got %v", err)
	}
}
