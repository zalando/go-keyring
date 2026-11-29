package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrTokenExpired means a token needs renewal but no callback was supplied.
var ErrTokenExpired = errors.New("token expired; renewal callback required")

// Token is an opt-in JSON record with provider-supplied expiry metadata.
type Token struct {
	Value  string    `json:"token"`
	Expire time.Time `json:"expire"`
}

// SetToken stores a nonempty token with a future expiry under service and user.
// Ordinary Set and Get continue to store opaque strings.
func SetToken(service, user string, token Token) error {
	if token.Value == "" || !token.Expire.After(time.Now()) {
		return errors.New("replacement token must be nonempty and have a future expiry")
	}
	record, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("encode token record: %w", err)
	}
	return Set(service, user, string(record))
}

// GetToken reads a token record and calls renew only when its expiry is reached.
// The callback must obtain a replacement privately, returning an error on
// cancellation. It is not passed the old token. A validated replacement is
// stored under the same service/user before being returned.
// This does not implement OAuth refresh, provider validation, or a user interface.
func GetToken(service, user string, renew func(service, user string) (Token, error)) (Token, error) {
	record, err := Get(service, user)
	if err != nil {
		return Token{}, err
	}
	var token Token
	if err := json.Unmarshal([]byte(record), &token); err != nil {
		return Token{}, errors.New("invalid token record: expected JSON token and expire fields")
	}
	if token.Value == "" || token.Expire.IsZero() {
		return Token{}, errors.New("invalid token record: token and expiry are required")
	}
	if token.Expire.After(time.Now()) {
		return token, nil
	}
	if renew == nil {
		return Token{}, ErrTokenExpired
	}
	replacement, err := renew(service, user)
	if err != nil {
		return Token{}, fmt.Errorf("renew token: %w", err)
	}
	if err := SetToken(service, user, replacement); err != nil {
		return Token{}, fmt.Errorf("save renewed token: %w", err)
	}
	return replacement, nil
}
