package keyring

import (
	"bytes"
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
		{"utf16 multiline and tab", utf16le("line1\r\nline2\t"), "line1\r\nline2\t"},
		{"utf16 nbsp", utf16le("a\u00a0b"), "a\u00a0b"},
		{"utf16 zwj", utf16le("a\u200db"), "a\u200db"},
		{"utf16 emoji zwj", utf16le("👩\u200d💻"), "👩\u200d💻"},
		{"odd length", []byte("abc"), "abc"},
		{"unpaired surrogate", []byte{0x00, 0xd8, 0x41, 0x00}, "\x00\xd8A\x00"},
		{"binary gzip header", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}, "\x1f\x8b\x08\x00\x00\x00\x00\x00"},
		{"binary nul unit", []byte{0x00, 0x00, 0x41, 0x00}, "\x00\x00A\x00"},
		{"binary control char", []byte{0x07, 0x00, 0x41, 0x00}, "\x07\x00A\x00"},
		{"binary private use", []byte{0x00, 0xe0, 0x41, 0x00}, "\x00\xe0A\x00"},
		{"binary noncharacter", []byte{0xff, 0xff, 0x41, 0x00}, "\xff\xffA\x00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodeCredentialBlob(tt.blob); got != tt.want {
				t.Errorf("decodeCredentialBlob(%q) = %q, want %q", tt.blob, got, tt.want)
			}
		})
	}
}

func TestDecodeCredential(t *testing.T) {
	// 32-byte binary key whose little-endian uint16 pairs are all printable BMP
	// runes (U+4E80..U+4E8F).
	key32 := make([]byte, 32)
	for i := 0; i < 16; i++ {
		key32[2*i] = byte(0x80 + i)
		key32[2*i+1] = 0x4e
	}
	rawAttr := []wincred.CredentialAttribute{
		{Keyword: encodingAttributeKeyword, Value: []byte(encodingRaw)},
	}

	tests := []struct {
		name  string
		blob  []byte
		attrs []wincred.CredentialAttribute
		want  string
	}{
		{"raw attribute preserves printable-uint16 binary", key32, rawAttr, string(key32)},
		{"raw attribute preserves utf16-like bytes", utf16le("s3cret"), rawAttr, string(utf16le("s3cret"))},
		{"raw attribute with empty blob", nil, rawAttr, ""},
		{"raw attribute alongside other attribute", key32, []wincred.CredentialAttribute{
			{Keyword: "other_attr", Value: []byte("1")},
			{Keyword: encodingAttributeKeyword, Value: []byte(encodingRaw)},
		}, string(key32)},
		{"nil attributes fall back to utf16 decoding", utf16le("s3cret"), nil, "s3cret"},
		{"unrelated attribute falls back to utf16 decoding", utf16le("s3cret"), []wincred.CredentialAttribute{
			{Keyword: "other_attr", Value: []byte(encodingRaw)},
		}, "s3cret"},
		{"unknown encoding value falls back to utf16 decoding", utf16le("s3cret"), []wincred.CredentialAttribute{
			{Keyword: encodingAttributeKeyword, Value: []byte("other")},
		}, "s3cret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodeCredential(tt.blob, tt.attrs); got != tt.want {
				t.Errorf("decodeCredential(%x, %+v) = %x, want %x", tt.blob, tt.attrs, got, tt.want)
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

func TestSetGetBinarySecret(t *testing.T) {
	const (
		binService = "test-service-binary"
		binUser    = "test-user-binary"
	)
	t.Cleanup(func() { _ = Delete(binService, binUser) })

	// 32-byte key whose little-endian uint16 pairs are all printable BMP
	// runes (U+4E80..U+4E8F), so a UTF-16LE heuristic alone would misdecode it.
	key32 := make([]byte, 32)
	for i := 0; i < 16; i++ {
		key32[2*i] = byte(0x80 + i)
		key32[2*i+1] = 0x4e
	}

	cases := []struct {
		name   string
		secret string
	}{
		{"32-byte printable-uint16 key", string(key32)},
		{"embedded NULs resembling utf16 ascii", "A\x00B\x00"},
		{"empty", ""},
		{"max 2560-byte binary", string(bytes.Repeat([]byte{0x80, 0x4e}, 1280))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Set(binService, binUser, tc.secret); err != nil {
				t.Fatalf("Set failed: %v", err)
			}
			got, err := Get(binService, binUser)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			if got != tc.secret {
				t.Errorf("Get returned %d bytes, want %d bytes", len(got), len(tc.secret))
			}
		})
	}

	t.Run("external utf16 overwrite clears raw attribute", func(t *testing.T) {
		if err := Set(binService, binUser, string(key32)); err != nil {
			t.Fatalf("Set failed: %v", err)
		}
		cred := wincred.NewGenericCredential(provider.(windowsKeychain).credName(binService, binUser))
		cred.UserName = binUser
		cred.CredentialBlob = utf16le(password)
		if err := cred.Write(); err != nil {
			t.Fatalf("external Write failed: %v", err)
		}

		got, err := Get(binService, binUser)
		if err != nil {
			t.Fatalf("Get failed: %v", err)
		}
		if got != password {
			t.Errorf("Expected password %q after external UTF-16LE overwrite, got %q", password, got)
		}
	})
}
