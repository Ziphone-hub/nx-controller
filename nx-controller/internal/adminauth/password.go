package adminauth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

const (
	passwordScheme = "pbkdf2-sha256"
	iterations     = 600_000
	saltSize       = 16
)

var encoding = base64.RawURLEncoding.Strict()

func validPasswordLength(password string) bool {
	return len(password) >= 12 && len(password) <= 256
}

// HashPassword preserves the exact password bytes and returns a salted credential.
func HashPassword(password string) (string, error) {
	if !validPasswordLength(password) {
		return "", errors.New("password must be 12 to 256 bytes")
	}
	var salt [saltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", ErrUnavailable
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt[:], iterations, sha256.Size)
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(derived)
	return strings.Join([]string{
		passwordScheme, strconv.Itoa(iterations), encoding.EncodeToString(salt[:]), encoding.EncodeToString(derived),
	}, "$"), nil
}

func passwordMatches(credential, password string) (bool, error) {
	parts := strings.Split(credential, "$")
	if len(parts) != 4 || parts[0] != passwordScheme || parts[1] != strconv.Itoa(iterations) ||
		len(parts[2]) != encoding.EncodedLen(saltSize) || len(parts[3]) != encoding.EncodedLen(sha256.Size) {
		return false, ErrUnavailable
	}
	salt, err := encoding.DecodeString(parts[2])
	if err != nil || len(salt) != saltSize {
		return false, ErrUnavailable
	}
	expected, err := encoding.DecodeString(parts[3])
	if err != nil || len(expected) != sha256.Size {
		return false, ErrUnavailable
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return false, ErrUnavailable
	}
	defer clear(derived)
	return subtle.ConstantTimeCompare(expected, derived) == 1, nil
}
