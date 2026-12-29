// Package password hashes admin passwords with PBKDF2-HMAC-SHA256.
package password

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	iterations = 600000
	maxLength  = 256
	prefix     = "pbkdf2-sha256"
)

var enc = base64.RawStdEncoding

func Hash(password string) (string, error) {
	if len(password) < 12 || len(password) > maxLength {
		return "", errors.New("password must be 12..256 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%d$%s$%s", prefix, iterations, enc.EncodeToString(salt), enc.EncodeToString(sum)), nil
}

func parse(hash string) (n int, salt, sum []byte, ok bool) {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != prefix {
		return 0, nil, nil, false
	}
	n, err := strconv.Atoi(p[1])
	salt, err1 := enc.DecodeString(p[2])
	sum, err2 := enc.DecodeString(p[3])
	ok = err == nil && err1 == nil && err2 == nil && n >= iterations && n <= 10*iterations && len(salt) >= 16 && len(sum) == 32
	return n, salt, sum, ok
}

// Valid reports whether hash is well formed and strong enough to accept.
func Valid(hash string) bool { _, _, _, ok := parse(hash); return ok }

// Verify does the same work for a malformed or empty hash as for a wrong
// password, so response time does not reveal whether a user exists.
func Verify(hash, password string) bool {
	if len(password) > maxLength {
		return false
	}
	n, salt, sum, ok := parse(hash)
	if !ok {
		n, salt, sum = iterations, make([]byte, 16), make([]byte, 32)
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, n, 32)
	return err == nil && subtle.ConstantTimeCompare(got, sum) == 1 && ok
}
