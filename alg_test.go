package authkit

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// token returns a compact JWS-shaped string with the given header JSON. Only the
// header matters to CheckAlgorithm.
func token(headerJSON string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + ".e30.c2ln"
}

func TestCheckAlgorithm(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want error
	}{
		"EdDSA":        {token(`{"alg":"EdDSA","typ":"JWT"}`), nil},
		"RS256":        {token(`{"alg":"RS256","typ":"JWT"}`), ErrAlgorithm},
		"PS256":        {token(`{"alg":"PS256","typ":"JWT"}`), ErrAlgorithm},
		"ES256":        {token(`{"alg":"ES256","typ":"JWT"}`), ErrAlgorithm},
		"HS256":        {token(`{"alg":"HS256","typ":"JWT"}`), ErrAlgorithm},
		"none":         {token(`{"alg":"none"}`), ErrAlgorithm},
		"missing alg":  {token(`{"typ":"JWT"}`), ErrAlgorithm},
		"wrong case":   {token(`{"alg":"eddsa"}`), ErrAlgorithm},
		"not base64":   {"%%%.e30.c2ln", ErrAlgorithm},
		"not JSON":     {base64.RawURLEncoding.EncodeToString([]byte("EdDSA")) + ".e30.c2ln", ErrAlgorithm},
		"no dots":      {"abc", ErrAlgorithm},
		"empty":        {"", ErrAlgorithm},
		"empty header": {".e30.c2ln", ErrAlgorithm},
	}
	for name, tc := range cases {
		if err := CheckAlgorithm(tc.raw); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func FuzzCheckAlgorithm(f *testing.F) {
	f.Add(token(`{"alg":"EdDSA"}`))
	f.Add(token(`{"alg":"RS256"}`))
	f.Add(token(`{"alg":"none"}`))
	f.Fuzz(func(t *testing.T, raw string) {
		if CheckAlgorithm(raw) != nil {
			return
		}
		// Whatever is accepted must decode, independently, to alg = EdDSA.
		header, _, _ := strings.Cut(raw, ".")
		decoded, err := base64.RawURLEncoding.DecodeString(header)
		if err != nil {
			t.Fatalf("accepted a header that is not base64url: %q", raw)
		}
		var h map[string]json.RawMessage
		if json.Unmarshal(decoded, &h) != nil || string(h["alg"]) != `"`+SigningAlgorithm+`"` {
			t.Fatalf("accepted a header whose alg is not %s: %s", SigningAlgorithm, decoded)
		}
		for name := range h {
			if name != "alg" && strings.EqualFold(name, "alg") {
				t.Fatalf("accepted a header with a look-alike alg member: %s", decoded)
			}
		}
	})
}
