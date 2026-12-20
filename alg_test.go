package authkit

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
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
		// A repeated member could be read either way, so both orders are refused.
		"alg twice, EdDSA first": {token(`{"alg":"EdDSA","alg":"RS256"}`), ErrAlgorithm},
		"alg twice, EdDSA last":  {token(`{"alg":"RS256","alg":"EdDSA"}`), ErrAlgorithm},
		"trailing bytes":         {token(`{"alg":"EdDSA"}x`), ErrAlgorithm},
		"second object":          {token(`{"alg":"EdDSA"}{}`), ErrAlgorithm},
		"alg not a string":       {token(`{"alg":1}`), ErrAlgorithm},
		"alg null":               {token(`{"alg":null}`), ErrAlgorithm},
		"header is an array":     {token(`["alg","EdDSA"]`), ErrAlgorithm},
		// JSON escapes decode before the comparison, as in any JSON parser.
		"escaped EdDSA": {token(`{"alg":"Ed\u0044SA"}`), nil},
		// Names match exactly, as in go-jose: "ALG" is another member, not alg.
		"ALG beside alg": {token(`{"alg":"EdDSA","ALG":"RS256"}`), nil},
		"only ALG":       {token(`{"ALG":"EdDSA"}`), ErrAlgorithm},
	}
	for name, tc := range cases {
		if err := CheckAlgorithm(tc.raw); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// allAlgorithms lists every JWS algorithm go-jose knows, and "none", so that
// parsing a header with it never fails because of the algorithm alone.
var allAlgorithms = []jose.SignatureAlgorithm{
	jose.EdDSA, jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512, "none",
}

// FuzzCheckAlgorithm checks every accepted header two ways. Read with the
// standard library, it is one JSON object whose alg is EdDSA. Read by go-jose,
// the JOSE parser behind go-oidc, it either fails or also says EdDSA: the two
// can never see different algorithms in one header.
func FuzzCheckAlgorithm(f *testing.F) {
	f.Add(token(`{"alg":"EdDSA"}`))
	f.Add(token(`{"alg":"RS256"}`))
	f.Add(token(`{"alg":"none"}`))
	f.Add(token(`{"alg":"Ed\u0044SA","ALG":"RS256"}`))
	f.Fuzz(func(t *testing.T, raw string) {
		err := CheckAlgorithm(raw)
		if err != nil {
			if !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		header, _, _ := strings.Cut(raw, ".")
		decoded, err := base64.RawURLEncoding.DecodeString(header)
		if err != nil {
			t.Fatalf("accepted a header that is not base64url: %q", raw)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(decoded, &members); err != nil {
			t.Fatalf("accepted a header that is not one JSON object: %s", decoded)
		}
		var alg string
		if err := json.Unmarshal(members["alg"], &alg); err != nil || alg != SigningAlgorithm {
			t.Fatalf("accepted a header whose alg is not %s: %s", SigningAlgorithm, decoded)
		}
		jws, err := jose.ParseSignedCompact(header+".e30.c2ln", allAlgorithms)
		if err == nil && jws.Signatures[0].Header.Algorithm != SigningAlgorithm {
			t.Fatalf("go-jose reads alg %q from a header accepted as %s: %s", jws.Signatures[0].Header.Algorithm, SigningAlgorithm, decoded)
		}
	})
}
