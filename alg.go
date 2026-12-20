package authkit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// SigningAlgorithm is the JWS algorithm Keycloak signs access tokens with (D21):
// EdDSA over Ed25519.
const SigningAlgorithm = "EdDSA"

// AllowedAlgorithms returns the only JWS algorithms a token may carry. A verifier
// passes this list to the JWT library (go-oidc: Config.SupportedSigningAlgs), so
// that the library itself refuses every other algorithm. Moving to ML-DSA later
// means changing this list and the realm, nothing else.
func AllowedAlgorithms() []string { return []string{SigningAlgorithm} }

// ErrAlgorithm means the token's header names an algorithm that is not allowed,
// including "none".
var ErrAlgorithm = errors.New("authkit: token signing algorithm not allowed")

// CheckAlgorithm reads the protected header of a compact JWS and rejects it unless
// its "alg" is in AllowedAlgorithms. It runs before any signature check, so a token
// signed with any other algorithm never reaches a key lookup. It does not verify
// the token: a passing token must still go through the Verifier.
func CheckAlgorithm(rawToken string) error {
	header, _, ok := strings.Cut(rawToken, ".")
	if !ok || header == "" {
		return ErrAlgorithm
	}
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ErrAlgorithm
	}
	alg, err := headerAlg(decoded)
	if err != nil {
		return ErrAlgorithm
	}
	if !slices.Contains(AllowedAlgorithms(), alg) {
		return ErrAlgorithm
	}
	return nil
}

// headerAlg returns the "alg" member of a JOSE header. Member names are matched
// exactly (encoding/json alone would also accept "Alg" or "ALG"), and a header
// with a repeated member name is refused, so this check and the JWT library can
// never read two different algorithms from one header.
func headerAlg(header []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(header))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", ErrAlgorithm
	}
	seen := map[string]bool{}
	alg, found := "", false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", ErrAlgorithm
		}
		name, ok := tok.(string)
		if !ok || seen[name] {
			return "", ErrAlgorithm
		}
		seen[name] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return "", ErrAlgorithm
		}
		if name == "alg" {
			if err := json.Unmarshal(value, &alg); err != nil {
				return "", ErrAlgorithm
			}
			found = true
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return "", ErrAlgorithm
	}
	// Nothing but whitespace may follow the object: not a second value, not a
	// stray byte that a lenient parser would ignore.
	if len(bytes.TrimSpace(header[dec.InputOffset():])) != 0 {
		return "", ErrAlgorithm
	}
	if !found {
		return "", ErrAlgorithm
	}
	return alg, nil
}
