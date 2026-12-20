package authkit

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer   = "https://auth.localhost/realms/apocm"
	testAudience = "apocm-api"
	testKeyID    = "k1"
)

// testRealm stands in for Keycloak: an Ed25519 signing key, and its key set
// served over HTTP like the realm's internal JWKS endpoint.
type testRealm struct {
	key     ed25519.PrivateKey
	jwksURL string
}

func newTestRealm(tb testing.TB) *testRealm {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": testKeyID,
		"x": base64.RawURLEncoding.EncodeToString(pub),
	}}})
	if err != nil {
		tb.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	tb.Cleanup(srv.Close)
	return &testRealm{key: priv, jwksURL: srv.URL}
}

func (r *testRealm) verifier() Verifier {
	return NewVerifier(context.Background(), Config{Issuer: testIssuer, Audience: testAudience, JWKSURL: r.jwksURL})
}

// validClaims returns the claims of a valid participant access token, shaped
// like Keycloak's: aud is a list and roles sit under realm_access.
func validClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": testIssuer, "aud": []string{"account", testAudience}, "sub": "user-1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"realm_access": map[string]any{"roles": []string{RoleParticipant}},
	}
}

func edHeader() map[string]any {
	return map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": testKeyID}
}

// mint returns a compact JWS of claims under header, signed with key.
func mint(tb testing.TB, header, claims map[string]any, key ed25519.PrivateKey) string {
	tb.Helper()
	input := encodePart(tb, header) + "." + encodePart(tb, claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func encodePart(tb testing.TB, v any) string {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestVerifierAcceptsValidToken(t *testing.T) {
	realm := newTestRealm(t)
	claims, err := realm.verifier().Verify(context.Background(), mint(t, edHeader(), validClaims(), realm.key))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || !slices.Equal(claims.Roles, []string{RoleParticipant}) {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestVerifierRefusesBadTokens(t *testing.T) {
	realm := newTestRealm(t)
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(name string, value any) map[string]any {
		c := validClaims()
		if value == nil {
			delete(c, name)
		} else {
			c[name] = value
		}
		return c
	}
	parts := strings.Split(mint(t, edHeader(), validClaims(), realm.key), ".")
	cases := map[string]string{
		"wrong issuer":   mint(t, edHeader(), with("iss", "https://evil.example/realms/apocm"), realm.key),
		"wrong audience": mint(t, edHeader(), with("aud", "other-api"), realm.key),
		"expired":        mint(t, edHeader(), with("exp", time.Now().Add(-time.Minute).Unix()), realm.key),
		"no expiry":      mint(t, edHeader(), with("exp", nil), realm.key),
		"no subject":     mint(t, edHeader(), with("sub", nil), realm.key),
		"other key":      mint(t, edHeader(), validClaims(), otherKey),
		"unknown kid":    mint(t, map[string]any{"alg": "EdDSA", "kid": "k2"}, validClaims(), otherKey),
		"edited claims":  parts[0] + "." + encodePart(t, with("sub", "user-2")) + "." + parts[2],
		"not a JWT":      "not-a-jwt",
		"empty":          "",
	}
	// Other algorithms, as crafted headers only: no RSA or ECDSA key exists.
	for _, alg := range []string{"RS256", "PS256", "ES256", "none"} {
		header := encodePart(t, map[string]any{"alg": alg, "kid": testKeyID})
		cases["alg "+alg] = header + "." + parts[1] + "." + parts[2]
	}
	// HS256 keyed with the public key: the classic algorithm confusion.
	hsInput := encodePart(t, map[string]any{"alg": "HS256", "kid": testKeyID}) + "." + parts[1]
	mac := hmac.New(sha256.New, realm.key.Public().(ed25519.PublicKey))
	mac.Write([]byte(hsInput))
	cases["HS256 keyed with the public key"] = hsInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	v := realm.verifier()
	for name, raw := range cases {
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want ErrUnauthenticated", name, err)
		}
	}
}

// TestLibraryRefusesOtherAlgorithms skips CheckAlgorithm and calls go-oidc
// directly: SupportedSigningAlgs alone must also refuse every other algorithm.
func TestLibraryRefusesOtherAlgorithms(t *testing.T) {
	realm := newTestRealm(t)
	parts := strings.Split(mint(t, edHeader(), validClaims(), realm.key), ".")
	library := realm.verifier().(*oidcVerifier).verifier
	for _, alg := range []string{"RS256", "HS256", "ES256", "none"} {
		raw := encodePart(t, map[string]any{"alg": alg, "kid": testKeyID}) + "." + parts[1] + "." + parts[2]
		if _, err := library.Verify(context.Background(), raw); err == nil {
			t.Errorf("go-oidc accepted alg %s", alg)
		}
	}
}

// TestRequireRoleWithVerifier runs the middleware with the real verifier.
func TestRequireRoleWithVerifier(t *testing.T) {
	realm := newTestRealm(t)
	raw := mint(t, edHeader(), validClaims(), realm.key)
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for role, want := range map[string]int{RoleParticipant: http.StatusOK, RoleEvaluator: http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		RequireRole(realm.verifier(), role)(ok).ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("role %s: status %d, want %d", role, rec.Code, want)
		}
	}
}

// FuzzVerify feeds arbitrary strings to the verifier. Only a token signed by
// the realm's key can pass, so whatever passes must carry its claims.
func FuzzVerify(f *testing.F) {
	realm := newTestRealm(f)
	v := realm.verifier()
	valid := mint(f, edHeader(), validClaims(), realm.key)
	f.Add(valid)
	f.Add(valid[:len(valid)-2])
	f.Add("e30.e30.")
	f.Fuzz(func(t *testing.T, raw string) {
		claims, err := v.Verify(context.Background(), raw)
		if err != nil {
			if !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if claims.Subject != "user-1" || !slices.Equal(claims.Roles, []string{RoleParticipant}) {
			t.Fatalf("accepted a token with other claims: %+v", claims)
		}
	})
}
