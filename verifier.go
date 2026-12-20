package authkit

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Claims are the token fields the services use.
type Claims struct {
	Subject string
	Roles   []string
}

// HasRole reports whether the token carries role.
func (c *Claims) HasRole(role string) bool { return slices.Contains(c.Roles, role) }

// Config tells a verifier what to accept.
type Config struct {
	Issuer   string // expected iss, the public Keycloak URL
	Audience string // expected aud, "apocm-api"
	JWKSURL  string // where to fetch signing keys, over the internal network
}

// Verifier checks a raw bearer token: signature, iss, aud and exp. An
// implementation must accept only AllowedAlgorithms (go-oidc:
// Config.SupportedSigningAlgs = AllowedAlgorithms()); go-oidc otherwise falls back
// to its own default list.
type Verifier interface {
	Verify(ctx context.Context, rawToken string) (*Claims, error)
}

// ErrUnauthenticated means the token is missing or invalid.
var ErrUnauthenticated = errors.New("authkit: unauthenticated")

// keyFetchTimeout bounds each request for the key set, so a slow Keycloak
// cannot hold a request open for long.
const keyFetchTimeout = 10 * time.Second

// NewVerifier returns the Verifier the services use (SR6, D21). It checks the
// token's signature against the key set at cfg.JWKSURL, with EdDSA as the only
// algorithm, then iss, aud and exp. It makes no network call itself: keys are
// fetched when the first token arrives, and again whenever a token names a key
// id not seen before. ctx carries no deadline for those fetches; go-oidc only
// reads values from it.
func NewVerifier(ctx context.Context, cfg Config) Verifier {
	client := &http.Client{Timeout: keyFetchTimeout}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, client), cfg.JWKSURL)
	return &oidcVerifier{verifier: oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{
		ClientID:             cfg.Audience,
		SupportedSigningAlgs: AllowedAlgorithms(),
	})}
}

// oidcVerifier is the go-oidc implementation of Verifier.
type oidcVerifier struct {
	verifier *oidc.IDTokenVerifier
}

// Verify implements Verifier. It refuses any algorithm but EdDSA before
// parsing (CheckAlgorithm), lets go-oidc check the signature, iss, aud and exp,
// and requires a subject. Roles come from the realm_access claim. Every failure
// is ErrUnauthenticated without the reason, so no token detail can reach a log.
func (v *oidcVerifier) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	if CheckAlgorithm(rawToken) != nil {
		return nil, ErrUnauthenticated
	}
	token, err := v.verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	var extra struct {
		RealmAccess struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
	}
	if err := token.Claims(&extra); err != nil || token.Subject == "" {
		return nil, ErrUnauthenticated
	}
	return &Claims{Subject: token.Subject, Roles: extra.RealmAccess.Roles}, nil
}
