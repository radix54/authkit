package authkit

import (
	"context"
	"errors"
	"slices"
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

// Verifier checks a raw bearer token: signature, iss, aud and exp.
type Verifier interface {
	Verify(ctx context.Context, rawToken string) (*Claims, error)
}

// ErrUnauthenticated means the token is missing or invalid.
var ErrUnauthenticated = errors.New("authkit: unauthenticated")
