[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# authkit

Keycloak OIDC token checks and role middleware for the anon-fb services.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Layout

| File | Contents |
| --- | --- |
| `verifier.go` | `Verifier` interface, its config (expected issuer, audience, internal JWKS URL) and `NewVerifier`, backed by go-oidc |
| `alg.go` | `SigningAlgorithm` (EdDSA), `AllowedAlgorithms`, `CheckAlgorithm` |
| `middleware.go` | `RequireRole`: bearer token, algorithm check, verification, role check, claims in the context |
| `roles.go` | Realm roles `participant` and `evaluator` |

## Token signatures (D21)

Keycloak signs tokens with EdDSA over Ed25519, and authkit accepts nothing else:

- `RequireRole` calls `CheckAlgorithm` first. A token whose header names any other
  algorithm, `none` included, gets 401 before any key lookup.
- `NewVerifier` (github.com/coreos/go-oidc/v3) runs `CheckAlgorithm` again and sets
  `SupportedSigningAlgs` to `AllowedAlgorithms()`, so go-oidc refuses every other
  algorithm on its own too. It then checks iss, aud and exp, and reads the subject
  and the realm roles. Every failure is `ErrUnauthenticated`, without the reason.
- `CheckAlgorithm` matches header member names exactly and refuses repeated ones, as
  go-jose (the JOSE parser behind go-oidc) does, so the two never read different
  algorithms from one header. A fuzz test compares them.
- Moving to ML-DSA later means changing `AllowedAlgorithms` and the realm only.

The services fetch keys from Keycloak over the internal network
(`http://keycloak:8080/...`) but expect the public issuer
(`https://auth.localhost/realms/apocm`) in each token.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
