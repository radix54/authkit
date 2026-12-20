package authkit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeVerifier map[string]*Claims

func (f fakeVerifier) Verify(_ context.Context, raw string) (*Claims, error) {
	if c, ok := f[raw]; ok {
		return c, nil
	}
	return nil, ErrUnauthenticated
}

func TestRequireRole(t *testing.T) {
	participant := token(`{"alg":"EdDSA","kid":"p"}`)
	evaluator := token(`{"alg":"EdDSA","kid":"e"}`)
	otherAlg := token(`{"alg":"RS256","kid":"e"}`)
	v := fakeVerifier{
		participant: {Subject: "alice", Roles: []string{RoleParticipant}},
		evaluator:   {Subject: "eve", Roles: []string{RoleEvaluator}},
		otherAlg:    {Subject: "eve", Roles: []string{RoleEvaluator}},
	}
	h := RequireRole(v, RoleEvaluator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := FromContext(r.Context())
		_, _ = w.Write([]byte(c.Subject))
	}))
	for _, tc := range []struct {
		header string
		want   int
	}{
		{"", http.StatusUnauthorized},
		{"Bearer nope", http.StatusUnauthorized},
		{"Bearer " + participant, http.StatusForbidden},
		{"Bearer " + evaluator, http.StatusOK},
		// Refused by the algorithm check even though the verifier would accept it.
		{"Bearer " + otherAlg, http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%q: status %d, want %d", tc.header, rec.Code, tc.want)
		}
	}
}
