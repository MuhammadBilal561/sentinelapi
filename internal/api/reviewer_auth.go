package api

import (
	"context"
	"net/http"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

type reviewerPrincipalKey struct{}

// ReviewerFromContext returns the authenticated reviewer stored by
// RequireReviewer.
func ReviewerFromContext(ctx context.Context) (reviewers.Principal, bool) {
	p, ok := ctx.Value(reviewerPrincipalKey{}).(reviewers.Principal)
	return p, ok && !p.IsZero()
}

// RequireReviewer authenticates the separate reviewer bearer-token namespace.
// An agent token is never accepted here. Authentication runs before any
// protected request body is read.
func RequireReviewer(a *reviewers.Authenticator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := authn.BearerToken(r.Header.Values("Authorization"))
			if !ok {
				writeUnauthenticated(w, r)
				return
			}
			principal, err := a.Authenticate(token)
			if err != nil || principal.IsZero() {
				writeUnauthenticated(w, r)
				return
			}
			authed := r.Clone(context.WithValue(r.Context(), reviewerPrincipalKey{}, principal))
			authed.Header.Del("Authorization")
			next.ServeHTTP(w, authed)
		})
	}
}
