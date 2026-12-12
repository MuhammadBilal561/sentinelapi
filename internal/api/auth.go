package api

import (
	"context"
	"net/http"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

type principalKey struct{}

// PrincipalFromContext returns the authenticated agent stored by RequireAgent.
// ok is false if the request was not authenticated. The identity can only come
// from here: it is never read from the request body, the query string or any
// header other than the credential that RequireAgent verified.
func PrincipalFromContext(ctx context.Context) (authn.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(authn.Principal)
	return p, ok && !p.IsZero()
}

// RequireAgent returns middleware that lets a request through only if it
// carries a valid agent credential in its Authorization header
// ("Authorization: Bearer <token>").
//
// It runs before anything else looks at the request: no body byte has been
// read, the Content-Type has not been checked and nothing has been parsed.
// Every failure, whatever the cause (no header, several headers, wrong scheme,
// malformed token, unknown key, wrong secret), produces the same response:
// 401 UNAUTHENTICATED with the standard error body and
// "WWW-Authenticate: Bearer". The response and the access log say nothing
// about why.
//
// On success the verified Principal is stored in the request context, and the
// Authorization header is removed from the request the next handler sees, so
// the credential cannot be logged or forwarded by accident.
//
// A nil Authenticator authenticates no one, so a handler built without one
// rejects every tool call instead of serving them unauthenticated.
func RequireAgent(a *authn.Authenticator) func(http.Handler) http.Handler {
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
			authed := r.Clone(context.WithValue(r.Context(), principalKey{}, principal))
			authed.Header.Del("Authorization")
			next.ServeHTTP(w, authed)
		})
	}
}

// writeUnauthenticated writes the one response used for every authentication
// failure.
func writeUnauthenticated(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeCode(w, r, CodeUnauthenticated)
}
