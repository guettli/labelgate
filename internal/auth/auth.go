// Package auth validates the OIDC token of a request and extracts the user's
// groups.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/time/rate"

	"github.com/guettli/labelgate/internal/config"
)

// Identity is an authenticated user.
type Identity struct {
	// Subject is the token's "sub" claim, unique per user at the issuer.
	Subject  string
	Username string
	Groups   []string
}

// Authenticator validates tokens.
type Authenticator struct {
	verifier      *oidc.IDTokenVerifier
	audiences     []string
	header        string
	groupsClaim   string
	usernameClaim string
}

// New fetches the issuer's discovery document. The signing keys are fetched
// on first use and again when a token names an unknown key ID.
func New(ctx context.Context, cfg config.Auth) (*Authenticator, error) {
	// go-oidc's own audience check is off (see below), so an empty
	// audience must never get this far.
	if len(cfg.Audience) == 0 || slices.Contains(cfg.Audience, "") {
		return nil, errors.New("auth: audience must be set and not empty")
	}
	// A timeout, so a hanging identity provider cannot block key refreshes
	// forever, and a rate limit, so forged tokens with unknown key IDs
	// cannot turn into a stream of requests to the identity provider.
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: limitedTransport{
			next:    http.DefaultTransport,
			limiter: rate.NewLimiter(rate.Every(IdPRequestInterval), IdPRequestBurst),
		},
	}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %s: %w", cfg.Issuer, err)
	}
	return &Authenticator{
		// go-oidc checks a single client ID; labelgate accepts any of
		// the configured audiences and checks them itself.
		verifier:      provider.Verifier(&oidc.Config{SkipClientIDCheck: true}),
		audiences:     cfg.Audience,
		header:        cfg.TokenHeader,
		groupsClaim:   cfg.GroupsClaim,
		usernameClaim: cfg.UsernameClaim,
	}, nil
}

// Requests to the identity provider (discovery and key refreshes) are
// limited to IdPRequestBurst at once and then one per IdPRequestInterval.
const (
	IdPRequestInterval = 10 * time.Second
	IdPRequestBurst    = 3
)

// errRateLimited is returned instead of contacting the identity provider.
var errRateLimited = errors.New("identity provider requests are rate-limited")

type limitedTransport struct {
	next    http.RoundTripper
	limiter *rate.Limiter
}

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.limiter.Allow() {
		return nil, errRateLimited
	}
	return t.next.RoundTrip(r)
}

// ErrNoToken is returned when the request carries no token.
var ErrNoToken = errors.New("no token")

// Authenticate validates the token of r: signature, issuer, audience and
// expiry.
func (a *Authenticator) Authenticate(ctx context.Context, r *http.Request) (Identity, error) {
	raw := r.Header.Get(a.header)
	if strings.EqualFold(a.header, "Authorization") {
		scheme, token, ok := strings.Cut(raw, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return Identity{}, ErrNoToken
		}
		raw = token
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Identity{}, ErrNoToken
	}
	tok, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, err
	}
	if !slices.ContainsFunc(tok.Audience, func(aud string) bool { return slices.Contains(a.audiences, aud) }) {
		return Identity{}, fmt.Errorf("audience %v is not one of %v", tok.Audience, a.audiences)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return Identity{}, err
	}
	groups, err := stringList(claims[a.groupsClaim])
	if err != nil {
		return Identity{}, fmt.Errorf("claim %q: %w", a.groupsClaim, err)
	}
	username, _ := claims[a.usernameClaim].(string)
	if username == "" {
		username = tok.Subject
	}
	return Identity{Subject: tok.Subject, Username: username, Groups: groups}, nil
}

// stringList reads a claim that is a list of strings. A missing claim is an
// empty list; any other type is an error rather than a guess.
func stringList(v any) ([]string, error) {
	switch v := v.(type) {
	case nil:
		return nil, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("list element %v is not a string", e)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected a list of strings, got %T", v)
	}
}

type identityKey struct{}

// WithIdentity stores id in ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// FromContext returns the identity stored by WithIdentity.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}
