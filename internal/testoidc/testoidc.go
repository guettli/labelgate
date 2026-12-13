// Package testoidc is a minimal OIDC issuer for tests: a discovery document,
// a JWKS endpoint and RS256-signed tokens. Token validation in labelgate runs
// unchanged against it. It also runs the authorization code flow, so a real
// Grafana can log a user in: whoever comes to the authorization endpoint is
// logged in as the user set with LoginAs.
package testoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Audience is the audience tokens are issued for by default, and the
// audience of access tokens from the authorization code flow.
const Audience = "grafana"

// ClientID is the OAuth client that logs users in with the authorization
// code flow (Grafana). Its ID tokens have this audience, so labelgate,
// which expects Audience, accepts only the access token.
const ClientID = "grafana-ui"

// Issuer is a running test issuer.
type Issuer struct {
	URL    string
	signer jose.Signer
	// KeyFetches counts requests for the signing keys.
	KeyFetches atomic.Int64

	mu    sync.Mutex
	login map[string]any            // claims of the next user to log in
	codes map[string]map[string]any // authorization code -> claims
}

// LoginAs makes the authorization endpoint log in user with groups.
func (i *Issuer) LoginAs(user string, groups ...string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.login = map[string]any{
		"sub": "sub-" + user, "preferred_username": user, "name": user,
		"email": user + "@example.com", "email_verified": true, "groups": groups,
	}
}

// New starts an issuer that is closed when the test ends.
func New(t testing.TB) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{signer: signer, codes: map[string]map[string]any{}}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	iss.URL = srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                iss.URL,
			"jwks_uri":                              iss.URL + "/keys",
			"authorization_endpoint":                iss.URL + "/auth",
			"token_endpoint":                        iss.URL + "/token",
			"userinfo_endpoint":                     iss.URL + "/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		iss.KeyFetches.Add(1)
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/auth", iss.authorize)
	mux.HandleFunc("/token", iss.token)
	mux.HandleFunc("/userinfo", iss.userinfo)
	return iss
}

// authorize logs in the LoginAs user and redirects back with a code.
func (i *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	i.mu.Lock()
	claims := i.login
	i.mu.Unlock()
	if err != nil || claims == nil {
		http.Error(w, "no redirect_uri or no LoginAs user", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	i.mu.Lock()
	i.codes[code] = claims
	i.mu.Unlock()
	back := redirect.Query()
	back.Set("code", code)
	back.Set("state", q.Get("state"))
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// token exchanges a code for an access token and an ID token, both JWTs
// for Audience with the user's claims. Client credentials and PKCE are not
// checked.
func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	i.mu.Lock()
	claims, ok := i.codes[r.PostForm.Get("code")]
	delete(i.codes, r.PostForm.Get("code"))
	i.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_grant"})
		return
	}
	access, err := i.sign(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idClaims := maps.Clone(claims)
	idClaims["aud"] = ClientID
	id, err := i.sign(idClaims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"access_token": access, "id_token": id, "token_type": "Bearer", "expires_in": 3600,
	})
}

// userinfo returns the claims of the user the bearer token was issued to.
func (i *Issuer) userinfo(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var claims map[string]any
	// The token was issued here; the test does not need to verify it.
	if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	writeJSON(w, claims)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Token returns a signed token for user with groups, valid for an hour.
func (i *Issuer) Token(t testing.TB, user string, groups ...string) string {
	t.Helper()
	return i.TokenWith(t, map[string]any{"preferred_username": user, "groups": groups})
}

// TokenWith returns a signed token with the standard claims (issuer,
// audience, subject, expiry) plus claims, which may override them.
func (i *Issuer) TokenWith(t testing.TB, claims map[string]any) string {
	t.Helper()
	raw, err := i.sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (i *Issuer) sign(claims map[string]any) (string, error) {
	now := time.Now()
	all := map[string]any{
		"iss": i.URL,
		"aud": Audience,
		"sub": "subject-1",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		all[k] = v
	}
	return jwt.Signed(i.signer).Claims(all).Serialize()
}
