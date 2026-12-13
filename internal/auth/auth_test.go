package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/testoidc"
)

func newAuth(t *testing.T, iss *testoidc.Issuer, header string) *Authenticator {
	t.Helper()
	a, err := New(context.Background(), config.Auth{
		Issuer: iss.URL, Audience: config.StringList{testoidc.Audience}, TokenHeader: header,
		GroupsClaim: "groups", UsernameClaim: "preferred_username",
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func request(header, value string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	if header != "" {
		r.Header.Set(header, value)
	}
	return r
}

func TestAuthenticate(t *testing.T) {
	iss := testoidc.New(t)
	a := newAuth(t, iss, "Authorization")

	id, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+iss.Token(t, "alice", "team-a", "team-b")))
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "alice" || !slices.Equal(id.Groups, []string{"team-a", "team-b"}) {
		t.Fatalf("identity = %+v", id)
	}

	// Without a username claim, the subject is used.
	id, err = a.Authenticate(context.Background(), request("Authorization", "bearer "+iss.TokenWith(t, nil)))
	if err != nil || id.Username != "subject-1" || id.Subject != "subject-1" || id.Groups != nil {
		t.Fatalf("no claims: %+v, %v", id, err)
	}
}

func TestAuthenticateRejects(t *testing.T) {
	iss := testoidc.New(t)
	other := testoidc.New(t)
	a := newAuth(t, iss, "Authorization")
	tests := map[string]*http.Request{
		"no header":      request("", ""),
		"basic auth":     request("Authorization", "Basic dXNlcjpwYXNz"),
		"empty bearer":   request("Authorization", "Bearer  "),
		"garbage":        request("Authorization", "Bearer not-a-jwt"),
		"other issuer":   request("Authorization", "Bearer "+other.Token(t, "eve", "team-a")),
		"wrong audience": request("Authorization", "Bearer "+iss.TokenWith(t, map[string]any{"aud": "other"})),
		"expired":        request("Authorization", "Bearer "+iss.TokenWith(t, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})),
		"groups string":  request("Authorization", "Bearer "+iss.TokenWith(t, map[string]any{"groups": "team-a"})),
		"groups numbers": request("Authorization", "Bearer "+iss.TokenWith(t, map[string]any{"groups": []int{1}})),
	}
	for name, r := range tests {
		if id, err := a.Authenticate(context.Background(), r); err == nil {
			t.Errorf("%s: accepted as %+v", name, id)
		}
	}
	if _, err := a.Authenticate(context.Background(), request("", "")); !errors.Is(err, ErrNoToken) {
		t.Errorf("no header: %v", err)
	}
}

func TestAuthenticateCustomHeader(t *testing.T) {
	iss := testoidc.New(t)
	a := newAuth(t, iss, "X-ID-Token")
	tok := iss.Token(t, "bob", "team-b")
	if _, err := a.Authenticate(context.Background(), request("X-ID-Token", tok)); err != nil {
		t.Fatal(err)
	}
	// The Authorization header is not looked at.
	if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+tok)); !errors.Is(err, ErrNoToken) {
		t.Fatalf("authorization header: %v", err)
	}
}

func TestNewFailsForUnreachableIssuer(t *testing.T) {
	_, err := New(context.Background(), config.Auth{Issuer: "http://127.0.0.1:1", Audience: config.StringList{"x"}})
	if err == nil || !strings.Contains(err.Error(), "oidc discovery") {
		t.Fatalf("err = %v", err)
	}
}

func TestIdentityContext(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("empty context has an identity")
	}
	ctx := WithIdentity(context.Background(), Identity{Username: "u"})
	if id, ok := FromContext(ctx); !ok || id.Username != "u" {
		t.Fatalf("got %+v %v", id, ok)
	}
}

func TestForgedTokensDoNotFloodTheIssuer(t *testing.T) {
	iss := testoidc.New(t)
	forger := testoidc.New(t) // same key ID "k1", different key
	a := newAuth(t, iss, "Authorization")
	if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+iss.Token(t, "alice", "team-a"))); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		tok := forger.TokenWith(t, map[string]any{"iss": iss.URL})
		if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+tok)); err == nil {
			t.Fatal("forged token accepted")
		}
	}
	// Discovery used one request of the burst; the rest allows at most
	// IdPRequestBurst-1 key fetches without waiting.
	if n := iss.KeyFetches.Load(); n > IdPRequestBurst {
		t.Fatalf("%d key fetches for 51 tokens", n)
	}
	// Valid tokens still work with the cached keys.
	if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+iss.Token(t, "alice", "team-a"))); err != nil {
		t.Fatal(err)
	}
}

func TestSeveralAudiences(t *testing.T) {
	iss := testoidc.New(t)
	a, err := New(context.Background(), config.Auth{
		Issuer: iss.URL, Audience: config.StringList{"grafana", "account"},
		TokenHeader: "Authorization", GroupsClaim: "groups",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, aud := range []any{"account", []string{"other", "grafana"}} {
		tok := iss.TokenWith(t, map[string]any{"aud": aud})
		if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+tok)); err != nil {
			t.Errorf("aud %v: %v", aud, err)
		}
	}
	for _, aud := range []any{"other", []string{"x", "y"}, []string{}, "", nil} {
		tok := iss.TokenWith(t, map[string]any{"aud": aud})
		if _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+tok)); err == nil {
			t.Errorf("aud %v accepted", aud)
		}
	}
}

func TestNewRefusesEmptyAudience(t *testing.T) {
	iss := testoidc.New(t)
	for _, aud := range []config.StringList{nil, {""}, {"grafana", ""}} {
		if _, err := New(context.Background(), config.Auth{Issuer: iss.URL, Audience: aud}); err == nil {
			t.Errorf("audience %q accepted", aud)
		}
	}
}
