package policy

import (
	"errors"
	"slices"
	"testing"

	"github.com/guettli/labelgate/internal/config"
)

func resolver() *Resolver {
	return NewResolver(config.Policy{
		Label: "system",
		Groups: map[string][]string{
			"team-a": {"a"},
			"team-b": {"b", "a.b"},
		},
		AdminGroups: []string{"platform"},
	})
}

func TestResolve(t *testing.T) {
	r := resolver()
	tests := []struct {
		groups []string
		admin  bool
		values []string
		err    error
	}{
		{groups: []string{"team-a"}, values: []string{"a"}},
		{groups: []string{"team-b", "team-a", "unknown"}, values: []string{"a", "a.b", "b"}},
		{groups: []string{"team-a", "platform"}, admin: true},
		{groups: []string{"unknown"}, err: ErrNoAccess},
		{groups: nil, err: ErrNoAccess},
	}
	for _, tt := range tests {
		a, err := r.Resolve(tt.groups)
		if !errors.Is(err, tt.err) {
			t.Errorf("%v: err = %v, want %v", tt.groups, err, tt.err)
			continue
		}
		if a.Admin != tt.admin || !slices.Equal(a.Values, tt.values) {
			t.Errorf("%v: got %+v, want admin=%v values=%v", tt.groups, a, tt.admin, tt.values)
		}
	}
}

func TestMatcher(t *testing.T) {
	m, err := Access{Values: []string{"a"}}.Matcher("system")
	if err != nil || m.String() != `system="a"` {
		t.Fatalf("one value: %v, %v", m, err)
	}
	// Values are regex-quoted, so "a.b" does not match "axb".
	m, err = Access{Values: []string{"a.b", "c"}}.Matcher("system")
	if err != nil || m.String() != `system=~"a\\.b|c"` {
		t.Fatalf("two values: %v, %v", m, err)
	}
	if m.Matches("axb") || !m.Matches("a.b") || !m.Matches("c") || m.Matches("") {
		t.Error("regex matcher matches the wrong values")
	}
	if _, err := (Access{Admin: true}).Matcher("system"); err == nil {
		t.Error("admin: no error")
	}
	if _, err := (Access{}).Matcher("system"); !errors.Is(err, ErrNoAccess) {
		t.Errorf("no values: %v", err)
	}
}
