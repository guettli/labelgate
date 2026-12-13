// Package policy decides which label values a user may read.
package policy

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/guettli/labelgate/internal/config"
)

// ErrNoAccess is returned for a user none of whose groups is configured.
var ErrNoAccess = errors.New("none of the user's groups has access")

// Access is what one user may read.
type Access struct {
	// Admin users read everything, without any label restriction.
	Admin bool
	// Values are the allowed values of the policy label, sorted and
	// without duplicates. Empty for admins.
	Values []string
}

// Resolver maps groups to Access.
type Resolver struct {
	groups map[string][]string
	admins map[string]bool
}

// NewResolver builds a Resolver from the configured policy.
func NewResolver(p config.Policy) *Resolver {
	r := &Resolver{groups: map[string][]string{}, admins: map[string]bool{}}
	for g, v := range p.Groups {
		r.groups[g] = slices.Clone(v)
	}
	for _, g := range p.AdminGroups {
		r.admins[g] = true
	}
	return r
}

// Resolve returns the access of a user who is a member of groups. The
// values of all groups are combined with OR, which is exact because all
// groups restrict the same label.
func (r *Resolver) Resolve(groups []string) (Access, error) {
	var values []string
	found := false
	for _, g := range groups {
		if r.admins[g] {
			return Access{Admin: true}, nil
		}
		if v, ok := r.groups[g]; ok {
			found = true
			values = append(values, v...)
		}
	}
	if !found {
		return Access{}, ErrNoAccess
	}
	slices.Sort(values)
	return Access{Values: slices.Compact(values)}, nil
}

// Matcher returns the label matcher for a restricted user: label="v" for
// one value, label=~"v1|v2" with the values regex-quoted for several.
func (a Access) Matcher(label string) (*labels.Matcher, error) {
	if a.Admin {
		return nil, errors.New("admins have no matcher")
	}
	if len(a.Values) == 0 {
		return nil, ErrNoAccess
	}
	if len(a.Values) == 1 {
		return labels.NewMatcher(labels.MatchEqual, label, a.Values[0])
	}
	quoted := make([]string, len(a.Values))
	for i, v := range a.Values {
		quoted[i] = regexp.QuoteMeta(v)
	}
	return labels.NewMatcher(labels.MatchRegexp, label, strings.Join(quoted, "|"))
}
