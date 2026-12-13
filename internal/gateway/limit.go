package gateway

import (
	"context"
	"errors"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// errTooManyWaiting is returned when a user already has the maximum number
// of requests waiting.
var errTooManyWaiting = errors.New("too many requests waiting")

// userLimiter limits the requests each user has in flight. All users share
// one tenant in the backends and therefore its limits, so without this one
// user's dashboard could use up the tenant's query capacity for everyone.
// Requests above the limit wait (a dashboard's panels are answered one
// after another instead of failing); requests above maxWaiting are refused.
// A negative maxInFlight means no limit, a negative maxWaiting no waiting.
type userLimiter struct {
	maxInFlight int
	maxWaiting  int
	// waitingGauge counts the waiting requests of all users.
	waitingGauge prometheus.Gauge

	mu    sync.Mutex
	users map[string]*userSlots
}

type userSlots struct {
	sem     chan struct{}
	waiting int
	refs    int
}

func newUserLimiter(maxInFlight, maxWaiting int, waitingGauge prometheus.Gauge) *userLimiter {
	return &userLimiter{maxInFlight: maxInFlight, maxWaiting: maxWaiting, waitingGauge: waitingGauge, users: map[string]*userSlots{}}
}

// acquire waits for a slot of user. It reports whether the request had to
// wait. The returned release must be called once the request is done.
func (l *userLimiter) acquire(ctx context.Context, user string) (release func(), waited bool, err error) {
	if l == nil || l.maxInFlight < 0 {
		return func() {}, false, nil
	}
	l.mu.Lock()
	s := l.users[user]
	if s == nil {
		s = &userSlots{sem: make(chan struct{}, l.maxInFlight)}
		l.users[user] = s
	}
	s.refs++
	l.mu.Unlock()

	done := func() {
		l.mu.Lock()
		s.refs--
		if s.refs == 0 {
			delete(l.users, user)
		}
		l.mu.Unlock()
	}

	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem; done() }, false, nil
	default:
	}

	l.mu.Lock()
	if s.waiting >= max(l.maxWaiting, 0) {
		l.mu.Unlock()
		done()
		return nil, false, errTooManyWaiting
	}
	s.waiting++
	l.mu.Unlock()
	l.waitingGauge.Inc()
	stopWaiting := func() {
		l.waitingGauge.Dec()
		l.mu.Lock()
		s.waiting--
		l.mu.Unlock()
	}

	select {
	case s.sem <- struct{}{}:
		stopWaiting()
		return func() { <-s.sem; done() }, true, nil
	case <-ctx.Done():
		stopWaiting()
		done()
		return nil, true, ctx.Err()
	}
}
