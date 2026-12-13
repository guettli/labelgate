package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestUserLimiter(t *testing.T) {
	l := newUserLimiter(2, 1, prometheus.NewGauge(prometheus.GaugeOpts{Name: "w"}))
	ctx := context.Background()
	r1, w1, err1 := l.acquire(ctx, "alice")
	r2, w2, err2 := l.acquire(ctx, "alice")
	if err1 != nil || err2 != nil || w1 || w2 {
		t.Fatalf("first two: %v %v %v %v", err1, err2, w1, w2)
	}
	// Another user is not affected.
	rb, wb, errb := l.acquire(ctx, "bob")
	if errb != nil || wb {
		t.Fatalf("bob: %v %v", errb, wb)
	}
	rb()

	// The third request of alice waits until one finishes.
	got := make(chan bool)
	go func() {
		r3, waited, err := l.acquire(ctx, "alice")
		if err != nil {
			t.Error(err)
		}
		got <- waited
		r3()
	}()
	waitUntil(t, func() bool { return waiting(l, "alice") == 1 })

	// The fourth finds the waiting room full.
	if _, waited, err := l.acquire(ctx, "alice"); !errors.Is(err, errTooManyWaiting) || waited {
		t.Fatalf("fourth: %v %v", err, waited)
	}
	r1()
	if !<-got {
		t.Error("third did not report waiting")
	}
	r2()
	waitUntil(t, func() bool { return users(l) == 0 })
}

func TestUserLimiterCancelled(t *testing.T) {
	l := newUserLimiter(1, 5, prometheus.NewGauge(prometheus.GaugeOpts{Name: "w"}))
	release, _, err := l.acquire(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, waited, err := l.acquire(ctx, "alice"); !errors.Is(err, context.DeadlineExceeded) || !waited {
		t.Fatalf("got %v %v", err, waited)
	}
	if n := waiting(l, "alice"); n != 0 {
		t.Errorf("waiting %d", n)
	}
	release()
	if n := users(l); n != 0 {
		t.Errorf("%d users left", n)
	}
}

func TestUserLimiterDisabled(t *testing.T) {
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{Name: "w"})
	unlimited := newUserLimiter(-1, 0, gauge)
	for range 100 {
		if _, _, err := unlimited.acquire(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
	}
	noWaiting := newUserLimiter(1, -1, gauge)
	if _, _, err := noWaiting.acquire(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := noWaiting.acquire(context.Background(), "alice"); !errors.Is(err, errTooManyWaiting) {
		t.Fatalf("second: %v", err)
	}
}

func TestNilUserLimiter(t *testing.T) {
	var l *userLimiter
	release, waited, err := l.acquire(context.Background(), "x")
	if err != nil || waited {
		t.Fatal(err)
	}
	release()
}

func waiting(l *userLimiter, user string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.users[user]; s != nil {
		return s.waiting
	}
	return 0
}

func users(l *userLimiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.users)
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(time.Millisecond)
	}
}
