package hub

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// answer drains c's queue and replies via fn (nil = no reply).
func answer(h *Hub, c *Conn, fn func(reqID string) *Result) {
	go func() {
		for {
			select {
			case <-c.Done():
				return
			case b := <-c.Send():
				var f struct {
					ReqID string `json:"req_id"`
				}
				_ = json.Unmarshal(b, &f)
				if r := fn(f.ReqID); r != nil {
					h.Deliver(c, f.ReqID, *r)
				}
			}
		}
	}()
}

func TestRoundRobinAndRelease(t *testing.T) {
	h := New(Options{})
	a, _ := h.Attach("1")
	b, _ := h.Attach("2")
	h.Claim(a, []string{"S"})
	h.Claim(b, []string{"S"})
	answer(h, a, func(string) *Result { return &Result{OK: true, SHA1: "a"} })
	answer(h, b, func(string) *Result { return &Result{OK: true, SHA1: "b"} })
	var got []string
	for i := 0; i < 4; i++ {
		r, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r.SHA1)
	}
	if got[0] == got[1] || got[1] == got[2] || got[2] == got[3] {
		t.Fatalf("not alternating: %v", got)
	}
	h.Release(a, []string{"S"})
	for i := 0; i < 3; i++ {
		r, _ := h.Challenge(context.Background(), Challenge{ShareID: "S"}, time.Second)
		if r.SHA1 != "b" {
			t.Fatalf("released provider still used: %v", r)
		}
	}
	h.Release(b, []string{"S"})
	if _, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, time.Second); !errors.Is(err, ErrOffline) {
		t.Fatalf("err = %v", err)
	}
}

func TestDetachFailsPending(t *testing.T) {
	h := New(Options{})
	c, _ := h.Attach("1")
	h.Claim(c, []string{"S"})
	answer(h, c, func(string) *Result {
		go h.Detach(c)
		return nil
	})
	_, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, 5*time.Second)
	if !errors.Is(err, ErrProviderGone) {
		t.Fatalf("err = %v", err)
	}
	if h.Online("S") != 0 || h.ConnCount() != 0 || h.PendingCount() != 0 {
		t.Fatal("state not cleaned up")
	}
	h.Detach(c) // idempotent
}

func TestTimeoutAndCancel(t *testing.T) {
	h := New(Options{})
	c, _ := h.Attach("1")
	h.Claim(c, []string{"S"})
	answer(h, c, func(string) *Result { return nil })
	if _, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, 20*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if h.PendingCount() != 0 {
		t.Fatal("pending leaked")
	}
}

func TestDeliverRules(t *testing.T) {
	h := New(Options{})
	a, _ := h.Attach("1")
	b, _ := h.Attach("2")
	h.Claim(a, []string{"S"})
	ids := make(chan string, 1)
	answer(h, a, func(id string) *Result { ids <- id; return nil })
	done := make(chan Result, 1)
	go func() {
		r, _ := h.Challenge(context.Background(), Challenge{ShareID: "S"}, 5*time.Second)
		done <- r
	}()
	id := <-ids
	if h.Deliver(b, id, Result{OK: true, SHA1: "evil"}) {
		t.Fatal("result from non-target connection accepted")
	}
	if h.Deliver(a, "unknown", Result{OK: true}) {
		t.Fatal("unknown req_id accepted")
	}
	if !h.Deliver(a, id, Result{OK: true, SHA1: "good"}) {
		t.Fatal("target result rejected")
	}
	if h.Deliver(a, id, Result{OK: true, SHA1: "twice"}) {
		t.Fatal("duplicate result accepted")
	}
	if r := <-done; r.SHA1 != "good" {
		t.Fatalf("result = %v", r)
	}
}

func TestQueueFullIsBusy(t *testing.T) {
	h := New(Options{SendQueue: 1})
	c, _ := h.Attach("1")
	h.Claim(c, []string{"S"})
	if !h.Enqueue(c, []byte("x")) { // fill the queue; nobody drains it
		t.Fatal("enqueue failed")
	}
	if _, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, time.Second); !errors.Is(err, ErrProviderBusy) {
		t.Fatalf("err = %v", err)
	}
	if h.PendingCount() != 0 {
		t.Fatal("pending leaked")
	}
}

func TestDropSharesAndClose(t *testing.T) {
	h := New(Options{MaxSharesPerConn: 2})
	c, _ := h.Attach("1")
	acc, over := h.Claim(c, []string{"A", "B", "C"})
	if len(acc) != 2 || len(over) != 1 || over[0] != "C" {
		t.Fatalf("acc=%v over=%v", acc, over)
	}
	h.DropShares("A", "missing")
	if h.Online("A") != 0 || h.SharesOf(c) != 1 {
		t.Fatal("drop failed")
	}
	if acc, _ := h.Claim(c, []string{"C"}); len(acc) != 1 {
		t.Fatal("dropped share must free a slot")
	}
	h.Close()
	select {
	case <-c.Done():
	default:
		t.Fatal("Close must detach connections")
	}
	if _, err := h.Attach("2"); !errors.Is(err, ErrClosed) {
		t.Fatal("attach after close")
	}
	if acc, _ := h.Claim(c, []string{"X"}); acc != nil {
		t.Fatal("claim on detached connection")
	}
}

func TestConcurrentChallenges(t *testing.T) {
	h := New(Options{MaxPendingPerConn: 200}) // exercise races, not the cap
	var conns []*Conn
	for i := 0; i < 4; i++ {
		c, _ := h.Attach("ip")
		h.Claim(c, []string{"S"})
		answer(h, c, func(string) *Result { return &Result{OK: true, SHA1: "x"} })
		conns = append(conns, c)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i == 100 {
				h.Detach(conns[0])
			}
			_, err := h.Challenge(context.Background(), Challenge{ShareID: "S"}, 5*time.Second)
			if err != nil && !errors.Is(err, ErrProviderGone) {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if h.PendingCount() != 0 {
		t.Fatal("pending leaked")
	}
}

func waitPending(t *testing.T, h *Hub, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for h.PendingCount() != n {
		if time.Now().After(deadline) {
			t.Fatalf("pending = %d, want %d", h.PendingCount(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPendingCapPerConn(t *testing.T) {
	h := New(Options{MaxPendingPerConn: 2})
	a, _ := h.Attach("1")
	h.Claim(a, []string{"S"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 10)
	start := func() {
		go func() {
			_, err := h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute)
			errs <- err
		}()
	}
	// Nobody answers: frames stay queued, challenges stay in flight.
	start()
	start()
	waitPending(t, h, 2)
	if _, err := h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute); !errors.Is(err, ErrProviderBusy) {
		t.Fatalf("saturated sole provider: err = %v", err)
	}

	// A second provider takes the overflow even when round-robin points at
	// the saturated one.
	b, _ := h.Attach("2")
	h.Claim(b, []string{"S"})
	start()
	start()
	waitPending(t, h, 4)
	if len(a.Send()) != 2 || len(b.Send()) != 2 {
		t.Fatalf("queued frames a=%d b=%d, want 2/2", len(a.Send()), len(b.Send()))
	}
	if _, err := h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute); !errors.Is(err, ErrProviderBusy) {
		t.Fatalf("all providers saturated: err = %v", err)
	}
	if h.PendingCount() != 4 {
		t.Fatal("rejected challenge left pending state behind")
	}

	// Answering one of a's challenges frees a slot on a.
	var f struct {
		ReqID string `json:"req_id"`
	}
	_ = json.Unmarshal(<-a.Send(), &f)
	if !h.Deliver(a, f.ReqID, Result{OK: true}) {
		t.Fatal("deliver failed")
	}
	if err := <-errs; err != nil {
		t.Fatalf("answered challenge: %v", err)
	}
	start()
	waitPending(t, h, 4)
	if len(a.Send()) != 2 || len(b.Send()) != 2 {
		t.Fatalf("freed slot not reused: a=%d b=%d", len(a.Send()), len(b.Send()))
	}

	cancel()
	for i := 0; i < 4; i++ {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	}
	if h.PendingCount() != 0 {
		t.Fatal("pending leaked")
	}
}

func TestDefaultMaxPendingPerConn(t *testing.T) {
	h := New(Options{})
	c, _ := h.Attach("1")
	h.Claim(c, []string{"S"})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < DefaultMaxPendingPerConn; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute)
		}()
	}
	waitPending(t, h, DefaultMaxPendingPerConn)
	if _, err := h.Challenge(ctx, Challenge{ShareID: "S"}, time.Minute); !errors.Is(err, ErrProviderBusy) {
		t.Fatalf("challenge %d: err = %v", DefaultMaxPendingPerConn+1, err)
	}
	cancel()
	wg.Wait()
}
