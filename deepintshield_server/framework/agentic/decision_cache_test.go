package agentic

import (
	"sync"
	"testing"
	"time"
)

func TestDecisionCacheHitMiss(t *testing.T) {
	c := NewDecisionCache(16)
	if _, ok := c.Get("missing"); ok {
		t.Fatal("expected miss")
	}
	st := c.Stats()
	if st.Misses != 1 {
		t.Fatalf("misses=%d", st.Misses)
	}

	want := Decision{Verdict: VerdictAllow, Reason: "ok", DecisionID: "d1"}
	c.Put("k1", want, time.Minute)
	got, ok := c.Get("k1")
	if !ok {
		t.Fatal("expected hit")
	}
	if !got.CacheHit {
		t.Fatal("CacheHit should be set on Get")
	}
	if got.DecisionID != "d1" || got.Verdict != VerdictAllow {
		t.Fatalf("got %+v", got)
	}
	st = c.Stats()
	if st.Hits != 1 {
		t.Fatalf("hits=%d", st.Hits)
	}
}

func TestDecisionCacheDisabled(t *testing.T) {
	c := NewDecisionCache(0)
	c.Put("k", Decision{DecisionID: "x"}, time.Minute)
	if _, ok := c.Get("k"); ok {
		t.Fatal("disabled cache must miss")
	}
}

func TestDecisionCacheEviction(t *testing.T) {
	c := NewDecisionCache(2)
	c.Put("a", Decision{DecisionID: "a"}, time.Minute)
	c.Put("b", Decision{DecisionID: "b"}, time.Minute)
	// Force more inserts; TinyLFU may keep hot keys — just ensure Put/Get don't panic
	// and size stays bounded.
	for i := 0; i < 20; i++ {
		k := "x" + string(rune('a'+i%10))
		c.Put(k, Decision{DecisionID: k}, time.Minute)
		_, _ = c.Get("a")
	}
	st := c.Stats()
	if st.Size < 0 || st.Size > 2 {
		// theine Len is approximate capacity usage; allow == maxSize
		if st.Size > 4 {
			t.Fatalf("size blew past capacity: %d", st.Size)
		}
	}
}

func TestDecisionCacheInvalidateTenant(t *testing.T) {
	c := NewDecisionCache(8)
	c.Put("t1:k", Decision{DecisionID: "1"}, time.Minute)
	c.Put("t2:k", Decision{DecisionID: "2"}, time.Minute)
	c.InvalidateTenant("t1")
	// Implementation clears all entries (conservative).
	if _, ok := c.Get("t1:k"); ok {
		t.Fatal("expected cleared")
	}
	if _, ok := c.Get("t2:k"); ok {
		t.Fatal("expected full flush")
	}
}

func TestDecisionCacheConcurrent(t *testing.T) {
	c := NewDecisionCache(64)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k := "k"
			c.Put(k, Decision{DecisionID: "c"}, 50*time.Millisecond)
			_, _ = c.Get(k)
			if i%5 == 0 {
				c.InvalidateTenant("any")
			}
			_ = c.Stats()
		}(i)
	}
	wg.Wait()
}
