package captcha

import (
	"testing"
	"time"
)

func TestStoreReapWithFakeClock(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	st := newStore[int64](time.Minute)
	st.put("fresh", 1, now)
	st.put("stale", 2, now.Add(-2*time.Minute))

	st.reap(now)
	if st.len() != 1 {
		t.Fatalf("after reap: %d entries, want 1", st.len())
	}
	if _, ok := st.take("stale", now); ok {
		t.Fatal("stale entry survived the reap")
	}
	if v, ok := st.take("fresh", now); !ok || v != 1 {
		t.Fatal("fresh entry must survive the reap")
	}

	// take() itself still rejects expired entries even without a reap
	st.put("late", 3, now)
	if _, ok := st.take("late", now.Add(2*time.Minute)); ok {
		t.Fatal("expired entry must not be takeable")
	}
}
