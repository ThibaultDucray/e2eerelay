package dailykey

import (
	"testing"
	"time"
)

func TestKeyRingWindow(t *testing.T) {
	cur := []byte("current-key-0123456789")
	nxt := []byte("next-key-0123456789abc")
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	kr, err := NewKeyRing(cur, nxt, start, 28)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		at   time.Time
		want []string
	}{
		{start.Add(-time.Second), []string{string(cur)}},
		{start, []string{string(cur), string(nxt)}},
		{start.AddDate(0, 0, 28).Add(-time.Second), []string{string(cur), string(nxt)}},
		{start.AddDate(0, 0, 28), []string{string(nxt)}},
	}
	for _, c := range cases {
		got := kr.Keys(c.at)
		if len(got) != len(c.want) {
			t.Fatalf("at %v: got %d keys, want %d", c.at, len(got), len(c.want))
		}
		for i := range got {
			if string(got[i]) != c.want[i] {
				t.Errorf("at %v: key %d = %q, want %q", c.at, i, got[i], c.want[i])
			}
		}
	}
}

func TestKeyRingNoRotation(t *testing.T) {
	kr, err := NewKeyRing([]byte("current-key-0123456789"), nil, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Rotating() || len(kr.Keys(time.Now())) != 1 {
		t.Fatal("expected a single key and no rotation")
	}
}

func TestLoadKeyRingFromEnv(t *testing.T) {
	t.Setenv("MASTER_KEY", "current-key-0123456789")
	t.Setenv("MASTER_KEY_NEXT", "next-key-0123456789abc")
	if _, err := LoadKeyRingFromEnv(); err == nil {
		t.Fatal("expected error when MASTER_KEY_ROTATION_START is missing")
	}
	t.Setenv("MASTER_KEY_ROTATION_START", "2026-12-10")
	kr, err := LoadKeyRingFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	s, e := kr.Window()
	if !e.Equal(s.AddDate(0, 0, DefaultRotationDays)) {
		t.Fatalf("default window: got %v..%v", s, e)
	}
	t.Setenv("MASTER_KEY_ROTATION_DAYS", "7")
	kr, _ = LoadKeyRingFromEnv()
	s, e = kr.Window()
	if !e.Equal(s.AddDate(0, 0, 7)) {
		t.Fatalf("7-day window: got %v..%v", s, e)
	}
}
