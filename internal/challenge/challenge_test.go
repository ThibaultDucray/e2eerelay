package challenge

import (
	"testing"
	"time"

	"relay/internal/dailykey"
)

func TestVerifyResponseMultipleKeys(t *testing.T) {
	k1 := []byte("current-key-0123456789")
	k2 := []byte("next-key-0123456789abc")
	other := []byte("unrelated-key-01234567")
	const date, nonce = "2026-12-02", "abc"
	respFor := func(mk []byte) []byte {
		t.Helper()
		dk, err := time2key(mk, date)
		if err != nil {
			t.Fatal(err)
		}
		return dailykey.ChallengeHMAC(dk, nonce, CurrentVersion, "ios", "1.0")
	}
	for name, tc := range map[string]struct {
		keys [][]byte
		resp []byte
		want bool
	}{
		"old key during window": {[][]byte{k1, k2}, respFor(k1), true},
		"new key during window": {[][]byte{k1, k2}, respFor(k2), true},
		"old key after window":  {[][]byte{k2}, respFor(k1), false},
		"wrong key":             {[][]byte{k1, k2}, respFor(other), false},
	} {
		if got := VerifyResponse(tc.keys, CurrentVersion, date, nonce, "ios", "1.0", tc.resp); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func time2key(mk []byte, date string) ([]byte, error) {
	d, err := timeParse(date)
	if err != nil {
		return nil, err
	}
	return dailykey.KeyBytes(mk, CurrentVersion, d)
}

func timeParse(d string) (time.Time, error) { return time.ParseInLocation("2006-01-02", d, time.UTC) }
