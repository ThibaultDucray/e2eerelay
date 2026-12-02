// Copyright (c) 2026 Thibault Ducray
// SPDX-License-Identifier: MIT
// Use of this source code is governed by the MIT license found in the LICENSE file.

package dailykey

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultRotationDays is the overlap window used when MASTER_KEY_ROTATION_DAYS is unset.
const DefaultRotationDays = 28

// KeyRing holds the master key(s) accepted for the registration challenge.
//
// Rotation timeline (when a next key is configured):
//
//	now <  start             → current key only
//	start <= now < end       → current key AND next key (overlap window)
//	now >= end               → next key only
//
// After the window has ended, promote the next key to MASTER_KEY* and unset
// MASTER_KEY_NEXT*. Clients never see which key is in use: the challenge API
// is unchanged.
type KeyRing struct {
	current []byte
	next    []byte    // nil when no rotation is configured
	start   time.Time // start of the overlap window (UTC)
	end     time.Time // end of the overlap window (UTC, exclusive)
}

// NewKeyRing builds a KeyRing. next may be nil (no rotation).
func NewKeyRing(current, next []byte, start time.Time, windowDays int) (*KeyRing, error) {
	if len(current) == 0 {
		return nil, errors.New("current master key is empty")
	}
	kr := &KeyRing{current: current}
	if next == nil {
		return kr, nil
	}
	if bytes.Equal(current, next) {
		return nil, errors.New("next master key is identical to the current key")
	}
	if windowDays < 0 {
		return nil, errors.New("rotation window must not be negative")
	}
	kr.next = next
	kr.start = start.UTC()
	kr.end = kr.start.AddDate(0, 0, windowDays)
	return kr, nil
}

// Keys returns the master keys accepted at time now, in the order they should
// be tried.
func (kr *KeyRing) Keys(now time.Time) [][]byte {
	if kr.next == nil || now.Before(kr.start) {
		return [][]byte{kr.current}
	}
	if now.Before(kr.end) {
		return [][]byte{kr.current, kr.next}
	}
	return [][]byte{kr.next}
}

// Rotating reports whether a next key is configured.
func (kr *KeyRing) Rotating() bool { return kr.next != nil }

// Window returns the overlap window bounds (zero values if not rotating).
func (kr *KeyRing) Window() (start, end time.Time) { return kr.start, kr.end }

// LoadKeyRingFromEnv loads the key ring from environment variables:
//
//	MASTER_KEY_B64URL / MASTER_KEY            current key (required)
//	MASTER_KEY_NEXT_B64URL / MASTER_KEY_NEXT  next key (optional)
//	MASTER_KEY_ROTATION_START                 window start, YYYY-MM-DD (UTC) or RFC 3339;
//	                                          required when a next key is set
//	MASTER_KEY_ROTATION_DAYS                  window length in days (default 28)
func LoadKeyRingFromEnv() (*KeyRing, error) {
	current, err := LoadMasterKeyFromEnv()
	if err != nil {
		return nil, err
	}
	next, err := loadKey("MASTER_KEY_NEXT")
	if err != nil {
		return nil, err
	}
	if next == nil {
		return NewKeyRing(current, nil, time.Time{}, 0)
	}

	startStr := strings.TrimSpace(os.Getenv("MASTER_KEY_ROTATION_START"))
	if startStr == "" {
		return nil, errors.New("MASTER_KEY_ROTATION_START is required when MASTER_KEY_NEXT* is set")
	}
	start, err := parseStart(startStr)
	if err != nil {
		return nil, err
	}

	days := DefaultRotationDays
	if v := strings.TrimSpace(os.Getenv("MASTER_KEY_ROTATION_DAYS")); v != "" {
		days, err = strconv.Atoi(v)
		if err != nil || days < 0 {
			return nil, fmt.Errorf("invalid MASTER_KEY_ROTATION_DAYS %q (expected a non-negative integer)", v)
		}
	}
	return NewKeyRing(current, next, start, days)
}

func parseStart(s string) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, time.UTC); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid MASTER_KEY_ROTATION_START %q (expected YYYY-MM-DD or RFC 3339)", s)
}
