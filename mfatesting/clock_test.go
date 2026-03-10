package mfatesting

import (
	"testing"
	"time"
)

func TestRealClock(t *testing.T) {
	c := RealClock{}
	now := c.Now()
	if now.IsZero() {
		t.Error("RealClock.Now() should return non-zero time")
	}
}

func TestMockClock(t *testing.T) {
	baseTime := time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)
	c := NewMockClock(baseTime)

	if !c.Now().Equal(baseTime) {
		t.Errorf("MockClock.Now() = %v, want %v", c.Now(), baseTime)
	}

	// Advance
	c.Advance(30 * time.Second)
	expected := baseTime.Add(30 * time.Second)
	if !c.Now().Equal(expected) {
		t.Errorf("after Advance, MockClock.Now() = %v, want %v", c.Now(), expected)
	}

	// Set
	newTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	c.Set(newTime)
	if !c.Now().Equal(newTime) {
		t.Errorf("after Set, MockClock.Now() = %v, want %v", c.Now(), newTime)
	}
}
