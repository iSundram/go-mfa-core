package metrics

import (
	"testing"
	"time"
)

func TestNoopCollector(t *testing.T) {
	c := NewNoopCollector()
	if c == nil {
		t.Fatal("NewNoopCollector should not return nil")
	}

	// Should not panic
	c.RecordVerification("totp", true, 100*time.Millisecond)
	c.RecordVerification("webauthn", false, 50*time.Millisecond)
	c.RecordEnrollment("totp", true)
	c.RecordEnrollment("webauthn", false)
	c.RecordRateLimitHit("verify")

	c.SessionsActive.Inc()
	c.SessionsActive.Dec()
	c.SessionsActive.Set(5.0)
	c.SessionsActive.Add(1.0)
	c.SessionsActive.Sub(1.0)
}

func TestNilCollector(t *testing.T) {
	var c *Collector

	// Should not panic on nil collector
	c.RecordVerification("totp", true, 100*time.Millisecond)
	c.RecordEnrollment("totp", true)
	c.RecordRateLimitHit("verify")
}

func TestNoopCounter(t *testing.T) {
	c := &NoopCounter{}
	c.Inc()
	c.Add(5.0)
}

func TestNoopHistogram(t *testing.T) {
	h := &NoopHistogram{}
	h.Observe(1.5)
}

func TestNoopGauge(t *testing.T) {
	g := &NoopGauge{}
	g.Set(1.0)
	g.Inc()
	g.Dec()
	g.Add(1.0)
	g.Sub(1.0)
}

func TestNoopCounterVec(t *testing.T) {
	cv := &NoopCounterVec{}
	counter := cv.WithLabels(map[string]string{"method": "totp"})
	if counter == nil {
		t.Error("WithLabels should return a counter")
	}
	counter.Inc()
}

func TestNoopHistogramVec(t *testing.T) {
	hv := &NoopHistogramVec{}
	hist := hv.WithLabels(map[string]string{"method": "totp"})
	if hist == nil {
		t.Error("WithLabels should return a histogram")
	}
	hist.Observe(1.0)
}
