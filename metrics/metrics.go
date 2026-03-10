// Package metrics provides observability interfaces and utilities for the MFA library.
// It defines counter and histogram interfaces that can be implemented by Prometheus,
// OpenTelemetry, or other metrics backends.
package metrics

import (
	"time"
)

// Counter is the interface for a monotonically increasing counter metric.
type Counter interface {
	Inc()
	Add(delta float64)
}

// Histogram is the interface for recording observations (e.g., durations).
type Histogram interface {
	Observe(value float64)
}

// Gauge is the interface for a metric that can go up and down.
type Gauge interface {
	Set(value float64)
	Inc()
	Dec()
	Add(delta float64)
	Sub(delta float64)
}

// CounterVec is the interface for a counter with labels.
type CounterVec interface {
	WithLabels(labels map[string]string) Counter
}

// HistogramVec is the interface for a histogram with labels.
type HistogramVec interface {
	WithLabels(labels map[string]string) Histogram
}

// Collector holds all MFA-related metrics.
type Collector struct {
	VerificationTotal    CounterVec
	VerificationDuration HistogramVec
	EnrollmentTotal      CounterVec
	SessionsActive       Gauge
	RecoveryAttempts     CounterVec
	RateLimitHits        CounterVec
}

// RecordVerification records a verification attempt.
func (c *Collector) RecordVerification(method string, success bool, duration time.Duration) {
	if c == nil || c.VerificationTotal == nil {
		return
	}

	status := "failure"
	if success {
		status = "success"
	}

	c.VerificationTotal.WithLabels(map[string]string{
		"method": method,
		"status": status,
	}).Inc()

	if c.VerificationDuration != nil {
		c.VerificationDuration.WithLabels(map[string]string{
			"method": method,
		}).Observe(duration.Seconds())
	}
}

// RecordEnrollment records an enrollment attempt.
func (c *Collector) RecordEnrollment(method string, success bool) {
	if c == nil || c.EnrollmentTotal == nil {
		return
	}

	status := "failure"
	if success {
		status = "success"
	}

	c.EnrollmentTotal.WithLabels(map[string]string{
		"method": method,
		"status": status,
	}).Inc()
}

// RecordRateLimitHit records a rate limit hit.
func (c *Collector) RecordRateLimitHit(operation string) {
	if c == nil || c.RateLimitHits == nil {
		return
	}

	c.RateLimitHits.WithLabels(map[string]string{
		"operation": operation,
	}).Inc()
}

// NoopCounter is a no-op counter implementation.
type NoopCounter struct{}

func (n *NoopCounter) Inc()              {}
func (n *NoopCounter) Add(_ float64)     {}

// NoopHistogram is a no-op histogram implementation.
type NoopHistogram struct{}

func (n *NoopHistogram) Observe(_ float64) {}

// NoopGauge is a no-op gauge implementation.
type NoopGauge struct{}

func (n *NoopGauge) Set(_ float64) {}
func (n *NoopGauge) Inc()          {}
func (n *NoopGauge) Dec()          {}
func (n *NoopGauge) Add(_ float64) {}
func (n *NoopGauge) Sub(_ float64) {}

// NoopCounterVec is a no-op counter vec implementation.
type NoopCounterVec struct{}

func (n *NoopCounterVec) WithLabels(_ map[string]string) Counter {
	return &NoopCounter{}
}

// NoopHistogramVec is a no-op histogram vec implementation.
type NoopHistogramVec struct{}

func (n *NoopHistogramVec) WithLabels(_ map[string]string) Histogram {
	return &NoopHistogram{}
}

// NewNoopCollector creates a no-op metrics collector.
func NewNoopCollector() *Collector {
	return &Collector{
		VerificationTotal:    &NoopCounterVec{},
		VerificationDuration: &NoopHistogramVec{},
		EnrollmentTotal:      &NoopCounterVec{},
		SessionsActive:       &NoopGauge{},
		RecoveryAttempts:     &NoopCounterVec{},
		RateLimitHits:        &NoopCounterVec{},
	}
}
