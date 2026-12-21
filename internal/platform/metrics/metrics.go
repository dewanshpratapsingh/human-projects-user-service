// Package metrics defines the Prometheus metrics of the service. Labels
// are bounded by construction: route templates (never raw paths), status
// classes, and small fixed sets of results and reasons — never user ids,
// e-mails or tokens. Every method is safe on a nil *Metrics, so
// components work without metrics (tests, tools).
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds every collector, registered on its own registry.
type Metrics struct {
	reg *prometheus.Registry

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	httpInFlight prometheus.Gauge

	signin      *prometheus.CounterVec
	mfa         *prometheus.CounterVec
	refresh     *prometheus.CounterVec
	authzDenied *prometheus.CounterVec
	rateLimit   *prometheus.CounterVec
	scopeCache  *prometheus.CounterVec

	dbQuery  *prometheus.HistogramVec
	dbErrors *prometheus.CounterVec

	outbox      *prometheus.CounterVec
	outboxQueue *prometheus.GaugeVec
}

// New creates the metrics with Go runtime and process collectors.
func New() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f := func(c prometheus.Collector) { reg.MustRegister(c) }
	m := &Metrics{reg: reg}

	m.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total", Help: "HTTP requests by route template and status class.",
	}, []string{"method", "route", "status_class"})
	m.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "http_request_duration_seconds", Help: "HTTP request latency by route template.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
	}, []string{"method", "route"})
	m.httpInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "http_requests_in_flight", Help: "HTTP requests being served.",
	})
	m.signin = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "auth_signin_total", Help: "Sign-in attempts by result.",
	}, []string{"result"})
	m.mfa = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "auth_mfa_verifications_total", Help: "Second-factor checks at sign-in by result.",
	}, []string{"result"})
	m.refresh = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "auth_refresh_total", Help: "Refresh-token rotations by result (reused = theft signal).",
	}, []string{"result"})
	m.authzDenied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "authz_denied_total", Help: "Requests refused by authorization, by reason.",
	}, []string{"reason"})
	m.rateLimit = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ratelimit_decisions_total", Help: "Rate-limit decisions by policy (degraded = local fallback).",
	}, []string{"policy", "decision"})
	m.scopeCache = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "scope_cache_total", Help: "Scope cache lookups by result.",
	}, []string{"result"})
	m.dbQuery = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "db_query_duration_seconds", Help: "Database query latency by query name.",
		Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 5},
	}, []string{"query"})
	m.dbErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "db_query_errors_total", Help: "Failed database queries by query name.",
	}, []string{"query"})
	m.outbox = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "outbox_emails_total", Help: "Outbox delivery outcomes (sent, retry, dead).",
	}, []string{"result"})
	m.outboxQueue = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "outbox_emails", Help: "Outbox rows by status, as last seen by a worker.",
	}, []string{"status"})

	for _, c := range []prometheus.Collector{m.httpRequests, m.httpDuration, m.httpInFlight, m.signin, m.mfa,
		m.refresh, m.authzDenied, m.rateLimit, m.scopeCache, m.dbQuery, m.dbErrors, m.outbox, m.outboxQueue} {
		f(c)
	}
	return m
}

// Handler serves the exposition format. Mount it on the internal metrics
// port only, never on the public API.
func (m *Metrics) Handler() http.Handler {
	if m == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Registry exposes the registry (custom collectors, tests).
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// ObserveHTTP records one finished request. route must be a template.
func (m *Metrics) ObserveHTTP(method, route string, status int, d time.Duration) {
	if m == nil {
		return
	}
	m.httpRequests.WithLabelValues(method, route, strconv.Itoa(status/100)+"xx").Inc()
	m.httpDuration.WithLabelValues(method, route).Observe(d.Seconds())
}

// InFlight adjusts the in-flight gauge.
func (m *Metrics) InFlight(delta float64) {
	if m != nil {
		m.httpInFlight.Add(delta)
	}
}

// Signin records a sign-in outcome.
func (m *Metrics) Signin(result string) { m.inc(m.signinVec(), result) }

// MFA records a second-factor outcome at sign-in.
func (m *Metrics) MFA(result string) { m.inc(m.mfaVec(), result) }

// Refresh records a refresh outcome.
func (m *Metrics) Refresh(result string) { m.inc(m.refreshVec(), result) }

// AuthzDenied records an authorization refusal.
func (m *Metrics) AuthzDenied(reason string) { m.inc(m.authzVec(), reason) }

// ScopeCache records a scope cache lookup: hit, miss or error.
func (m *Metrics) ScopeCache(result string) { m.inc(m.scopeVec(), result) }

// RateLimit records a rate-limit decision.
func (m *Metrics) RateLimit(policy, decision string) {
	if m != nil {
		m.rateLimit.WithLabelValues(policy, decision).Inc()
	}
}

// DBQuery records a query's latency and failure.
func (m *Metrics) DBQuery(name string, d time.Duration, failed bool) {
	if m == nil {
		return
	}
	m.dbQuery.WithLabelValues(name).Observe(d.Seconds())
	if failed {
		m.dbErrors.WithLabelValues(name).Inc()
	}
}

// Outbox records a delivery outcome.
func (m *Metrics) Outbox(result string) { m.inc(m.outboxVec(), result) }

// OutboxQueue sets the number of rows in status.
func (m *Metrics) OutboxQueue(status string, n float64) {
	if m != nil {
		m.outboxQueue.WithLabelValues(status).Set(n)
	}
}

// RegisterPool exports connection-pool statistics, read at scrape time.
func (m *Metrics) RegisterPool(p *pgxpool.Pool) {
	if m == nil || p == nil {
		return
	}
	g := func(name, help string, v func(*pgxpool.Stat) float64) {
		m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help},
			func() float64 { return v(p.Stat()) }))
	}
	c := func(name, help string, v func(*pgxpool.Stat) float64) {
		m.reg.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help},
			func() float64 { return v(p.Stat()) }))
	}
	g("db_pool_max_connections", "Pool size limit.", func(s *pgxpool.Stat) float64 { return float64(s.MaxConns()) })
	g("db_pool_connections", "Open connections.", func(s *pgxpool.Stat) float64 { return float64(s.TotalConns()) })
	g("db_pool_acquired_connections", "Connections in use.", func(s *pgxpool.Stat) float64 { return float64(s.AcquiredConns()) })
	g("db_pool_idle_connections", "Idle connections.", func(s *pgxpool.Stat) float64 { return float64(s.IdleConns()) })
	c("db_pool_acquire_total", "Connection acquisitions.", func(s *pgxpool.Stat) float64 { return float64(s.AcquireCount()) })
	c("db_pool_acquire_wait_total", "Acquisitions that had to wait (pool exhausted).", func(s *pgxpool.Stat) float64 { return float64(s.EmptyAcquireCount()) })
	c("db_pool_acquire_wait_seconds_total", "Time spent waiting for a connection.", func(s *pgxpool.Stat) float64 { return s.EmptyAcquireWaitTime().Seconds() })
}

func (m *Metrics) inc(v *prometheus.CounterVec, label string) {
	if v != nil {
		v.WithLabelValues(label).Inc()
	}
}

func (m *Metrics) signinVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.signin })
}
func (m *Metrics) mfaVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.mfa })
}
func (m *Metrics) refreshVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.refresh })
}
func (m *Metrics) authzVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.authzDenied })
}
func (m *Metrics) scopeVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.scopeCache })
}
func (m *Metrics) outboxVec() *prometheus.CounterVec {
	return field(m, func(m *Metrics) *prometheus.CounterVec { return m.outbox })
}

func field(m *Metrics, get func(*Metrics) *prometheus.CounterVec) *prometheus.CounterVec {
	if m == nil {
		return nil
	}
	return get(m)
}
