package database

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// QueryTracer traces and times every query. Spans and metrics are named
// after the sqlc query ("-- name: GetAuthState :one" -> GetAuthState) or,
// for other statements, the leading keyword. Neither SQL text nor
// parameters are recorded, so no personal data or secrets reach traces,
// and metric labels stay bounded.
type QueryTracer struct {
	// Observe, if set, receives every query's name, duration and failure.
	Observe func(name string, d time.Duration, failed bool)
}

type traceKey struct{}

type traceState struct {
	name  string
	start time.Time
	span  trace.Span
}

// TraceQueryStart implements pgx.QueryTracer.
func (t *QueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	name := QueryName(data.SQL)
	ctx, span := otel.Tracer("backend/db").Start(ctx, "db "+name, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", name)))
	return context.WithValue(ctx, traceKey{}, &traceState{name: name, start: time.Now(), span: span})
}

// TraceQueryEnd implements pgx.QueryTracer.
func (t *QueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	st, ok := ctx.Value(traceKey{}).(*traceState)
	if !ok {
		return
	}
	failed := data.Err != nil && !IsNoRows(data.Err)
	if failed {
		// The error type only: messages can quote values.
		st.span.SetStatus(codes.Error, errorClass(data.Err))
	}
	st.span.End()
	if t.Observe != nil {
		t.Observe(st.name, time.Since(st.start), failed)
	}
}

var sqlcName = regexp.MustCompile(`^\s*-- name: ([A-Za-z0-9_]+)`)

var keywords = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "BEGIN": true, "COMMIT": true,
	"ROLLBACK": true, "SET": true, "SHOW": true, "WITH": true, "CREATE": true, "DROP": true, "ALTER": true,
}

// QueryName returns the bounded name used for spans and metrics.
func QueryName(sql string) string {
	if m := sqlcName.FindStringSubmatch(sql); m != nil {
		return m[1]
	}
	for _, line := range strings.Split(sql, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		kw := strings.ToUpper(strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '(' || r == ';' || r == '\t' })[0])
		if keywords[kw] {
			return kw
		}
		return "OTHER"
	}
	return "OTHER"
}

// errorClass is the SQLSTATE for PostgreSQL errors (no message text).
func errorClass(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "sqlstate " + pgErr.Code
	}
	return "error"
}
