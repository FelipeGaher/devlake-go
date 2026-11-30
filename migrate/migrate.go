// Package migrate applies SQL migration files to PostgreSQL, each exactly once.
//
// Migrations are plain SQL files, usually embedded in the binary with
// //go:embed, named with a numeric prefix that sets their order:
//
//	001_baseline.up.sql
//	002_add_index.up.sql
//	003_backfill.sql
//
// Files ending in .down.sql are ignored; any other .sql file is a migration.
// The number is the migration's identity: renaming a file keeps it applied,
// and two files with the same number are an error.
//
// Every applied migration is recorded in a tracking table (default
// "schema_migrations") with its file name and a SHA-256 checksum. A run:
//
//   - holds a PostgreSQL advisory lock, so concurrent runs (several replicas
//     starting at once, or a deploy step racing an app start) apply each file
//     once;
//   - applies each pending file in its own transaction, together with its
//     tracking row, and stops at the first error, leaving that file unapplied;
//   - refuses a pending file numbered below an already-applied one, unless
//     Options.AllowOutOfOrder is set;
//   - logs a warning when an applied file's contents changed since it ran.
//
// A file whose first line is "-- migrate:no-transaction" runs outside a
// transaction, one statement at a time, for statements PostgreSQL refuses to
// run in one (CREATE INDEX CONCURRENTLY, ALTER TYPE ... ADD VALUE on old
// versions). If such a file fails halfway, the statements before the failure
// stay applied and the file is not recorded, so it runs again in full next
// time: write it to be re-runnable (IF NOT EXISTS).
//
// Options.Baseline adopts a database whose schema was created before this
// package tracked it: on the first run, if the tracking table is empty and a
// given table already exists, files up to a given number are recorded as
// applied without running them.
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultTable is the tracking table used when Options.Table is empty.
const DefaultTable = "schema_migrations"

// NoTransactionMarker, as a file's first line, runs that file outside a
// transaction, one statement at a time.
const NoTransactionMarker = "-- migrate:no-transaction"

// Options configures Up. The zero value is usable.
type Options struct {
	// Table is the tracking table name (a plain lower-case identifier,
	// created if missing). Default DefaultTable.
	Table string

	// Baseline adopts an existing, untracked schema on the first run. Nil
	// means a database with an empty tracking table gets every file applied.
	Baseline *Baseline

	// AllowOutOfOrder applies a pending file even when a higher-numbered
	// file is already applied. By default that is an error, because it
	// usually means a file was added under an old number by mistake.
	AllowOutOfOrder bool

	// LockTimeout, when > 0, sets lock_timeout for each migration, so a
	// migration waiting on a busy table fails instead of queueing every
	// other query on that table behind it. Zero means wait indefinitely.
	LockTimeout time.Duration

	// Logger receives one line per applied or baselined file and the
	// checksum warnings. Default slog.Default().
	Logger *slog.Logger
}

// Baseline records already-present files as applied without running them.
type Baseline struct {
	// IfTableExists is a table that exists only when the schema was already
	// created by an earlier, untracked process (e.g. "users"). The baseline
	// applies only when this table exists AND the tracking table is empty.
	IfTableExists string

	// Through is the number of the last file the existing schema already
	// contains. Files numbered above it are applied normally.
	Through int64
}

// Result reports what a run did, in order.
type Result struct {
	Applied   []string // file names run in this call
	Baselined []string // file names recorded as applied without running
}

type migration struct {
	number   int64
	name     string
	sql      string
	checksum string
	noTx     bool
}

var (
	identRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	numberRe = regexp.MustCompile(`^([0-9]+)`)
)

// Up applies every pending migration file in fsys (the directory holding
// the files, e.g. an embed.FS whose files sit at its root, or fs.Sub of
// one). It returns after the first failure; files after it are not run.
func Up(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, opts Options) (Result, error) {
	var res Result
	table := opts.Table
	if table == "" {
		table = DefaultTable
	}
	if !identRe.MatchString(table) {
		return res, fmt.Errorf("migrate: invalid table name %q", table)
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}

	migrations, err := load(fsys)
	if err != nil {
		return res, err
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return res, fmt.Errorf("migrate: acquire connection: %w", err)
	}
	// The session settings below must not leak into the pool: reset them,
	// and drop the connection if the reset fails.
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(rctx, "RESET statement_timeout; RESET lock_timeout"); err != nil {
			_ = conn.Conn().Close(rctx)
		}
		conn.Release()
	}()

	// A pool-wide statement_timeout would cut long migrations short.
	if _, err := conn.Exec(ctx, "SET statement_timeout = 0"); err != nil {
		return res, fmt.Errorf("migrate: disable statement_timeout: %w", err)
	}

	key := lockKey(table)
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		return res, fmt.Errorf("migrate: take advisory lock: %w", err)
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(uctx, "SELECT pg_advisory_unlock($1)", key)
	}()

	quoted := pgx.Identifier{table}.Sanitize()
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS `+quoted+` (
		version    BIGINT      PRIMARY KEY,
		name       TEXT        NOT NULL,
		checksum   TEXT        NOT NULL,
		baselined  BOOLEAN     NOT NULL DEFAULT FALSE,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`); err != nil {
		return res, fmt.Errorf("migrate: create table %s: %w", table, err)
	}

	applied, err := loadApplied(ctx, conn.Conn(), quoted)
	if err != nil {
		return res, err
	}

	if len(applied) == 0 && opts.Baseline != nil {
		baselined, err := baseline(ctx, conn.Conn(), quoted, migrations, *opts.Baseline)
		if err != nil {
			return res, err
		}
		for _, m := range baselined {
			applied[m.number] = appliedRow{name: m.name, checksum: m.checksum}
			log.Info("migrate: baselined", "file", m.name)
			res.Baselined = append(res.Baselined, m.name)
		}
	}

	var maxApplied int64 = -1
	for n := range applied {
		if n > maxApplied {
			maxApplied = n
		}
	}

	for _, m := range migrations {
		if row, ok := applied[m.number]; ok {
			if row.checksum != m.checksum {
				log.Warn("migrate: applied file changed since it ran; the change is NOT applied",
					"file", m.name, "applied_as", row.name)
			}
			continue
		}
		if m.number < maxApplied && !opts.AllowOutOfOrder {
			return res, fmt.Errorf("migrate: %s is pending but a higher-numbered file is already applied; renumber it or set AllowOutOfOrder", m.name)
		}
		start := time.Now()
		if err := apply(ctx, conn.Conn(), quoted, m, opts.LockTimeout); err != nil {
			return res, err
		}
		log.Info("migrate: applied", "file", m.name, "duration_ms", time.Since(start).Milliseconds())
		res.Applied = append(res.Applied, m.name)
	}
	return res, nil
}

// load reads, validates and orders the migration files in fsys.
func load(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("migrate: read migrations: %w", err)
	}
	seen := map[int64]string{}
	var out []migration
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") || strings.HasSuffix(name, ".down.sql") {
			continue
		}
		mm := numberRe.FindStringSubmatch(name)
		if mm == nil {
			return nil, fmt.Errorf("migrate: %s: file name must start with a number", name)
		}
		n, err := strconv.ParseInt(mm[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("migrate: %s: %w", name, err)
		}
		if other, dup := seen[n]; dup {
			return nil, fmt.Errorf("migrate: %s and %s share number %d", other, name, n)
		}
		seen[n] = name
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		sql := string(data)
		out = append(out, migration{
			number:   n,
			name:     name,
			sql:      sql,
			checksum: hex.EncodeToString(sum[:]),
			noTx:     firstLine(sql) == NoTransactionMarker,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].number < out[j].number })
	return out, nil
}

func firstLine(s string) string {
	s = strings.TrimPrefix(s, "\uFEFF")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

type appliedRow struct{ name, checksum string }

func loadApplied(ctx context.Context, conn *pgx.Conn, quoted string) (map[int64]appliedRow, error) {
	rows, err := conn.Query(ctx, `SELECT version, name, checksum FROM `+quoted)
	if err != nil {
		return nil, fmt.Errorf("migrate: read applied migrations: %w", err)
	}
	defer rows.Close()
	applied := map[int64]appliedRow{}
	for rows.Next() {
		var n int64
		var r appliedRow
		if err := rows.Scan(&n, &r.name, &r.checksum); err != nil {
			return nil, fmt.Errorf("migrate: scan applied migration: %w", err)
		}
		applied[n] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: read applied migrations: %w", err)
	}
	return applied, nil
}

// baseline records files numbered <= b.Through as applied, when
// b.IfTableExists exists. It returns the files it recorded.
func baseline(ctx context.Context, conn *pgx.Conn, quoted string, migrations []migration, b Baseline) ([]migration, error) {
	if b.IfTableExists == "" {
		return nil, errors.New("migrate: Baseline.IfTableExists is required")
	}
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, b.IfTableExists).Scan(&exists); err != nil {
		return nil, fmt.Errorf("migrate: check baseline table: %w", err)
	}
	if !exists {
		return nil, nil // fresh database: apply everything
	}
	var picked []migration
	for _, m := range migrations {
		if m.number <= b.Through {
			picked = append(picked, m)
		}
	}
	if len(picked) == 0 {
		return nil, nil
	}
	err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, m := range picked {
			if _, err := tx.Exec(ctx,
				`INSERT INTO `+quoted+` (version, name, checksum, baselined) VALUES ($1, $2, $3, TRUE)`,
				m.number, m.name, m.checksum); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("migrate: record baseline: %w", err)
	}
	return picked, nil
}

func apply(ctx context.Context, conn *pgx.Conn, quoted string, m migration, lockTimeout time.Duration) error {
	record := `INSERT INTO ` + quoted + ` (version, name, checksum) VALUES ($1, $2, $3)`
	if !m.noTx {
		return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if lockTimeout > 0 {
				if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL lock_timeout = %d", lockTimeout.Milliseconds())); err != nil {
					return fmt.Errorf("migrate: %s: set lock_timeout: %w", m.name, err)
				}
			}
			// No arguments: pgx sends this over the simple protocol, which
			// runs a multi-statement file as-is.
			if _, err := tx.Exec(ctx, m.sql); err != nil {
				return describe(m.name, m.sql, err)
			}
			if _, err := tx.Exec(ctx, record, m.number, m.name, m.checksum); err != nil {
				return fmt.Errorf("migrate: %s: record: %w", m.name, err)
			}
			return nil
		})
	}

	if lockTimeout > 0 {
		// Session-level; Up resets it when it releases the connection.
		if _, err := conn.Exec(ctx, fmt.Sprintf("SET lock_timeout = %d", lockTimeout.Milliseconds())); err != nil {
			return fmt.Errorf("migrate: %s: set lock_timeout: %w", m.name, err)
		}
	}
	stmts, err := splitStatements(m.sql)
	if err != nil {
		return fmt.Errorf("migrate: %s: %w", m.name, err)
	}
	for i, stmt := range stmts {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("%w (no-transaction file: the %d statement(s) before it stayed applied)",
				describe(fmt.Sprintf("%s, statement %d", m.name, i+1), stmt, err), i)
		}
	}
	if _, err := conn.Exec(ctx, record, m.number, m.name, m.checksum); err != nil {
		return fmt.Errorf("migrate: %s: record: %w", m.name, err)
	}
	return nil
}

// describe wraps a migration error, adding the line (within sql) when
// PostgreSQL reports a position.
func describe(what, sql string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Position > 0 {
		return fmt.Errorf("migrate: %s, line %d: %w", what, lineOf(sql, int(pgErr.Position)), err)
	}
	return fmt.Errorf("migrate: %s: %w", what, err)
}

// lineOf returns the 1-based line holding the 1-based character position pos.
func lineOf(sql string, pos int) int {
	line, i := 1, 0
	for _, r := range sql {
		i++
		if i >= pos {
			break
		}
		if r == '\n' {
			line++
		}
	}
	return line
}

// lockKey derives the advisory-lock key from the tracking table name, so
// two tracking tables in one database never block each other.
func lockKey(table string) int64 {
	h := fnv.New64a()
	h.Write([]byte("devlake-go/migrate:" + table))
	return int64(h.Sum64())
}
