package migrate

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests need a real PostgreSQL. Set MIGRATE_TEST_DATABASE_URL (any
// database the user may CREATE SCHEMA in); each test works in its own
// throwaway schema. Without it they are skipped.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("MIGRATE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("MIGRATE_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("migrate_test_%d", rand.Int64N(1<<40))

	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "50" // must not affect migrations
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func tableExists(t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func countRows(t *testing.T, pool *pgxpool.Pool, sql string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUp_AppliesOnceAndMultiStatement(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	fsys := fstest.MapFS{
		"001_init.up.sql": {Data: []byte("CREATE TABLE a (id int);\nINSERT INTO a VALUES (1);\nINSERT INTO a VALUES (2);")},
		"002_slow.up.sql": {Data: []byte("SELECT pg_sleep(0.2);")}, // longer than the pool's 50ms statement_timeout
	}
	res, err := Up(ctx, pool, fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Applied) != 2 {
		t.Fatalf("applied = %v", res.Applied)
	}
	res, err = Up(ctx, pool, fsys, Options{})
	if err != nil || len(res.Applied) != 0 {
		t.Fatalf("second run: applied=%v err=%v", res.Applied, err)
	}
	if n := countRows(t, pool, "SELECT count(*) FROM a"); n != 2 {
		t.Fatalf("rows in a = %d (re-run?)", n)
	}
	// The connection went back to the pool with its statement_timeout restored.
	if _, err := pool.Exec(ctx, "SELECT pg_sleep(0.2)"); err == nil {
		t.Fatal("statement_timeout leaked out of Up")
	}
}

func TestUp_FailureRollsBackFileAndStops(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	fsys := fstest.MapFS{
		"001_ok.up.sql":     {Data: []byte("CREATE TABLE ok (id int);")},
		"002_broken.up.sql": {Data: []byte("CREATE TABLE half (id int);\nSELECT nope FROM nowhere;")},
		"003_later.up.sql":  {Data: []byte("CREATE TABLE later (id int);")},
	}
	res, err := Up(ctx, pool, fsys, Options{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "002_broken.up.sql, line 2") {
		t.Fatalf("error should name the file and line: %v", err)
	}
	if len(res.Applied) != 1 || res.Applied[0] != "001_ok.up.sql" {
		t.Fatalf("applied = %v", res.Applied)
	}
	if tableExists(t, pool, "half") || tableExists(t, pool, "later") {
		t.Fatal("failed file was partly applied, or a later file ran")
	}
	if n := countRows(t, pool, "SELECT count(*) FROM schema_migrations"); n != 1 {
		t.Fatalf("tracking rows = %d", n)
	}
}

func TestUp_Baseline(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	// Schema created earlier by an untracked process.
	if _, err := pool.Exec(ctx, "CREATE TABLE users (id int); CREATE TABLE extra (id int)"); err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"001_users.up.sql": {Data: []byte("CREATE TABLE users (id int);")}, // would fail if re-run
		"002_extra.up.sql": {Data: []byte("CREATE TABLE extra (id int);")},
		"003_new.up.sql":   {Data: []byte("CREATE TABLE fresh (id int);")},
	}
	opts := Options{Baseline: &Baseline{IfTableExists: "users", Through: 2}}
	res, err := Up(ctx, pool, fsys, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Baselined) != 2 || len(res.Applied) != 1 || res.Applied[0] != "003_new.up.sql" {
		t.Fatalf("baselined=%v applied=%v", res.Baselined, res.Applied)
	}
	if n := countRows(t, pool, "SELECT count(*) FROM schema_migrations WHERE baselined"); n != 2 {
		t.Fatalf("baselined rows = %d", n)
	}
	// Baseline only happens while the tracking table is empty.
	res, err = Up(ctx, pool, fsys, opts)
	if err != nil || len(res.Baselined)+len(res.Applied) != 0 {
		t.Fatalf("second run: %+v %v", res, err)
	}
}

func TestUp_BaselineOnFreshDatabaseAppliesEverything(t *testing.T) {
	pool := testPool(t)
	fsys := fstest.MapFS{"001_users.up.sql": {Data: []byte("CREATE TABLE users (id int);")}}
	res, err := Up(context.Background(), pool, fsys, Options{Baseline: &Baseline{IfTableExists: "users", Through: 1}})
	if err != nil || len(res.Applied) != 1 || len(res.Baselined) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestUp_OutOfOrder(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	if _, err := Up(ctx, pool, fstest.MapFS{"002_b.up.sql": {Data: []byte("SELECT 1")}}, Options{}); err != nil {
		t.Fatal(err)
	}
	late := fstest.MapFS{
		"001_a.up.sql": {Data: []byte("CREATE TABLE late (id int)")},
		"002_b.up.sql": {Data: []byte("SELECT 1")},
	}
	if _, err := Up(ctx, pool, late, Options{}); err == nil || !strings.Contains(err.Error(), "001_a.up.sql") {
		t.Fatalf("expected out-of-order error, got %v", err)
	}
	if _, err := Up(ctx, pool, late, Options{AllowOutOfOrder: true}); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, pool, "late") {
		t.Fatal("AllowOutOfOrder did not apply the file")
	}
}

func TestUp_NoTransactionFile(t *testing.T) {
	pool := testPool(t)
	fsys := fstest.MapFS{
		"001_t.up.sql": {Data: []byte("CREATE TABLE t (id int, v text);")},
		"002_idx.up.sql": {Data: []byte(NoTransactionMarker + "\n" +
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS t_id ON t (id);\n" +
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS t_v ON t (v);\n")},
	}
	if _, err := Up(context.Background(), pool, fsys, Options{}); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, pool, "t_id") || !tableExists(t, pool, "t_v") {
		t.Fatal("concurrent indexes missing")
	}
}

func TestUp_ChangedFileOnlyWarns(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	if _, err := Up(ctx, pool, fstest.MapFS{"001_a.up.sql": {Data: []byte("SELECT 1")}}, Options{}); err != nil {
		t.Fatal(err)
	}
	res, err := Up(ctx, pool, fstest.MapFS{"001_a.up.sql": {Data: []byte("SELECT 1 -- edited")}}, Options{})
	if err != nil || len(res.Applied) != 0 {
		t.Fatalf("edited applied file must not re-run or fail: %+v %v", res, err)
	}
}

func TestUp_ConcurrentRunsApplyOnce(t *testing.T) {
	pool := testPool(t)
	fsys := fstest.MapFS{
		"001_t.up.sql": {Data: []byte("CREATE TABLE c (id int); INSERT INTO c VALUES (1);")},
		"002_t.up.sql": {Data: []byte("SELECT pg_sleep(0.1); INSERT INTO c VALUES (2);")},
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := Up(context.Background(), pool, fsys, Options{})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, pool, "SELECT count(*) FROM c"); n != 2 {
		t.Fatalf("rows = %d, want 2", n)
	}
}

func TestUp_InvalidTable(t *testing.T) {
	if _, err := Up(context.Background(), nil, fstest.MapFS{}, Options{Table: "x; DROP"}); err == nil {
		t.Fatal("expected error")
	}
}
