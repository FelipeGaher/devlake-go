package migrate

import (
	"reflect"
	"testing"
	"testing/fstest"
)

func TestSplitStatements(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"simple", "SELECT 1; SELECT 2;", []string{"SELECT 1", "SELECT 2"}},
		{"no trailing semicolon", "SELECT 1;\nSELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"comment-only statements dropped", "-- migrate:no-transaction\n-- note; with semicolon\n;\nSELECT 1;\n/* x; */", []string{"SELECT 1"}},
		{"string with semicolon and doubled quote", "SELECT 'a;''b';SELECT 2", []string{"SELECT 'a;''b'", "SELECT 2"}},
		{"E string backslash quote", `SELECT E'a\';b';SELECT 2`, []string{`SELECT E'a\';b'`, "SELECT 2"}},
		{"identifier not E prefix", `SELECT 1 AS tyle, 'x\';SELECT 2`, []string{`SELECT 1 AS tyle, 'x\'`, "SELECT 2"}},
		{"quoted identifier", `CREATE TABLE "a;b" (id int);SELECT 2`, []string{`CREATE TABLE "a;b" (id int)`, "SELECT 2"}},
		{"dollar body", "DO $$ BEGIN PERFORM 1; END $$;SELECT 2", []string{"DO $$ BEGIN PERFORM 1; END $$", "SELECT 2"}},
		{"tagged dollar body", "DO $fn$ BEGIN RAISE NOTICE '$$;'; END $fn$;SELECT 2", []string{"DO $fn$ BEGIN RAISE NOTICE '$$;'; END $fn$", "SELECT 2"}},
		{"positional param is not a tag", "SELECT $1; SELECT 2", []string{"SELECT $1", "SELECT 2"}},
		{"nested block comment", "SELECT /* a /* b; */ c; */ 1; SELECT 2", []string{"SELECT /* a /* b; */ c; */ 1", "SELECT 2"}},
		{"line comment with semicolon", "SELECT 1 -- x; y\n, 2; SELECT 3", []string{"SELECT 1 -- x; y\n, 2", "SELECT 3"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := splitStatements(c.in)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestSplitStatements_Unterminated(t *testing.T) {
	for _, in := range []string{"SELECT 'x", `SELECT "x`, "DO $$ BEGIN", "SELECT /* x"} {
		if _, err := splitStatements(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestLoad(t *testing.T) {
	fsys := fstest.MapFS{
		"010_c.up.sql":   {Data: []byte("SELECT 10")},
		"002_b.sql":      {Data: []byte("-- migrate:no-transaction\nSELECT 2")},
		"001_a.up.sql":   {Data: []byte("SELECT 1")},
		"001_a.down.sql": {Data: []byte("SELECT -1")},
		"README.md":      {Data: []byte("x")},
	}
	ms, err := load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.name)
	}
	if want := []string{"001_a.up.sql", "002_b.sql", "010_c.up.sql"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("order = %v, want %v", names, want)
	}
	if ms[0].noTx || !ms[1].noTx {
		t.Fatalf("noTx flags = %v %v", ms[0].noTx, ms[1].noTx)
	}
	if ms[0].checksum == ms[2].checksum || len(ms[0].checksum) != 64 {
		t.Fatalf("checksums %q %q", ms[0].checksum, ms[2].checksum)
	}
}

func TestLoad_Errors(t *testing.T) {
	dup := fstest.MapFS{"001_a.up.sql": {}, "1_b.up.sql": {}}
	if _, err := load(dup); err == nil {
		t.Error("duplicate number: expected error")
	}
	unnumbered := fstest.MapFS{"init.sql": {}}
	if _, err := load(unnumbered); err == nil {
		t.Error("unnumbered file: expected error")
	}
}

func TestLineOf(t *testing.T) {
	sql := "SELECT 1;\nSELECT\n  oops"
	if got := lineOf(sql, 1); got != 1 {
		t.Errorf("pos 1 → %d", got)
	}
	if got := lineOf(sql, len("SELECT 1;\nSELECT\n  o")); got != 3 {
		t.Errorf("pos in line 3 → %d", got)
	}
}

func TestLockKeyStable(t *testing.T) {
	if lockKey("a") != lockKey("a") || lockKey("a") == lockKey("b") {
		t.Error("lock key must be stable per table and differ between tables")
	}
}
