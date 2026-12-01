// Package tz validates and resolves user-supplied IANA time zone names, such
// as the browser's Intl timeZone a client saves on its profile.
//
// time.LoadLocation alone is not a safe validator: it also accepts "Local"
// (the server's own zone), which means nothing to the user and which
// PostgreSQL rejects. Valid refuses it, and Location never returns
// time.Local.
//
// A name that passes Valid can still be unknown to PostgreSQL, whose time
// zone database may differ from Go's. If stored names are used in SQL (for
// example `AT TIME ZONE users.timezone`), one bad row makes every query that
// reads it fail, including scans over all users. Guard the column on the
// database side too, e.g. with a CHECK constraint that calls a function
// evaluating `now() AT TIME ZONE name` and returning false on
// invalid_parameter_value.
package tz

import "time"

// MaxLen is the longest name Valid accepts. The longest IANA name is about
// 30 characters; 64 matches the usual VARCHAR(64) column.
const MaxLen = 64

// Valid reports whether name is a usable IANA zone name: non-empty, at most
// MaxLen bytes, not "Local", and loadable by time.LoadLocation.
func Valid(name string) bool {
	if name == "" || name == "Local" || len(name) > MaxLen {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// Location returns the zone for name, or time.UTC when name is empty or not
// Valid. It never returns time.Local.
func Location(name string) *time.Location {
	if name == "" || name == "Local" || len(name) > MaxLen {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}
