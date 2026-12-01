package tz

import (
	"strings"
	"testing"
	"time"
)

func TestValid(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"UTC", true},
		{"America/Santiago", true},
		{"Asia/Tokyo", true},
		{"", false},
		{"Local", false},
		{"Not/AZone", false},
		{"America/" + strings.Repeat("x", MaxLen), false},
	}
	for _, c := range cases {
		if got := Valid(c.name); got != c.want {
			t.Errorf("Valid(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLocation(t *testing.T) {
	for _, name := range []string{"", "Local", "Not/AZone"} {
		if got := Location(name); got != time.UTC {
			t.Errorf("Location(%q) = %v, want UTC", name, got)
		}
	}
	if got := Location("Asia/Tokyo").String(); got != "Asia/Tokyo" {
		t.Errorf("Location(Asia/Tokyo) = %q", got)
	}
}
