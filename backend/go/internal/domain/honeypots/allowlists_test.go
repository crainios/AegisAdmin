package honeypots

import (
	"slices"
	"testing"
)

func TestAdminExemptions(t *testing.T) {
	entries, err := parseAdminList("direct-only\n192.0.2.1 2001:db8::/32")
	if err != nil || !slices.Equal(entries, []string{"192.0.2.1", "2001:db8::/32"}) {
		t.Fatal(entries, err)
	}
	for _, invalid := range []string{"", "direct-only", "192.0.2.1", "direct-only 192.0.2.1 invalid"} {
		if entries, e := parseAdminList(invalid); e == nil || len(entries) != 0 {
			t.Fatal("partial or invalid list", entries)
		}
	}
	if !sameExemptions(entries, []string{"2001:db8::/32", "192.0.2.1", "192.0.2.1"}) || sameExemptions(entries, entries[:1]) {
		t.Fatal("incorrect exemption comparison")
	}
}
