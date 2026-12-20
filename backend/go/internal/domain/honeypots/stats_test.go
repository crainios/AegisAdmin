package honeypots

import (
	"compress/gzip"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRotations(t *testing.T) {
	d := t.TempDir() + "/"
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i, suffix := range []string{"", ".1", ".2.gz"} {
		line := fmt.Sprintf("%s observe 2001:db8::1 foo.test /.env\n", now.Add(-time.Duration([]int{1, 48, 192}[i])*time.Hour).Format("[02/Jan/2006:15:04:05 -0700]"))
		f, e := os.Create(d + "critical.log" + suffix)
		if e != nil {
			t.Fatal(e)
		}
		if i == 2 {
			z := gzip.NewWriter(f)
			fmt.Fprint(z, line)
			z.Close()
		} else {
			fmt.Fprint(f, line)
		}
		f.Close()
	}
	if e := os.WriteFile(d+"fail", []byte("2026-12-09 12:00:00,211 fail2ban.actions [34]: NOTICE [aegisadmin-honeypot-low] Ban 192.0.2.1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	s := statistics(Defaults(), now, d, d+"fail")
	if s.Day != 1 || s.Week != 2 || s.Month != 3 || s.Distinct != 1 || s.Hits[0].Count != 3 || len(s.Bans) != 1 || s.Partial {
		t.Fatalf("%+v", s)
	}
}
func TestSymlink(t *testing.T) {
	p := t.TempDir() + "/link"
	if e := os.Symlink("/etc/hosts", p); e != nil {
		t.Fatal(e)
	}
	if check(p) == nil {
		t.Fatal("symlink accepted")
	}
}
