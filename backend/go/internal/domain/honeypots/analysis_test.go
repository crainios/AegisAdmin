package honeypots

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApacheSuggestions(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	line := func(path string) string {
		return "example.org:443 192.0.2.1 - - [20/Dec/2026:05:02:06 +0000] \"GET " + path + " HTTP/2.0\" 404 38 \"-\" \"agent\"\n"
	}
	repeated := func(p string) string { return strings.Repeat(line(p), 3) }
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("other_vhosts_access.log", strings.Repeat(line("/.htpasswd?secret=1"), 2)+repeated("/.env.local")+repeated("/legit")+strings.Replace(line("/legit"), " 404 ", " 200 ", 1)+repeated("/bad/*")+repeated("/../bad")+strings.ReplaceAll(repeated("/old"), "20/Dec", "10/Dec")+strings.ReplaceAll(repeated("/unknown"), "example.org:443 ", ""))
	write("site-access.log.1", strings.ReplaceAll(repeated("/admin.php"), "example.org:443 ", ""))
	f, err := os.Create(filepath.Join(dir, "other_vhosts_access.log.2.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if _, err = gz.Write([]byte(strings.Replace(line("/.htpasswd"), "192.0.2.1", "2001:db8::1", 1))); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	a := analyze(context.Background(), dir, map[string]string{"site-access.log": "other.org"}, Defaults(), now)
	if a.Partial || a.Files != 3 || len(a.Suggestions) != 3 || a.Requests != 22 || a.Missing != 21 {
		t.Fatalf("%+v", a)
	}
	s := a.Suggestions[0]
	if s.Path != "/.htpasswd" || s.Host != "example.org" || s.Count != 3 || s.Distinct != 2 || a.Suggestions[1].Host != "" || a.Suggestions[2].Host != "other.org" {
		t.Fatal(a)
	}
	if err = os.Symlink(filepath.Join(dir, "site-access.log.1"), filepath.Join(dir, "access.log")); err != nil {
		t.Fatal(err)
	}
	if b := analyze(context.Background(), dir, nil, Defaults(), now); !b.Partial || b.Requests != 22 {
		t.Fatal(b)
	}
}
