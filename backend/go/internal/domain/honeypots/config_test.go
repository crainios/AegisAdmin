package honeypots

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	c := Defaults()
	for i := range c.Traps {
		if c.Traps[i].Active {
			t.Fatal(i)
		}
		c.Traps[i].Active = true
	}
	c.Traps[0].Hosts = "example.org"
	for _, m := range []string{"off", "observe", "protect"} {
		c.Mode = m
		f, e := c.Files([]string{"127.0.0.0/8", "::1"})
		if e != nil {
			t.Fatal(e)
		}
		if (len(f) == 0) != (m == "off") || strings.Contains(f[apache], "Require all denied") != (m == "protect") || (f[jail] != "") != (m == "protect") {
			t.Fatal(m)
		}
		if m == "protect" {
			for _, l := range Levels {
				if !strings.Contains(f[jail], "profile="+prefix+l+"]") || !strings.Contains(f[profiles], "["+prefix+l+"]") {
					t.Fatal(l)
				}
			}
			if !strings.Contains(f[apache], "%{CONN_REMOTE_ADDR}") || !strings.Contains(f[apache], "X-Forwarded-For") || !strings.Contains(f[jail], "ignoreip = 127.0.0.0/8 ::1") {
				t.Fatal("identity checks")
			}

		}
	}
}
func TestValidation(t *testing.T) {
	for _, p := range []string{"/", "/../x", "/a//b", "/x?", "/a\nRequire", "/a.*|", "/*", "/x*", "/x%20", "/x#"} {
		if validPath(p) {
			t.Fatal(p)
		}
	}
	c := Defaults()
	c.Allow = "::1 2001:db8::/32 192.0.2.1 10.0.0.0/8"
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	c.Allow += "\n[DEFAULT]"
	if c.Validate() == nil {
		t.Fatal()
	}
	c.Allow = ""
	for _, p := range []string{"/.env", "/.env.local"} {
		c.Traps[2].Path = p
		if c.Validate() == nil {
			t.Fatal(p)
		}
	}
	c.Traps[2].Hosts = "x' || true"
	if c.Validate() == nil {
		t.Fatal()
	}
}
func TestRollback(t *testing.T) {
	for _, fail := range []operation{"apache-test", "jail-test", "apache-reload", "jail-reload"} {
		data := map[string]string{}
		e := transaction(context.Background(), []change{{apache, "old", "new"}, {jail, "", "new"}}, true, true, func(k, v string) error { data[k] = v; return nil }, func(_ context.Context, k operation) (string, error) {
			if k == fail {
				return "", errors.New("fail")
			}
			return "", nil
		})
		if e == nil || data[apache] != "old" || data[jail] != "" {
			t.Fatal(fail)
		}
	}
}

func TestDisjointScopes(t *testing.T) {
	c := Defaults()
	c.Traps[0].Hosts = "one.test"
	second := c.Traps[0]
	second.Hosts = "two.test"
	c.Traps = append(c.Traps, second)
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	c.Traps[0].Hosts = "one.test two.test"
	if c.Validate() == nil {
		t.Fatal("overlap")
	}
}

func TestUFWFamilyPrecedenceAndUpgrade(t *testing.T) {
	c := Defaults()
	c.Mode = "protect"
	files, err := c.Files(nil)
	if err != nil {
		t.Fatal(err)
	}
	action := files[actionFile]
	for _, directive := range []string{
		"actionban = /usr/sbin/ufw prepend deny from <ip> to any app <profile>",
		"actionunban = /usr/sbin/ufw delete deny from <ip> to any app <profile>",
	} {
		if !strings.Contains(action, directive+"\n") {
			t.Fatal(action)
		}
	}
	old := strings.Replace(action, "prepend deny", "insert 1 deny", 1)
	if !matchesManagedFile(actionFile, old, action) {
		t.Fatal("upgrade rejected")
	}
	if matchesManagedFile(actionFile, old+"# local change\n", action) || matchesManagedFile(actionFile, old, "") || matchesManagedFile(jail, old, action) {
		t.Fatal("unmanaged file accepted")
	}
}

func TestModuleCheckFailure(t *testing.T) {
	c := Defaults()
	c.Mode = "protect"
	for _, cause := range []error{context.DeadlineExceeded, errors.New("exit status 1")} {
		err := preflight(context.Background(), c, func(_ context.Context, key operation) (string, error) {
			if key == "hosts" {
				return "", nil
			}
			if key != "modules" {
				t.Fatal(key)
			}
			return "", cause
		})
		if !errors.Is(err, errModules) || !errors.Is(err, cause) || errors.Is(err, errRemoteIP) {
			t.Fatal(err)
		}
	}
}
