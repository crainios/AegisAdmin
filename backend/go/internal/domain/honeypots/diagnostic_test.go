package honeypots

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const includeDump = "Included configuration files:\n  (*) /etc/apache2/apache2.conf\n    (146) /etc/apache2/mods-enabled/remoteip.load\n    (15) /etc/letsencrypt/options-ssl-apache.conf\n"
const loaded = "Loaded Modules:\n core_module (static)\n remoteip_module (shared)\n"

func TestRemoteDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"unused", "# RemoteIPHeader X-Test\nServerName example.org", nil},
		{"header", "  rEMoteIpHEADER X-Test", errRemoteIP},
		{"proxy", "RemoteIPProxyProtocol On", errRemoteIP},
		{"continued", "RemoteIPPro\\\nxyProtocol On", errRemoteIP},
		{"trusted", "RemoteIPTrustedProxy 192.0.2.1", errRemoteIP},
		{"dynamic", "${NAME} X-Test", errIncludes},
		{"conditional", "<IfDefine !DUMP_INCLUDES>", errIncludes},
		{"missing", "missing", errIncludes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := func(_ context.Context, k operation) (string, error) {
				switch k {
				case "modules":
					return loaded, nil
				case "includes":
					return includeDump, nil
				}
				t.Fatal(k)
				return "", nil
			}
			d := Diagnostic{Direct: true, Apache: true, UFW: true, IPv6: true, Fail2ban: true}
			e := d.remote(context.Background(), r, func(path string) (string, error) {
				if strings.Contains(path, "letsencrypt") {
					if tc.body == "missing" {
						return "", errors.New("permission denied")
					}
					return tc.body, nil
				}
				return "LoadModule remoteip_module /usr/lib/apache2/modules/mod_remoteip.so", nil
			})
			if !errors.Is(e, tc.want) || d.Ready() != (tc.want == nil) || d.Module != "loaded" {
				t.Fatalf("%+v %v", d, e)
			}
			d.Direct = false
			if d.Ready() {
				t.Fatal("missing attestation")
			}
		})
	}
}
func TestInvalidIncludeOutput(t *testing.T) {
	for _, dump := range []string{"", "Included configuration files:", includeDump + "unexpected", strings.Replace(includeDump, "apache2.conf", "other.conf", 1)} {
		if _, e := inspectIncludes(dump, func(string) (string, error) { return "", nil }); !errors.Is(e, errIncludes) {
			t.Fatal(dump)
		}
	}
}
func TestServiceChecks(t *testing.T) {
	for _, fail := range []string{"", "apache-test", "ufw", "jail-ping", "ipv6"} {
		d := Diagnostic{Direct: true, Module: "absent", Rewrite: "clear"}
		e := d.services(context.Background(), func(_ context.Context, k operation) (string, error) {
			if string(k) == fail {
				return "", errors.New(fail)
			}
			return map[operation]string{"ufw": "Status: active\n", "jail-ping": "Server replied: pong"}[k], nil
		}, func(string) (string, error) {
			if fail == "ipv6" {
				return "IPV6=no", nil
			}
			return "IPV6=yes", nil
		})
		if d.Ready() != (fail == "") || (e == nil) != d.Ready() {
			t.Fatal(fail, d, e)
		}
	}
}

func TestModuleAbsentAndUnavailableIncludes(t *testing.T) {
	for _, ok := range []bool{false, true} {
		d := Diagnostic{Direct: true, Apache: true, UFW: true, IPv6: true, Fail2ban: true}
		err := d.remote(context.Background(), func(_ context.Context, k operation) (string, error) {
			if k == "modules" {
				return "Loaded Modules:\n core_module (static)\n", nil
			}
			if !ok {
				return "", context.DeadlineExceeded
			}
			return "Included configuration files:\n  (*) /etc/apache2/apache2.conf\n", nil
		}, func(string) (string, error) { return "ServerName example.org", nil })
		if d.Module != "absent" || d.Ready() != ok || (!ok && !errors.Is(err, errIncludes)) {
			t.Fatal(d, err)
		}
	}
}

func TestPhpMyAdminInclude(t *testing.T) {
	for _, path := range []string{"/etc/phpmyadmin/config.inc.php", "/etc/phpmyadmin/apache.conf.bak", "/etc/apache2/../shadow", "/etc/shadow"} {
		if allowedInclude(path) {
			t.Fatal(path)
		}
	}
	const link = "/etc/apache2/conf-enabled/phpmyadmin.conf"
	const target = "/etc/phpmyadmin/apache.conf"
	if !allowedInclude(target) {
		t.Fatal(target)
	}
	dump := strings.Replace(includeDump, "/etc/letsencrypt/options-ssl-apache.conf", link, 1)
	r := func(_ context.Context, k operation) (string, error) {
		if k == "modules" {
			return loaded, nil
		}
		return dump, nil
	}
	for _, want := range []error{nil, errIncludes, errRemoteIP} {
		d := Diagnostic{}
		err := d.remote(context.Background(), r, func(path string) (string, error) {
			if path != link {
				return "", nil
			}
			switch want {
			case errIncludes:
				return "", errors.New("permission denied")
			case errRemoteIP:
				return "RemoteIPHeader X-Test", nil
			}
			return "Alias /phpmyadmin /usr/share/phpmyadmin", nil
		})
		if !errors.Is(err, want) || want != nil && d.ProblemFile != link || want == nil && (d.Files != 3 || d.ProblemFile != "" || d.Rewrite != "clear") {
			t.Fatal(d, err)
		}
	}
}
