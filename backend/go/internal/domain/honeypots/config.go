package honeypots

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

type Trap struct {
	Path, Description, Level, Hosts, Group string
	Active                                 bool
}
type Policy struct {
	Attempts, Window, Duration, Factor, Maximum int
	Progressive                                 bool
}
type Config struct {
	Revision int
	Mode     string
	Traps    []Trap
	Policies map[string]Policy
	Allow    string
}

var Levels = []string{"critical", "high", "low"}

func Defaults() Config {
	c := Config{Mode: "off", Policies: map[string]Policy{
		"critical": {1, 600, 86400, 2, 2592000, true}, "high": {2, 600, 43200, 2, 1296000, true}, "low": {3, 600, 3600, 2, 604800, true}}}
	add := func(group, level, paths string) {
		for _, p := range strings.Fields(paths) {
			c.Traps = append(c.Traps, Trap{p, group, level, "", group, false})
		}
	}
	add("Laravel", "critical", "/.env /.env.*")
	add("Git", "critical", "/.git/config")
	add("WordPress", "critical", "/wp-config.php")
	add("WordPress", "low", "/wp-login.php /xmlrpc.php /wp-admin/install.php")
	add("Joomla", "low", "/administrator/index.php")
	add("Drupal", "high", "/sites/default/settings.php")
	add("PHPUnit", "critical", "/vendor/phpunit/*")
	add("Webshells", "critical", "/shell.php /cmd.php")
	add("Configuration", "high", "/phpinfo.php /etc/passwd")
	add("SQL / BAK", "high", "/backup.sql /config.php.bak")
	return c
}

var pathRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+\*?$`)
var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validPath(p string) bool {
	if len(p) > 160 || !pathRE.MatchString(p) || strings.Contains(p, "//") || strings.Contains(p, "..") || strings.Contains(p, "/./") || strings.HasSuffix(p, "/.") {
		return false
	}
	return !strings.Contains(p, "*") || (len(p) > 3 && (strings.HasSuffix(p, "/*") || strings.HasSuffix(p, ".*")))
}
func validIP(s string) bool {
	if ip, e := netip.ParseAddr(s); e == nil {
		return ip.Zone() == "" && !ip.Is4In6()
	}
	p, e := netip.ParsePrefix(s)
	return e == nil && p == p.Masked() && !p.Addr().Is4In6() && p.Bits() > 0
}
func matches(pattern, p string) bool {
	return pattern == p || strings.HasSuffix(pattern, "*") && strings.HasPrefix(p, strings.TrimSuffix(pattern, "*"))
}
func common(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	for _, h := range strings.Fields(a) {
		for _, k := range strings.Fields(b) {
			if h == k {
				return true
			}
		}
	}
	return false
}
func (c Config) Validate() error {
	if c.Revision < 0 || c.Mode != "off" && c.Mode != "observe" && c.Mode != "protect" || len(c.Traps) > 128 || len(c.Policies) != 3 || len(c.Allow) > 4096 {
		return fmt.Errorf("config")
	}
	for _, l := range Levels {
		p := c.Policies[l]
		if p.Attempts < 1 || p.Attempts > 100 || p.Window < 1 || p.Window > 604800 || p.Duration < 1 || p.Maximum < p.Duration || p.Maximum > 31536000 || p.Factor < 1 || p.Factor > 10 {
			return fmt.Errorf("policy %s", l)
		}
	}
	for _, s := range strings.Fields(c.Allow) {
		if !validIP(s) {
			return fmt.Errorf("IP / CIDR")
		}
	}
	for i, t := range c.Traps {
		if _, ok := c.Policies[t.Level]; !ok || !validPath(t.Path) || len(t.Description) > 256 || len(t.Group) > 40 || len(t.Hosts) > 512 || t.Hosts != "" && strings.TrimSpace(t.Hosts) == "" {
			return fmt.Errorf("trap #%d", i+1)
		}
		for _, h := range strings.Fields(t.Hosts) {
			if len(h) > 253 {
				return fmt.Errorf("VirtualHost")
			}
			for _, part := range strings.Split(h, ".") {
				if !hostRE.MatchString(part) {
					return fmt.Errorf("VirtualHost #%d", i+1)
				}
			}
		}
		for j, u := range c.Traps[:i] {
			if common(t.Hosts, u.Hosts) && (matches(t.Path, u.Path) || matches(u.Path, t.Path)) {
				return fmt.Errorf("overlap #%d / #%d", j+1, i+1)
			}
		}
	}
	return nil
}

const (
	apache     = "/etc/apache2/conf-available/aegisadmin-honeypots.conf"
	enabled    = "/etc/apache2/conf-enabled/aegisadmin-honeypots.conf"
	jail       = "/etc/fail2ban/jail.d/aegisadmin-honeypots.local"
	profiles   = "/etc/ufw/applications.d/aegisadmin-honeypots"
	actionFile = "/etc/fail2ban/action.d/aegisadmin-honeypots.conf"
	prefix     = "aegisadmin-honeypot-"
	logs       = "/var/log/apache2/" + prefix
	state      = "/etc/aegisadmin-system/honeypots.json"
	marker     = "# AegisAdmin Honeypots v1\n"
)

func expression(t Trap) string {
	p := regexp.QuoteMeta(strings.TrimSuffix(t.Path, "*"))
	if !strings.HasSuffix(t.Path, "*") {
		p += "$"
	}
	expr := "%{REQUEST_URI} =~ m#^" + p + "#"
	if t.Hosts != "" {
		var names []string
		for _, h := range strings.Fields(t.Hosts) {
			names = append(names, "%{SERVER_NAME} == '"+h+"'")
		}
		expr += " && (" + strings.Join(names, " || ") + ")"
	}
	return "(" + expr + ")"
}
func (c Config) Files(trusted []string) (map[string]string, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	f := map[string]string{}
	if c.Mode == "off" {
		return f, nil
	}
	f[apache] = marker
	f[enabled] = marker + "Include " + apache + "\n"
	protect := c.Mode == "protect"
	if protect {
		f[jail] = marker
		f[profiles] = marker
	}
	for _, l := range Levels {
		var rules []string
		for _, t := range c.Traps {
			if t.Active && t.Level == l {
				rules = append(rules, expression(t))
			}
		}
		path := logs + l + ".log"
		if len(rules) > 0 {
			expr := strings.Join(rules, " || ")
			tag := "observe"
			if protect {
				tag = fmt.Sprintf("protect-%d", c.Revision)
				expr = "(" + expr + ") && %{REMOTE_ADDR} == %{CONN_REMOTE_ADDR}"
				for _, ip := range append(strings.Fields(c.Allow), trusted...) {
					if !validIP(ip) {
						return nil, fmt.Errorf("IP")
					}
					expr += " && ! (-R '" + ip + "')"
				}
				f[apache] += fmt.Sprintf("<If \"%s\">\n Require all denied\n</If>\n", expr)
				// Never use forwarding headers as a source of ban addresses.
				for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "Via"} {
					expr += " && -z req_novary('" + h + "')"
				}
			}
			f[apache] += fmt.Sprintf("GlobalLog %s \"%%t %s %%a %%V %%U\" \"expr=%s\"\n", path, tag, expr)
		}
		if !protect {
			continue
		}
		name := prefix + l
		f[profiles] += fmt.Sprintf("[%s]\ntitle=AegisAdmin %s\ndescription=HTTP and HTTPS\nports=80,443/tcp\n\n", name, l)
		f["/etc/fail2ban/filter.d/"+name+".conf"] = marker + fmt.Sprintf("[Definition]\nfailregex = ^[\\[\\]]*\\s*protect-%d <HOST> \\S+ /\\S*\\s*$\nignoreregex =\n", c.Revision)
		p := c.Policies[l]
		f[jail] += fmt.Sprintf(`[%s]
enabled = true
filter = %s
backend = polling
logpath = %s
usedns = no
ignoreself = true
ignoreip = %s
maxretry = %d
findtime = %d
bantime = %d
bantime.increment = %t
bantime.formula = ban.Time * (%d ** min(ban.Count, 20))
bantime.maxtime = %d
action = aegisadmin-honeypots[profile=%s]

`, name, name, path, strings.Join(append(strings.Fields(c.Allow), trusted...), " "), p.Attempts, p.Window, p.Duration, p.Progressive, p.Factor, p.Maximum, name)
	}
	if protect {
		f[actionFile] = marker + `[Definition]
actionban = /usr/sbin/ufw prepend deny from <ip> to any app <profile>
actionunban = /usr/sbin/ufw delete deny from <ip> to any app <profile>
[Init]
profile =
`
	}
	return f, nil
}
