package honeypots

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	errIncludes  = errors.New("cannot verify Apache includes")
	errRemoteIP  = errors.New("Apache RemoteIP directive detected")
	errModules   = errors.New("apache2ctl -M failed")
	includeEntry = regexp.MustCompile(`^\(([0-9]+|\*)\) (/.+)$`)
)

type Diagnostic struct {
	Mode, ProblemFile                   string
	Direct, Apache, UFW, IPv6, Fail2ban bool
	Module, Rewrite                     string
	Files                               int
}

func (d Diagnostic) Ready() bool {
	return d.Direct && d.Apache && d.UFW && d.IPv6 && d.Fail2ban && d.Rewrite == "clear"
}

type includeError struct {
	path  string
	cause error
}

func (e *includeError) Error() string { return e.cause.Error() + ": " + e.path }
func (e *includeError) Unwrap() error { return e.cause }

func allowedInclude(resolved string) bool {
	if filepath.Clean(resolved) != resolved {
		return false
	}
	return strings.HasPrefix(resolved, "/etc/apache2/") ||
		resolved == "/etc/letsencrypt/options-ssl-apache.conf" ||
		resolved == "/etc/phpmyadmin/apache.conf"
}

// Debian enables sites and modules through symlinks. Resolve only for reads,
// then apply the same root ownership and no-follow checks as other inputs.
func readInclude(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !allowedInclude(resolved) {
		return "", errIncludes
	}
	info, err := os.Stat(resolved)
	if err != nil || info.Size() >= 2<<20 {
		return "", errIncludes
	}
	body, err := readChecked(resolved, true)
	if err != nil || int64(len(body)) != info.Size() {
		return "", errIncludes
	}
	return body, nil
}

func inspectIncludes(output string, load func(string) (string, error)) (int, error) {
	if len(output) > 512<<10 {
		return 0, errIncludes
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 2 || len(lines) > 1025 || lines[0] != "Included configuration files:" || strings.TrimSpace(lines[1]) != "(*) /etc/apache2/apache2.conf" {
		return 0, errIncludes
	}
	seen := map[string]bool{}
	remaining := 16 << 20
	for i, line := range lines[1:] {
		m := includeEntry.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || i > 0 && m[1] == "*" || filepath.Clean(m[2]) != m[2] {
			return len(seen), errIncludes
		}
		path := m[2]
		if seen[path] {
			continue
		}
		body, err := load(path)
		remaining -= len(body)
		if err != nil || remaining < 0 || strings.ContainsRune(body, 0) {
			return len(seen), &includeError{path, errIncludes}
		}
		seen[path] = true
		body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\\\n", "")
		for _, raw := range strings.Split(body, "\n") {
			line := strings.ToLower(strings.TrimSpace(raw))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// Reject conditional dumps and generated directive names we cannot audit.
			if strings.Contains(line, "dump_includes") || strings.HasPrefix(line, "<macro") || strings.ContainsAny(strings.Fields(line)[0], "$\\") {
				return len(seen), &includeError{path, errIncludes}
			}
			if strings.HasPrefix(strings.TrimLeft(line, "\"'"), "remoteip") {
				return len(seen), &includeError{path, errRemoteIP}
			}
		}
	}
	return len(seen), nil
}

func (d *Diagnostic) remote(ctx context.Context, r runner, load func(string) (string, error)) error {
	d.Files, d.ProblemFile = 0, ""
	d.Module = "unknown"
	d.Rewrite = "unknown"
	mods, e := r(ctx, "modules")
	if e != nil {
		return fmt.Errorf("%w: %w", errModules, e)
	}
	if !strings.Contains(mods, "Loaded Modules:") || !strings.Contains(mods, "core_module (static)") {
		return errModules
	}
	d.Module = "absent"
	if strings.Contains(mods, "remoteip_module") {
		d.Module = "loaded"
	}
	dump, e := r(ctx, "includes")
	if e != nil {
		return fmt.Errorf("%w: %w", errIncludes, e)
	}
	d.Files, e = inspectIncludes(dump, load)
	var issue *includeError
	if errors.As(e, &issue) {
		d.ProblemFile = issue.path
	}
	if errors.Is(e, errRemoteIP) {
		d.Rewrite = "detected"
	}
	if e == nil {
		d.Rewrite = "clear"
	}
	return e
}

func (d *Diagnostic) services(ctx context.Context, r runner, load func(string) (string, error)) error {
	_, e := r(ctx, "apache-test")
	d.Apache = e == nil
	u, e := r(ctx, "ufw")
	d.UFW = e == nil && strings.TrimSpace(strings.SplitN(u, "\n", 2)[0]) == "Status: active"
	defaults, e := load("/etc/default/ufw")
	d.IPv6 = e == nil && strings.Contains("\n"+defaults+"\n", "\nIPV6=yes\n")
	pong, e := r(ctx, "jail-ping")
	d.Fail2ban = e == nil && strings.Contains(pong, "pong")
	switch {
	case !d.Apache:
		return errors.New("apache2ctl configtest")
	case !d.UFW:
		return errors.New("UFW")
	case !d.IPv6:
		return errors.New("UFW IPv6")
	case !d.Fail2ban:
		return errors.New("Fail2ban ping")
	}
	return nil
}

func diagnose(ctx context.Context, mode string, direct bool) Diagnostic {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d := Diagnostic{Mode: mode, Direct: direct}
	_ = d.remote(ctx, run, readInclude)
	_ = d.services(ctx, run, read)
	return d
}
