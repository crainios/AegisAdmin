package honeypots

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type operation string

var commands = map[operation][]string{
	"apache-state":  {"/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "apache2.service"},
	"jail-state":    {"/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "fail2ban.service"},
	"apache-start":  {"/usr/bin/systemctl", "start", "apache2.service"},
	"jail-start":    {"/usr/bin/systemctl", "start", "fail2ban.service"},
	"jail-ping":     {"/usr/bin/fail2ban-client", "ping"},
	"apache-test":   {"/usr/sbin/apache2ctl", "configtest"},
	"apache-reload": {"/usr/bin/systemctl", "reload", "apache2.service"},
	"includes":      {"/usr/sbin/apache2ctl", "-t", "-D", "DUMP_INCLUDES"},
	"modules":       {"/usr/sbin/apache2ctl", "-M"},
	"hosts":         {"/usr/sbin/apache2ctl", "-S"},
	"jail-test":     {"/usr/bin/fail2ban-client", "-t"},
	"jail-reload":   {"/usr/bin/fail2ban-client", "reload"},
	"ufw":           {"/usr/sbin/ufw", "status"},
}

type runner func(context.Context, operation) (string, error)

func run(ctx context.Context, key operation) (string, error) {
	args, ok := commands[key]
	if !ok {
		return "", errors.New("command")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	b, e := cmd.CombinedOutput()
	if e != nil && ctx.Err() != nil {
		e = ctx.Err()
	}
	if e != nil {
		return "", fmt.Errorf("%s: %w", key, e)
	}
	return string(b), nil
}

// Only operate under root-controlled directories. No symlinks, writable
// ancestors, device files or multiply linked targets.
func check(path string) error {
	for p := path; p != "/"; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		st := s.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || s.Mode()&0022 != 0 || p != path && !s.IsDir() || p == path && (!s.Mode().IsRegular() || st.Nlink != 1) {
			return fmt.Errorf("unsafe %s", p)
		}
	}
	return nil
}
func read(path string) (string, error) { return readChecked(path, false) }
func readChecked(path string, allowEmpty bool) (string, error) {
	if e := check(path); e != nil {
		return "", e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(e) && !allowEmpty {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 2<<20))
	if (!allowEmpty && len(b) == 0) || len(b) >= 2<<20 {
		return "", fmt.Errorf("invalid size %s", path)
	}
	return string(b), e
}
func write(path, body string) error {
	if e := check(path); e != nil {
		return e
	}
	if body == "" {
		e := os.Remove(path)
		if os.IsNotExist(e) {
			return nil
		}
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".hp-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(body)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}

const topology = "/etc/aegisadmin-system/honeypots-direct"

func trusted() (ips, admin []string, err error) {
	ips = strings.Fields("127.0.0.0/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10 100.64.0.0/10")
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return ips, nil, e
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP.String())
		}
	}
	s, e := read(topology)
	if e != nil {
		return ips, nil, e
	}
	admin, err = parseAdminList(s)
	return ips, admin, err
}

func parseAdminList(s string) ([]string, error) {
	fields := strings.Fields(s)
	if len(fields) < 2 || fields[0] != "direct-only" || len(fields) > 128 {
		return nil, errors.New(topology)
	}
	for _, v := range fields[1:] {
		if !validIP(v) {
			return nil, errors.New(topology)
		}
	}
	return fields[1:], nil
}

type record struct {
	Config  Config
	Trusted []string
}

func current() (record, string, error) {
	r := record{Config: Defaults()}
	raw, e := read(state)
	if e != nil || raw == "" {
		return r, raw, e
	}
	r = record{}
	if e = json.Unmarshal([]byte(raw), &r); e != nil {
		return r, raw, e
	}
	return r, raw, r.Config.Validate()
}

func preflight(ctx context.Context, c Config, r runner) error {
	if c.Mode == "off" {
		return nil
	}
	hosts, e := r(ctx, "hosts")
	if e != nil {
		return e
	}
	for _, t := range c.Traps {
		if t.Active {
			for _, h := range strings.Fields(t.Hosts) {
				if !strings.Contains(" "+strings.Join(strings.Fields(hosts), " ")+" ", " "+h+" ") {
					return fmt.Errorf("VirtualHost %s", h)
				}
			}
		}
	}
	if c.Mode != "protect" {
		return nil
	}
	var d Diagnostic
	if err := d.remote(ctx, r, readInclude); err != nil {
		return err
	}
	return d.services(ctx, r, read)
}

type change struct{ path, before, after string }

// A reload cannot revive a crashed service. Only start a unit known to
// have been running before the transaction and now reported as failed.
// In particular, never undo an intentional stop by the administrator.
func restoreService(op operation, wasActive bool, r runner) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	_, reloadErr := r(ctx, op)
	if reloadErr == nil || !wasActive {
		return reloadErr
	}
	name := operation(strings.TrimSuffix(string(op), "-reload"))
	status, e := r(ctx, name+"-state")
	if e != nil || strings.TrimSpace(status) != "failed" {
		return errors.Join(reloadErr, e)
	}
	if _, e = r(ctx, name+"-test"); e != nil {
		return errors.Join(reloadErr, e)
	}
	if _, e = r(ctx, name+"-start"); e != nil {
		return errors.Join(reloadErr, e)
	}
	// Type=simple can report active before the Fail2ban socket is ready.
	for {
		if name == "jail" {
			_, e = r(ctx, "jail-ping")
		} else {
			status, e = r(ctx, "apache-state")
			if e == nil && strings.TrimSpace(status) != "active" {
				e = fmt.Errorf("apache2: %s", status)
			}
		}
		if e == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(reloadErr, e, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func transaction(ctx context.Context, changes []change, apacheChanged, jails bool, put func(string, string) error, r runner) (err error) {
	var done []change
	var reload []operation
	wasActive := map[operation]bool{}
	for name, needed := range map[operation]bool{"apache": apacheChanged, "jail": jails} {
		if needed {
			status, e := r(ctx, name+"-state")
			if e != nil {
				return e
			}
			wasActive[name+"-reload"] = strings.TrimSpace(status) == "active"
		}
	}
	defer func() {
		if err == nil {
			return
		}
		var restoreErr error
		for i := len(done) - 1; i >= 0; i-- {
			x := done[i]
			restoreErr = errors.Join(restoreErr, put(x.path, x.before))
		}
		if restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("incomplete file rollback: %w", restoreErr))
			return
		}
		for _, op := range reload {
			if e := restoreService(op, wasActive[op], r); e != nil {
				err = errors.Join(err, fmt.Errorf("rollback %s: %w", op, e))
			}
		}
	}()
	for _, x := range changes {
		if x.path == state || x.path == profiles && x.after == "" {
			continue
		}
		if err = put(x.path, x.after); err != nil {
			return
		}
		done = append(done, x)
	}
	for _, op := range []operation{"apache-test", "jail-test", "apache-reload", "jail-reload"} {
		if strings.HasPrefix(string(op), "apache") && !apacheChanged || strings.HasPrefix(string(op), "jail") && !jails {
			continue
		}
		if strings.HasSuffix(string(op), "reload") {
			reload = append(reload, op)
		}
		if _, err = r(ctx, op); err != nil {
			return
		}
	}
	// Keep UFW profiles until Fail2ban has removed the old jails.
	for _, x := range changes {
		if x.path == state || x.path == profiles && x.after == "" {
			if err = put(x.path, x.after); err != nil {
				return
			}
			done = append(done, x)
		}
	}
	return nil
}

// Ubuntu can allow the syslog group to write to /var/log. Pin Apache's
// private directory and create files relative to it, without following links.
func ensureLogs() error {
	dir, e := os.OpenFile("/var/log/apache2", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer dir.Close()
	st, e := dir.Stat()
	if e != nil {
		return e
	}
	if st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode()&0022 != 0 {
		return errors.New("unsafe Apache log directory")
	}
	for _, level := range Levels {
		name := prefix + level + ".log"
		fd, e := syscall.Openat(int(dir.Fd()), name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0640)
		if e == syscall.EEXIST {
			fd, e = syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		}
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), name)
		info, e := f.Stat()
		f.Close()
		if e != nil {
			return e
		}
		meta := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || meta.Uid != 0 || meta.Nlink != 1 || info.Mode()&0022 != 0 {
			return fmt.Errorf("unsafe %s", name)
		}
	}
	return nil
}
func apply(ctx context.Context, old record, raw string, next record, files map[string]string) error {
	if e := preflight(ctx, next.Config, run); e != nil {
		return e
	}
	previous, e := old.Config.Files(old.Trusted)
	if e != nil {
		return e
	}
	backup := map[string]string{state: raw}
	var changes []change
	for p := range previous {
		if _, ok := files[p]; !ok {
			files[p] = ""
		}
	}
	for path, body := range files {
		before, e := read(path)
		if e != nil {
			return e
		}
		if !matchesManagedFile(path, before, previous[path]) {
			return fmt.Errorf("conflict %s", path)
		}
		backup[path] = before
		if before != body {
			changes = append(changes, change{path, before, body})
		}
	}
	b, e := json.Marshal(backup)
	if e != nil {
		return e
	}
	if prior, e := read(state + ".bak"); e != nil {
		return e
	} else if prior != "" {
		var saved map[string]string
		if json.Unmarshal([]byte(prior), &saved) != nil {
			return errors.New("backup conflict")
		}
		if _, ok := saved[state]; !ok {
			return errors.New("backup conflict")
		}
	}
	if e = write(state+".bak", string(b)); e != nil {
		return e
	}
	if next.Config.Mode != "off" {
		if e = ensureLogs(); e != nil {
			return e
		}
	}
	b, e = json.Marshal(next)
	if e != nil {
		return e
	}
	changes = append(changes, change{state, raw, string(b)})
	return transaction(ctx, changes, len(previous)+len(files) > 0, old.Config.Mode == "protect" || next.Config.Mode == "protect", write, run)
}

// Recognize the original generated UFW action on upgrade. Only the exact
// previous file is eligible, and only if protection was already managed.
func matchesManagedFile(path, actual, expected string) bool {
	if actual == expected {
		return true
	}
	if path != actionFile || expected == "" {
		return false
	}
	return actual == strings.Replace(expected, "/usr/sbin/ufw prepend deny ", "/usr/sbin/ufw insert 1 deny ", 1)
}
