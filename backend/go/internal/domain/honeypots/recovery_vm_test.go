//go:build honeypotvm

package honeypots

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Run only inside the disposable initramfs. BusyBox is PID 1, so use
// Apache and Fail2ban service commands directly instead of systemctl.
func TestGuestRecovery(t *testing.T) {
	b, e := os.ReadFile("/proc/cmdline")
	if e != nil || !strings.Contains(" "+strings.TrimSpace(string(b))+" ", " aegis.vm=rollback ") {
		t.Skip("requires rollback VM")
	}
	runGuest := func(ctx context.Context, key operation) (string, error) {
		args := commands[key]
		switch key {
		case "apache-reload":
			args = []string{"/usr/sbin/apache2ctl", "-k", "graceful"}
		case "apache-state":
			return "active", nil
		case "jail-state":
			if exec.CommandContext(ctx, "/usr/bin/fail2ban-client", "ping").Run() == nil {
				return "active", nil
			}
			return "failed", nil
		case "jail-ping":
			args = []string{"/usr/bin/fail2ban-client", "ping"}
		case "jail-start":
			args = []string{"/usr/bin/fail2ban-client", "-x", "start"}
		}
		if len(args) == 0 {
			t.Fatal(key)
		}
		out, e := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		t.Log(key, string(out), e)
		return string(out), e
	}
	probe := func(want int) bool {
		client := http.Client{Timeout: 2 * time.Second}
		for i := 0; i < 30; i++ {
			req, _ := http.NewRequest("GET", "http://127.0.0.1/.env", nil)
			req.Close = true
			resp, e := client.Do(req)
			if e == nil {
				resp.Body.Close()
				if resp.StatusCode == want {
					t.Log("HTTP", want)
					return true
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}
	ctx := context.Background()
	if !probe(404) {
		t.Fatal("baseline")
	}
	c := Defaults()
	c.Mode = "protect"
	c.Traps[0].Active = true
	files, e := c.Files(nil)
	if e != nil {
		t.Fatal(e)
	}
	old, e := read(jail)
	if e != nil || old == "" {
		t.Fatal(e)
	}
	changes := []change{{apache, "", files[apache]}, {enabled, "", files[enabled]}, {jail, old, strings.Replace(old, "maxretry = 1", "maxretry = 7", 1)}, {state, "", "unexpected"}}
	killed := false
	err := transaction(ctx, changes, true, true, write, func(ctx context.Context, k operation) (string, error) {
		if k == "jail-reload" && !killed {
			if !probe(403) {
				return "", fmt.Errorf("candidate not loaded")
			}
			pidData, e := os.ReadFile("/run/fail2ban/fail2ban.pid")
			if e != nil {
				return "", e
			}
			pid, e := strconv.Atoi(strings.TrimSpace(string(pidData)))
			if e != nil || pid <= 1 {
				return "", fmt.Errorf("invalid pid")
			}
			if e = syscall.Kill(pid, syscall.SIGKILL); e != nil {
				return "", e
			}
			killed = true
			time.Sleep(200 * time.Millisecond)
		}
		return runGuest(ctx, k)
	})
	t.Log("transaction error", err)
	if err == nil || !killed {
		t.Fatal("missing service failure")
	}
	for _, x := range changes {
		v, e := read(x.path)
		if e != nil || v != x.before {
			t.Fatal(x.path, e)
		}
	}
	if !probe(404) {
		t.Fatal("HTTP rollback failed")
	}
	data, e := exec.Command("/usr/bin/fail2ban-client", "get", prefix+"critical", "maxretry").CombinedOutput()
	if e != nil || strings.TrimSpace(string(data)) != "1" {
		t.Fatalf("jail not restored: %s %v", data, e)
	}
}
