package honeypots

import (
	"aegisadmin/backend/internal/api"
	webserver "aegisadmin/backend/internal/domain/apache"
	"aegisadmin/backend/internal/protocol"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type Handler struct{ mu sync.Mutex }

func New() *Handler { return &Handler{} }

type Snapshot struct {
	Analysis          *Analysis
	Automatic         []string
	Administrator     []string
	ExemptionsChanged bool
	Config            Config
	Stats             Stats
	Preview           map[string]string
	Conflicts         []string
	Diagnostic        Diagnostic
	Active            int
}

func (h *Handler) Handle(ctx context.Context, command string, args []string) protocol.Reply {
	h.mu.Lock()
	defer h.mu.Unlock()
	result, e := handle(ctx, command, args)
	if command == "apply" {
		actor := ""
		if len(args) == 2 && len(args[1]) < 40 {
			actor = args[1]
		}
		log.Printf("honeypots apply user=%q error=%v", actor, e)
	}
	if e != nil {
		code := "HONEYPOTS"
		switch {
		case errors.Is(e, errIncludes):
			code = "HP_INCLUDES"
		case errors.Is(e, errRemoteIP):
			code = "HP_REMOTEIP"
		case errors.Is(e, errModules):
			code = "HP_MODULES"
			if errors.Is(e, context.DeadlineExceeded) {
				code = "HP_MODULES_TIMEOUT"
			}
		}
		return protocol.Reply{ExitCode: 2, Response: api.Failure(code, e.Error())}
	}
	return protocol.Reply{Response: api.Success(map[string]any{"snapshot": result})}
}
func handle(ctx context.Context, cmd string, args []string) (Snapshot, error) {
	var s Snapshot
	old, raw, e := current()
	if e != nil {
		return s, e
	}
	c := old.Config
	switch cmd {
	case "status", "analyze":
		if len(args) != 0 {
			return s, errors.New("arguments")
		}
	case "preview", "apply":
		if len(args) != 2 || len(args[0]) > 128<<10 {
			return s, errors.New("arguments")
		}
		c = Config{}
		d := json.NewDecoder(strings.NewReader(args[0]))
		d.DisallowUnknownFields()
		if e = d.Decode(&c); e != nil || !json.Valid([]byte(args[0])) || c.Revision != old.Config.Revision {
			return s, errors.New("revision / JSON")
		}
		if e = c.Validate(); e != nil {
			return s, e
		}
		c.Revision++
	default:
		return s, errors.New("command")
	}
	automatic, admin, err := trusted()
	s.Automatic = automatic
	s.Administrator = admin
	ips := append(slices.Clone(automatic), admin...)
	s.ExemptionsChanged = old.Config.Mode == "protect" && !sameExemptions(ips, old.Trusted)
	if cmd != "apply" {
		s.Diagnostic = diagnose(ctx, old.Config.Mode, err == nil)
	}
	if cmd == "analyze" {
		report := analyze(ctx, filepath.Dir(logs), apacheSites(ctx), c, time.Now())
		s.Analysis = &report
	}
	if cmd == "apply" || cmd == "preview" {
		files, e := c.Files(ips)
		if e != nil {
			return s, e
		}
		if cmd == "apply" {
			if c.Mode == "protect" && err != nil {
				return s, err
			}
			return s, apply(ctx, old, raw, record{c, ips}, files)
		}
		s.Preview = files
		c.Revision--
	}
	s.Config = c
	roots := map[string]string{"": "/var/www/html"}
	if cmd == "preview" && c.Mode != "off" {
		if data, err := webserver.NewLinuxBackend().Execute(ctx, "vhosts", ""); err == nil {
			hosts, _ := data["virtual_hosts"].([]map[string]any)
			for _, h := range hosts {
				name, _ := h["server_name"].(string)
				root, _ := h["document_root"].(string)
				if filepath.IsAbs(root) {
					roots[name] = root
				}
			}
		}
	}
	for _, t := range c.Traps {
		if t.Active {
			s.Active++
			// Routes handled by a front controller need manual review as well.
			exists := false
			if cmd == "preview" {
				for host, root := range roots {
					if !common(t.Hosts, host) {
						continue
					}
					if _, err := os.Lstat(filepath.Join(root, strings.TrimSuffix(t.Path, "*"))); err == nil {
						exists = true
						break
					}
				}
			}
			if exists || t.Group == "WordPress" || t.Group == "Joomla" || t.Group == "Drupal" || t.Group == "Laravel" || strings.HasSuffix(t.Path, "*") {
				s.Conflicts = append(s.Conflicts, t.Path)
			}
		}
	}
	s.Stats = statistics(c, time.Now(), logs, "/var/log/fail2ban.log")
	return s, nil
}

// Interface enumeration may change order without changing any exemptions.
func sameExemptions(a, b []string) bool {
	sorted := func(values []string) []string {
		copy := slices.Clone(values)
		slices.Sort(copy)
		return slices.Compact(copy)
	}
	return slices.Equal(sorted(a), sorted(b))
}
