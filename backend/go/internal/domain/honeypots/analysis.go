package honeypots

import (
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	webserver "aegisadmin/backend/internal/domain/apache"
)

type Analysis struct {
	Files, Requests, Missing, Ignored int
	Partial                           bool
	Suggestions                       []Suggestion
}
type Suggestion struct {
	Host, Path      string
	Count, Distinct int
	Last            time.Time
}
type accessKey struct{ host, path string }
type sample struct {
	Hit
	clients  map[netip.Addr]struct{}
	answered bool
}

// Apache combined and Debian vhost_combined. Never inspect the referrer or query.
var accessLine = regexp.MustCompile(`^(?:([^ ]+):[0-9]+ )?([^ ]+) [^ ]+ [^ ]+ \[([^\]]+)\] "[A-Z]+ ([^ ?"]+)(?:\?[^ "]+|\?)? HTTP/[0-9.]+" ([0-9]{3}) `)
var accessFile = regexp.MustCompile(`^([a-zA-Z0-9_.-]*access[a-zA-Z0-9_.-]*\.log)(?:\.([1-7])(?:\.gz)?)?$`)

func apacheSites(ctx context.Context) map[string]string {
	names := map[string]string{}
	data, err := webserver.NewLinuxBackend().Execute(ctx, "sites", "")
	if err != nil {
		return names
	}
	sites, _ := data["sites"].([]map[string]any)
	for _, site := range sites {
		hosts, _ := site["server_names"].([]string)
		filename, _ := site["filename"].(string)
		if site["enabled"] == true && len(hosts) == 1 {
			names[strings.TrimSuffix(filename, ".conf")+"-access.log"] = hosts[0]
		}
	}
	return names
}

func analyze(ctx context.Context, dir string, names map[string]string, c Config, now time.Time) Analysis {
	var a Analysis
	d, err := os.Open(dir)
	if err != nil {
		a.Partial = true
		return a
	}
	defer d.Close()
	entries, err := d.ReadDir(2049)
	if len(entries) > 2048 || err != nil && err != io.EOF {
		a.Partial = true
	}
	type source struct{ name, host, rotation string }
	var files []source
	for _, entry := range entries {
		m := accessFile.FindStringSubmatch(entry.Name())
		if m != nil {
			files = append(files, source{entry.Name(), names[m[1]], m[2]})
		}
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].rotation != files[j].rotation {
			return files[i].rotation < files[j].rotation
		}
		return files[i].name < files[j].name
	})
	samples := map[accessKey]*sample{}
	budget := int64(16 << 20)
	for _, f := range files {
		if budget <= 0 || a.Files >= 64 || ctx.Err() != nil {
			a.Partial = true
			break
		}
		a.Files++
		partial := scan(filepath.Join(dir, f.name), &budget, func(line string) {
			m := accessLine.FindStringSubmatch(line)
			if m == nil {
				a.Ignored++
				return
			}
			at, e := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
			ip, err := netip.ParseAddr(m[2])
			if e != nil || err != nil || ip.Zone() != "" {
				a.Ignored++
				return
			}
			if at.After(now) || at.Before(now.Add(-7*24*time.Hour)) {
				return
			}
			a.Requests++
			if m[5] == "404" {
				a.Missing++
			}
			if !validPath(m[4]) || strings.Contains(m[4], "*") {
				return
			}
			host := strings.ToLower(m[1])
			if host == "" {
				host = strings.ToLower(f.host)
			}
			if len(host) > 253 {
				host = ""
			}
			for _, label := range strings.Split(host, ".") {
				if !hostRE.MatchString(label) {
					host = ""
					break
				}
			}
			k := accessKey{host, m[4]}
			s := samples[k]
			if s == nil {
				if len(samples) >= 20000 {
					a.Partial = true
					return
				}
				s = &sample{}
				samples[accessKey{strings.Clone(host), strings.Clone(m[4])}] = s
			}
			if m[5] != "404" {
				s.answered = true
				return
			}
			if s.clients == nil {
				s.clients = map[netip.Addr]struct{}{}
			}
			s.clients[ip.Unmap()] = struct{}{}
			s.Count++
			if at.After(s.Last) {
				s.Last = at
			}
		})
		a.Partial = a.Partial || partial
	}
outer:
	for k, s := range samples {
		if s.answered || s.Count < 3 {
			continue
		}
		for _, t := range c.Traps {
			if matches(t.Path, k.path) && common(t.Hosts, k.host) {
				continue outer
			}
		}
		a.Suggestions = append(a.Suggestions, Suggestion{k.host, k.path, s.Count, len(s.clients), s.Last})
	}
	sort.Slice(a.Suggestions, func(i, j int) bool {
		x, y := a.Suggestions[i], a.Suggestions[j]
		if x.Distinct != y.Distinct {
			return x.Distinct > y.Distinct
		}
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		if x.Host != y.Host {
			return x.Host < y.Host
		}
		return x.Path < y.Path
	})
	a.Suggestions = a.Suggestions[:min(30, len(a.Suggestions))]
	return a
}
