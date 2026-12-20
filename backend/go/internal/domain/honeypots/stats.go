package honeypots

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

type Event struct {
	At                    time.Time
	Level, IP, Host, Path string
}
type Hit struct {
	Count int
	Last  time.Time
}
type Stats struct {
	Day, Week, Month, Distinct int
	Days                       [30]int
	Levels                     map[string]int
	Hits                       []Hit
	Recent, Bans               []Event
	Top, Repeat                []string
	Partial                    bool
}

var banLine = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d).*\[aegisadmin-honeypot-(critical|high|low)\]\s+(Ban|Unban|Restore Ban|Reban) (\S+)`)

func parse(line, l string) (Event, bool) {
	var v Event
	var e error
	if l == "" {
		m := banLine.FindStringSubmatch(line)
		if m == nil {
			return v, false
		}
		v.At, e = time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local)
		v.Level = m[2]
		v.Path = m[3]
		v.IP = m[4]
	} else {
		a := strings.Fields(line)
		if len(a) != 6 || a[2] != "observe" && !strings.HasPrefix(a[2], "protect-") {
			return v, false
		}
		v.At, e = time.Parse("[02/Jan/2006:15:04:05 -0700]", a[0]+" "+a[1])
		v.Level = l
		v.IP = a[3]
		v.Host = a[4]
		v.Path = a[5]
	}
	_, err := netip.ParseAddr(v.IP)
	return v, e == nil && err == nil
}

const limit = 2 << 20

func scan(path string, budget *int64, consume func(string)) bool {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return false
	}
	if e != nil {
		return true
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || *budget <= 0 {
		return true
	}
	n := min(int64(limit), *budget)
	var r io.Reader = f
	partial := false
	if strings.HasSuffix(path, ".gz") {
		gz, e := gzip.NewReader(io.LimitReader(f, n))
		if e != nil {
			return true
		}
		defer gz.Close()
		r = gz
	} else if st.Size() > n {
		if _, e = f.Seek(-n, io.SeekEnd); e != nil {
			return true
		}
		partial = true
	}
	lr := &io.LimitedReader{R: r, N: n}
	s := bufio.NewScanner(lr)
	if partial {
		s.Scan()
	}
	for s.Scan() {
		if lr.N > 0 && len(s.Bytes()) < 2048 {
			consume(s.Text())
		} else {
			partial = true
		}
	}
	*budget -= n - lr.N
	return partial || lr.N == 0 || s.Err() != nil
}
func latest(a []Event, v Event) []Event {
	i := sort.Search(len(a), func(i int) bool { return !a[i].At.After(v.At) })
	if i >= 50 {
		return a
	}
	a = append(a, Event{})
	copy(a[i+1:], a[i:])
	a[i] = v
	return a[:min(len(a), 50)]
}
func statistics(c Config, now time.Time, base, fail string) Stats {
	s := Stats{Hits: make([]Hit, len(c.Traps)), Levels: map[string]int{}}
	ips := map[string]bool{}
	paths := map[string]int{}
	bans := map[string]int{}
	for _, l := range []string{"critical", "high", "low", ""} {
		path := base + l + ".log"
		if l == "" {
			path = fail
		}
		budget := int64(6 << 20)
		for i := 0; i <= 31; i++ {
			suffix := ""
			if i > 0 {
				suffix = fmt.Sprint(".", i)
			}
			for _, ext := range []string{"", ".gz"} {
				partial := scan(path+suffix+ext, &budget, func(line string) {
					v, ok := parse(line, l)
					age := now.Sub(v.At)
					if !ok || age < 0 || age >= 720*time.Hour {
						return
					}
					if l == "" {
						if v.Path == "Ban" || v.Path == "Reban" {
							bans[v.IP]++
						}
						s.Bans = latest(s.Bans, v)
						return
					}
					s.Month++
					if age < 24*time.Hour {
						s.Day++
					}
					if age < 168*time.Hour {
						s.Week++
					}
					s.Days[29-int(age/(24*time.Hour))]++
					ips[v.IP] = true
					paths[v.Path]++
					s.Levels[l]++
					s.Recent = latest(s.Recent, v)
					for j, t := range c.Traps {
						if matches(t.Path, v.Path) && common(t.Hosts, v.Host) {
							s.Hits[j].Count++
							if v.At.After(s.Hits[j].Last) {
								s.Hits[j].Last = v.At
							}
						}
					}
				})
				s.Partial = s.Partial || partial
			}
		}
	}
	s.Distinct = len(ips)
	s.Top = ranking(paths, 1)
	s.Repeat = ranking(bans, 2)
	return s
}

func ranking(paths map[string]int, minimum int) []string {
	var top []string
	for p := range paths {
		if paths[p] >= minimum {
			top = append(top, p)
		}
	}
	sort.Slice(top, func(i, j int) bool {
		a, b := top[i], top[j]
		if paths[a] == paths[b] {
			return a < b
		}
		return paths[a] > paths[b]
	})
	top = top[:min(10, len(top))]
	for i, p := range top {
		top[i] = fmt.Sprintf("%d × %s", paths[p], p)
	}
	return top
}
