package webapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	hp "aegisadmin/backend/internal/domain/honeypots"
	"aegisadmin/backend/internal/i18n"
	"aegisadmin/backend/internal/protocol"
	"aegisadmin/backend/internal/webfail2ban"
)

type hpPage struct {
	hp.Snapshot
	Token, BanCount, Payload string
	Edit, Previewing, Saved  bool
	Levels, Groups           []string
	Peak                     int
}

func hpForm(v url.Values) hp.Config {
	number := func(key string) int {
		n, e := strconv.Atoi(v.Get(key))
		if e != nil {
			return -1
		}
		return n
	}
	c := hp.Config{Mode: v.Get("mode"), Allow: v.Get("allow"), Revision: number("revision"), Policies: map[string]hp.Policy{}}
	for _, l := range hp.Levels {
		c.Policies[l] = hp.Policy{Attempts: number(l + "attempts"), Window: number(l + "window"), Duration: number(l + "duration"), Factor: number(l + "factor"), Maximum: number(l + "maximum"), Progressive: v.Has(l + "progressive")}
	}
	for _, i := range v["row"] {
		if v.Has(i + "remove") {
			continue
		}
		group := v.Get(i + "group")
		if group == "" {
			group = strings.TrimSpace(v.Get(i + "customGroup"))
		}
		c.Traps = append(c.Traps, hp.Trap{Path: v.Get(i + "path"), Hosts: strings.TrimSpace(v.Get(i + "hosts")), Description: v.Get(i + "description"), Level: v.Get(i + "level"), Group: group, Active: v.Has(i + "active")})
	}
	return c
}
func hpBanned(b webfail2ban.Backend) string {
	seen := map[string]bool{}
	for _, l := range hp.Levels {
		reply, e := b.Execute(protocol.Request{Domain: "fail2ban", Command: "jail", Arguments: []string{"aegisadmin-honeypot-" + l}})
		if e != nil || !reply.Response.Success || reply.Response.Data == nil {
			return "—"
		}
		raw, _ := json.Marshal((*reply.Response.Data)["status"])
		var jail webfail2ban.Jail
		if json.Unmarshal(raw, &jail) != nil || jail.BannedIPs == nil {
			return "—"
		}
		for _, ip := range jail.BannedIPs {
			seen[ip] = true
		}
	}
	return strconv.Itoa(len(seen))
}
func (a *application) honeypots(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.authenticatedUser(w, r)
	if !ok {
		return
	}
	level, granted, ok := a.modulePermission(w, r, user, "honeypots")
	if !ok {
		return
	}
	edit := level == "modify"
	if !granted || r.Method == http.MethodPost && !edit {
		http.Error(w, "403", 403)
		return
	}
	lang := a.languageForUser(r.Context(), user.ID)
	tr := func(k string) string { return i18n.Text(lang, "hp."+k) }
	q := protocol.Request{Domain: "honeypots", Command: "status"}
	if r.Method == http.MethodGet && r.URL.Query().Get("analysis") == "1" {
		q.Command = "analyze"
	}
	page := hpPage{Token: session.CSRFToken, Edit: edit, Levels: hp.Levels, Peak: 1, BanCount: "—", Saved: r.URL.Query().Get("saved") == "1"}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		if r.ParseForm() != nil || !a.dependencies.Sessions.ValidateCSRF(session.ID, r.PostForm.Get("_token")) {
			http.Error(w, "400", 400)
			return
		}
		q.Command = r.PostForm.Get("command")
		switch q.Command {
		case "preview":
			data, _ := json.Marshal(hpForm(r.PostForm))
			page.Payload = string(data)
			page.Previewing = true
		case "apply":
			page.Payload = r.PostForm.Get("payload")
		default:
			http.Error(w, "400", 400)
			return
		}
		q.Arguments = []string{page.Payload, fmt.Sprint(user.ID)}
	}
	b := a.dependencies.Honeypots
	if b == nil {
		http.Error(w, tr("error"), 503)
		return
	}
	reply, e := b.Execute(q)
	if e != nil {
		http.Error(w, tr("error"), 503)
		return
	}
	if !reply.Response.Success || reply.Response.Data == nil {
		msg := tr("error")
		if reply.Response.Error != nil {
			switch reply.Response.Error.Code {
			case "HP_INCLUDES", "HP_REMOTEIP", "HP_MODULES", "HP_MODULES_TIMEOUT":
				msg = tr(reply.Response.Error.Code)
				// Configuration can change between preview and application.
				writeHTML(w, `<!doctype html><html lang="`+lang+`"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>`+template.HTMLEscapeString(tr("title"))+`</title><link rel="stylesheet" href="/assets/app.css"></head><body class="dashboard-body"><main class="dashboard-shell"><article class="content-card"><h1>`+template.HTMLEscapeString(tr("title"))+`</h1><p role="alert">`+template.HTMLEscapeString(msg)+`</p>`+guideLink(lang, "honeypots#diagnostic", "diagnostic")+`<p><a class="secondary-link" href="/honeypots">`+template.HTMLEscapeString(tr("title"))+`</a></p></article></main></body></html>`, http.StatusUnprocessableEntity)
				return
			default:
				msg += " · " + reply.Response.Error.Message
			}
		}
		http.Error(w, msg, 422)
		return
	}
	if q.Command == "apply" {
		http.Redirect(w, r, "/honeypots?saved=1", 303)
		return
	}
	raw, _ := json.Marshal((*reply.Response.Data)["snapshot"])
	if json.Unmarshal(raw, &page.Snapshot) != nil || len(page.Stats.Hits) != len(page.Config.Traps) {
		http.Error(w, tr("error"), 503)
		return
	}
	if page.Config.Mode == "protect" && !page.Previewing {
		page.BanCount = hpBanned(b)
	}
	seen := make(map[string]bool)
	for _, trap := range append(hp.Defaults().Traps, page.Config.Traps...) {
		if trap.Group != "" && !seen[trap.Group] {
			page.Groups = append(page.Groups, trap.Group)
			seen[trap.Group] = true
		}
	}
	for _, v := range page.Stats.Days {
		page.Peak = max(page.Peak, v)
	}
	funcs := template.FuncMap{"tr": tr,
		"diagnosticHelp": func() template.HTML { return template.HTML(guideLink(lang, "honeypots#diagnostic", "diagnostic")) },
		"analysisHelp":   func() template.HTML { return template.HTML(guideLink(lang, "honeypots#analyse", "analysis")) },
		"stamp": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		}, "height": func(n int) int { return max(1, n*90/page.Peak) }, "top": func(n int) int { return 90 - max(1, n*90/page.Peak) }, "left": func(i int) int { return i * 10 }}
	t, e := template.New("hp").Funcs(funcs).Parse(i18n.Localize(a.honeypotsPage, lang))
	var out bytes.Buffer
	if e != nil || t.Execute(&out, page) != nil {
		http.Error(w, tr("error"), 500)
		return
	}
	writeModuleHTML(w, out.String(), 200, lang, "honeypots")
}
