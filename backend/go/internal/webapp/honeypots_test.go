package webapp

import (
	"aegisadmin/backend/internal/api"
	"aegisadmin/backend/internal/authstore"
	hp "aegisadmin/backend/internal/domain/honeypots"
	"aegisadmin/backend/internal/protocol"
	"aegisadmin/backend/internal/websession"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type hpFake struct{}

func (hpFake) Execute(q protocol.Request) (protocol.Reply, error) {
	if q.Domain == "fail2ban" {
		return protocol.Reply{Response: api.Success(map[string]any{"status": map[string]any{"banned_ips": []string{"2001:db8::1"}}})}, nil
	}
	var report *hp.Analysis
	if q.Command == "analyze" {
		report = &hp.Analysis{Files: 1, Suggestions: []hp.Suggestion{{Host: "example.org", Path: "/.htpasswd", Count: 4}, {Path: "/unknown", Count: 3}}}
	}
	c := hp.Defaults()
	diag := hp.Diagnostic{Mode: "observe", Module: "loaded", Rewrite: "clear", Files: 17, Direct: true, Apache: true, UFW: true, IPv6: true, Fail2ban: true}
	if q.Command == "preview" {
		c.Mode = "protect"
		diag.Rewrite = "detected"
	}
	c.Allow = "198.51.100.10"
	c.Traps[0].Description = "<script>alert(1)</script>"
	return protocol.Reply{Response: api.Success(map[string]any{"snapshot": hp.Snapshot{Diagnostic: diag, Analysis: report, Automatic: []string{"127.0.0.0/8"}, Administrator: []string{"2001:db8::/32"}, Config: c, Stats: hp.Stats{Hits: make([]hp.Hit, len(c.Traps))}}})}, nil
}
func TestHoneypotsRights(t *testing.T) {
	users := &fakeLoginUsers{user: authstore.User{ID: 19, Login: "operator", Type: "user", Status: "active", AuthVersion: 1}}
	d := testDependencies(t, users)
	d.Honeypots = hpFake{}
	session, e := d.Sessions.Create(websession.StateAuthenticated, 19, 1)
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range []struct {
		method, token, role string
		code                int
	}{{"GET", "", "user", 403}, {"POST", session.CSRFToken, "user", 403}, {"GET", "", "root", 200}, {"POST", "bad", "root", 400}, {"POST", session.CSRFToken, "root", 200}} {
		users.user.Type = item.role
		r := httptest.NewRequest(item.method, "/honeypots?analysis=1", strings.NewReader(url.Values{"_token": {item.token}, "command": {"preview"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(websession.Cookie(session.ID))
		w := httptest.NewRecorder()
		Handler(d).ServeHTTP(w, r)
		if item.code == 200 {
			body := w.Body.String()
			if !strings.Contains(body, `id="hp-diagnostic"`) || !strings.Contains(body, "17</dd>") || strings.Contains(body, "hp.loaded") {
				t.Fatal("diagnostic missing")
			}
			if item.method == "POST" && (strings.Contains(body, `value="apply"`) || !strings.Contains(body, "RemoteIP")) {
				t.Fatal("unsafe preview")
			}
			if item.method == "GET" && (!strings.Contains(body, `data-hp-draft="/.htpasswd" data-host="example.org"`) || strings.Contains(body, `data-hp-draft="/unknown"`)) {
				t.Fatal("unsafe or missing draft")
			}
			_, sources, found := strings.Cut(body, `class="hp-allow-sources"`)
			sources, _, _ = strings.Cut(sources, `class="hp-allow"`)
			if !found || !strings.Contains(sources, "127.0.0.0/8") || !strings.Contains(sources, "2001:db8::/32") || strings.Contains(sources, "<input") || strings.Contains(sources, "<textarea") || !strings.Contains(body, ">198.51.100.10</textarea>") {
				t.Fatal("allowlist sources not separated")
			}
		}
		if w.Code != item.code || strings.Contains(w.Body.String(), "<script>alert") || item.code == 200 && !strings.Contains(w.Body.String(), "wp-login.php") {
			t.Fatalf("%v %d %.150s", item, w.Code, w.Body.String())
		}
	}
	if hpBanned(hpFake{}) != "1" {
		t.Fatal("duplicate ban")
	}
}
