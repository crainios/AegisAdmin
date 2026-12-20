package webapp

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"aegisadmin/backend/internal/authstore"
	"aegisadmin/backend/internal/websession"
)

func TestGuideCatalog(t *testing.T) {
	raw, err := os.ReadFile("../../../../documentation/site/pages.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog []struct {
		Key    string
		FR, EN []string
	}
	if err = json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range catalog {
		if p.Key == "installation" || p.Key == "index" {
			continue
		}
		found := false
		for key, paths := range guidePaths {
			if paths.fr != p.FR[2] || paths.en != p.EN[2] {
				continue
			}
			found = true
			seen[key] = true
			for _, lang := range []string{"fr", "en"} {
				filename := key
				if key == "setting" {
					filename = "settings"
				}
				if key == "account" {
					filename = "account-password"
				}
				if key == "backups" {
					continue
				}
				page, e := embeddedAssets.ReadFile("assets/" + filename + ".html")
				if e != nil {
					t.Fatal(e)
				}
				w := httptest.NewRecorder()
				writeModuleHTML(w, string(page), 200, lang, key)
				header, _, _ := strings.Cut(w.Body.String(), "</header>")
				if strings.Count(header, guideLink(lang, key, "documentation")) != 1 {
					t.Errorf("%s %s header", key, lang)
				}
			}
		}
		if !found {
			t.Error("missing guide:", p.Key)
		}
	}
	if len(seen) != 23 || len(guidePaths) != len(seen) {
		t.Fatal(seen)
	}
	if guideURL("es", "apache") != "https://doc.aegisadmin.fr/fr/serveurs/apache/" || guideURL("fr", "unknown") != "" {
		t.Error("invalid fallback")
	}
}

func TestGuideProfileLanguage(t *testing.T) {
	for _, lang := range []string{"en", "fr"} {
		users := &fakeLoginUsers{language: lang, user: authstore.User{ID: 1, Login: "root", Type: "root", Status: "active", AuthVersion: 1}}
		d := testDependencies(t, users)
		d.Honeypots = hpFake{}
		session, err := d.Sessions.Create(websession.StateAuthenticated, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		handler := Handler(d)
		for _, key := range []string{"dashboard", "storage", "services", "processes", "apache", "php", "mysql", "tor", "network", "fail2ban", "firewall", "logs", "cron", "about", "honeypots", "account"} {
			path := "/" + key
			if key == "dashboard" {
				path = "/go/dashboard"
			}
			if key == "account" {
				path = "/go/account/password"
			}
			r := httptest.NewRequest("GET", path+"?private=secret-value", nil)
			r.AddCookie(websession.Cookie(session.ID))
			if lang == "en" {
				r.Header.Set("Accept-Language", "fr")
			} else {
				r.Header.Set("Accept-Language", "en")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, `href="`+guideURL(lang, key)+`" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer"`) {
				t.Errorf("%s %s code %d %.100s", lang, key, w.Code, body)
			}
			if key == "honeypots" && !strings.Contains(body, guideURL(lang, "honeypots#diagnostic")) {
				t.Error("diagnostic help missing")
			}
		}
	}
}
