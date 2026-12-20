package webapp

import (
	"html"
	"net/http"
	"strings"

	"aegisadmin/backend/internal/i18n"
)

// Only public guide paths are sent to the documentation site.
// Keep in sync with documentation/site/pages.json (checked in tests).
var guidePaths = map[string]struct{ fr, en string }{
	"dashboard":     {"supervision/tableau-de-bord", "monitoring/dashboard"},
	"processes":     {"supervision/processus", "monitoring/processes"},
	"storage":       {"supervision/stockage", "monitoring/storage"},
	"services":      {"supervision/services", "monitoring/services"},
	"cron":          {"supervision/cron", "monitoring/cron"},
	"network":       {"supervision/reseau", "monitoring/network"},
	"apache":        {"serveurs/apache", "servers/apache"},
	"certbot":       {"serveurs/certificats", "servers/certificates"},
	"php":           {"serveurs/php", "servers/php"},
	"mysql":         {"serveurs/mysql", "servers/mysql"},
	"tor":           {"serveurs/tor", "servers/tor"},
	"fail2ban":      {"securite/fail2ban", "security/fail2ban"},
	"honeypots":     {"securite/pots-de-miel", "security/honeypots"},
	"firewall":      {"securite/pare-feu", "security/firewall"},
	"users":         {"aegisadmin/utilisateurs", "aegisadmin/users"},
	"modules":       {"aegisadmin/modules", "aegisadmin/modules"},
	"setting":       {"aegisadmin/parametres", "aegisadmin/settings"},
	"logs":          {"maintenance/journaux", "maintenance/logs"},
	"updates":       {"maintenance/mises-a-jour", "maintenance/updates"},
	"configuration": {"maintenance/configuration", "maintenance/configuration"},
	"about":         {"a-propos", "about"},
	"account":       {"compte", "account"},
	"backups":       {"supervision/sauvegardes", "monitoring/backups"},
}

// Topics are chosen by the handler, never derived from a request URL.
func guideURL(lang, topic string) string {
	key, section, _ := strings.Cut(topic, "#")
	paths, ok := guidePaths[key]
	if !ok {
		return ""
	}
	path := paths.fr
	if lang == "en" {
		path = paths.en
	} else {
		lang = "fr"
	}
	link := "https://doc.aegisadmin.fr/" + lang + "/" + path + "/"
	if section != "" {
		link += "#" + section
	}
	return link
}

func guideLink(lang, topic, label string) string {
	url := guideURL(lang, topic)
	if url == "" {
		return ""
	}
	class := "guide-link"
	if label == "documentation" {
		class += " secondary-link"
	}
	return `<a class="` + class + `" href="` + html.EscapeString(url) + `" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">` +
		html.EscapeString(i18n.Text(lang, "help."+label)) + ` <span aria-hidden="true">↗</span><span class="guide-new-tab"> (` + html.EscapeString(i18n.Text(lang, "help.newTab")) + `)</span></a>`
}

func writeModuleHTML(w http.ResponseWriter, page string, status int, lang, topic string) {
	const actions = `<div class="header-actions">`
	page = strings.Replace(page, actions, actions+guideLink(lang, topic, "documentation"), 1)
	writeHTML(w, page, status)
}
