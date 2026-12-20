"""Generate the public site from the offline French guides and English articles."""
from pathlib import Path
from html import escape, unescape
import json
import re
import sys
import hashlib

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
OUT = Path(sys.argv[1])
BASE = "https://doc.aegisadmin.fr"
VERSION = "0.2.105"
SHOTS = HERE / "screenshots"
screens = json.loads((SHOTS / "index.json").read_text())
pages = json.loads((HERE / "pages.json").read_text())
icons = json.loads((HERE / "icons.json").read_text())
keys = {p["key"]: p for p in pages}
languages = ("fr", "en")


def url(page, lang):
    path = page[lang][2]
    return "/" + lang + "/" + (path + "/" if path else "")


def write(name, data):
    path = OUT / name.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8")


def asset(name, value):
    stem, suffix = name.split(".")
    stamp = hashlib.sha256(value.encode()).hexdigest()[:16]
    path = f"/assets/{stem}.{stamp}.{suffix}"
    write(path, value)
    return path


def screenshot(key, lang):
    alt, width, height = screens[key][lang]
    data = (SHOTS / f"{lang}-{key}.webp").read_bytes()
    stamp = hashlib.sha256(data).hexdigest()[:16]
    path = f"assets/{lang}-{key}.{stamp}.webp"
    (OUT / path).write_bytes(data)
    note, zoom = (("Données fictives", "Agrandir") if lang == "fr"
                  else ("Sample data", "Enlarge"))
    return (f'<figure class="screenshot"><a href="/{path}" target="_blank" rel="noopener noreferrer">'
            f'<img src="/{path}" alt="{escape(alt)}" width="{width}" height="{height}" loading="lazy" decoding="async">'
            f'<span>{zoom} ↗</span></a><figcaption>{escape(alt)} · {note}</figcaption></figure>')


def article(key, lang):
    if lang == "en":
        body = (HERE / "en" / (key + ".html")).read_text()
    else:
        source = (SOURCE / (key + ".html")).read_text()
        body = source[source.index("<h1>"):source.index('<nav class="pager">')]
    return re.sub(r'href="([a-z0-9-]+)\.html', lambda m: 'href="' + url(keys[m[1]], lang), body)


def home(lang):
    en = lang == "en"
    def guide(key, label, description):
        page = keys[key]
        return f'<a class="tile" href="{url(page,lang)}"><i class="icon">{icons[page["icon"]]}</i><span><strong>{label}</strong>{description}</span>{icons["arrow"]}</a>'
    intro = ("From your first sign-in to server maintenance, explore all 21 AegisAdmin modules."
             if en else "De la première connexion à la maintenance du serveur, retrouvez les guides des 21 modules d’AegisAdmin.")
    button = "Install AegisAdmin" if en else "Installer AegisAdmin"
    result = f'''<section class="hero">{icons["art"]}<div class="label">AegisAdmin &nbsp; / &nbsp; v{VERSION}</div>
<h1>Documentation</h1><p>{intro}</p><a class="cta" href="{url(keys['installation'],lang)}">{button} {icons['arrow']}</a></section>
<h2 id="guides">{"Where to start" if en else "Par où commencer ?"}</h2><div class="cards">'''
    result += guide("installation", "Installation guide" if en else "Guide d’installation",
                    "From the APT repository to your first sign-in on port 8443." if en else "Du dépôt APT à votre première connexion sur le port 8443.")
    result += guide("pots-de-miel", keys["pots-de-miel"][lang][1],
                    "Observe suspicious requests and configure bans." if en else "Observez les requêtes suspectes et configurez les bannissements.")
    result += '</div><h2 id="modules">'+("All guides" if en else "Tous les guides")+'</h2><div class="directory">'
    for group in dict.fromkeys(p[lang][0] for p in pages):
        members = [p for p in pages[1:] if p[lang][0] == group]
        result += f'<section><h3>{icons[members[0]["icon"]]}{group}</h3>'
        result += ''.join(f'<a href="{url(p,lang)}">{p[lang][1]}</a>' for p in members) + '</section>'
    result += '</div><h2 id="raccourcis">'+("Quick links" if en else "Accès rapides")+'</h2><div class="quick">'
    for key, anchor, fr, eng in [
        ("installation","cle","Vérifier la clé de signature APT","Verify the APT signing key"),
        ("installation","connexion","Ouvrir l’interface et vérifier le certificat","Sign in and verify the certificate"),
        ("pots-de-miel","observation","Activer un premier piège en observation","Observe a first trap"),
        ("pots-de-miel","diagnostic","Comprendre le verrouillage de la protection","Troubleshoot protection locks"),
        ("pots-de-miel","analyse","Analyser les erreurs 404 d’Apache","Analyze Apache 404s"),
        ("installation","maj","Mettre à jour AegisAdmin","Upgrade AegisAdmin")]:
        result += f'<a href="{url(keys[key],lang)}#{anchor}">{eng if en else fr}{icons["arrow"]}</a>'
    return result + '</div>'


def text(markup):
    return ' '.join(unescape(re.sub('<[^>]+>', ' ', markup)).split())


def render(lang):
    en = lang == 'en'
    other = 'fr' if en else 'en'
    def tr(fr, english):
        return english if en else fr
    data = []
    sections = []
    for p in pages:
        body = home(lang) if p['key']=='index' else article(p['key'], lang)
        headings = re.split('<h2 id="([^"]+)">([^<]+)</h2>',body)
        toc = []
        for i in range(1,len(headings),3):
            anchor, heading, content = headings[i:i+3]
            toc.append(f'<a href="#{anchor}">{heading}</a>')
            if p['key']!='index':
                sections.append([url(p,lang)+'#'+anchor,p[lang][1],heading,text(content)])
        if p['key'] not in ('index', 'installation'):
            pos = body.index('</p>') + len('</p>')
            body = body[:pos] + screenshot(p['key'], lang) + body[pos:]
        data.append((body, toc))
    search = asset('search-'+lang+'.js','const sections='+json.dumps(sections, ensure_ascii=False)+';')
    for n,p in enumerate(pages):
        body,toc = data[n]
        group,title,_ = p[lang]
        title = escape(title)
        nav = ''
        previous = ''
        for q in pages:
            category,label,_ = q[lang]
            if category != previous:
                nav += f'<div class="label">{category}</div>'
                previous = category
            current = ' aria-current="page"' if p==q else ''
            nav += f'<a href="{url(q,lang)}"{current}>{icons[q["icon"]]}{escape(label)}</a>'
        nav += f'<div class="label">{tr("Ressources","Resources")}</div><a href="https://aegisadmin.fr/">{tr("Site officiel","Project website")} ↗</a><a href="https://github.com/crainios/AegisAdmin">{tr("Code source","Source code")} ↗</a>'
        top = bottom = side = ''
        if n:
            summary = tr('Sur cette page','On this page')
            top = f'''<nav class="crumb"><a href="/{lang}/">Documentation</a> / {group} / {title} · v{VERSION}</nav>
<details class="mobile"><summary>{summary}</summary><nav>{'<br>'.join(toc)}</nav></details>'''
            prev,nxt=pages[n-1],pages[(n+1)%len(pages)]
            bottom = f'<nav class="pager"><a href="{url(prev,lang)}">← {prev[lang][1]}</a><a href="{url(nxt,lang)}">{nxt[lang][1]} →</a></nav>'
            side = f'<aside class="toc"><div class="label">{summary}</div>{"".join(toc)}<div class="actions"><button class="print">{icons["print"]}{tr("Imprimer","Print")}</button></div></aside>'
        alternates = ''.join(f'<link rel="alternate" hreflang="{l}" href="{BASE}{url(p,l)}">' for l in languages)
        default = url(p,'fr') if n else '/'
        desc = escape(text(re.search('<p[^>]*>(.*?)</p>',body,re.S)[1]))
        page = f'''<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · AegisAdmin Documentation</title><meta name="description" content="{desc}">
<link rel="canonical" href="{BASE}{url(p,lang)}">{alternates}<link rel="alternate" hreflang="x-default" href="{BASE}{default}">
<link rel="stylesheet" href="{css}"><script defer src="{search}"></script><script defer src="{js}"></script></head>
<body class="{'article' if n else 'home'}"><header><div class="bar">
<button class="burger" aria-controls="menu" aria-expanded="false" aria-label="Menu">{icons["burger"]}</button>
<a class="brand" href="/{lang}/">{icons["logo"]}AegisAdmin<span>Documentation</span></a>
<div class="tools"><button class="search" aria-label="{tr('Rechercher','Search')}">{icons["search"]}<span>{tr('Rechercher','Search')}…</span><kbd>/</kbd></button>
<button class="theme" title="{tr('Changer de thème','Switch theme')}" aria-label="{tr('Thème sombre','Dark theme')}">{icons["theme"]}</button>
<a class="language" hreflang="{other}" lang="{other}" href="{url(p,other)}" aria-label="{tr('English','Français')}">{other.upper()}</a>
<a class="external" href="https://aegisadmin.fr/">aegisadmin.fr ↗</a></div></div></header>
<div class="wrap"><nav id="menu" class="menu" aria-label="Documentation">{nav}</nav>
<main class="{'guide' if n else 'landing'}">{top}{body}{bottom}<footer>AegisAdmin · Documentation · v{VERSION} &nbsp; <a href="#">{tr('Haut de page','Back to top')} ↑</a></footer></main>{side}</div>
<dialog aria-label="{tr('Recherche','Search')}"><div class="title"><input type="search" placeholder="{tr('Rechercher dans les guides','Search guides')}…" aria-label="{tr('Recherche','Search')}"><button aria-label="{tr('Fermer','Close')}">✕</button></div><div class="results" aria-live="polite"></div></dialog></body></html>'''
        write(url(p,lang)+'index.html',page)


css = asset('style.css',(SOURCE/'assets/style.css').read_text()+'\n'+(HERE/'site.css').read_text())
js = asset('app.js',(SOURCE/'assets/app.js').read_text())
redirect = asset('language.js',(HERE/'language.js').read_text())
for lang in languages:
    render(lang)
for name in ['index','404']:
    err = name=='404'
    msg = '404 · Page introuvable' if err else 'Documentation'
    subtitle = 'Page not found. Choose a language to return to the guides.' if err else 'Choisissez votre langue · Choose your language'
    extra = '<meta name="robots" content="noindex">' if err else f'<script defer src="{redirect}"></script>'
    write(name+'.html',f'''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{msg} · AegisAdmin</title>
<link rel="stylesheet" href="{css}">{extra}</head><body><main class="choice"><section class="hero"><div class="label">AegisAdmin</div><h1>{msg}</h1>
<p>{subtitle}</p><nav><a class="cta" href="/fr/">Français</a><a class="cta" href="/en/" lang="en">English</a></nav></section></main></body></html>''')
write('robots.txt',f'User-agent: *\nAllow: /\nSitemap: {BASE}/sitemap.xml\n')
write('sitemap.xml','<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+
      ''.join(f'<url><loc>{BASE}{url(p,l)}</loc></url>\n' for p in pages for l in languages)+'</urlset>\n')
