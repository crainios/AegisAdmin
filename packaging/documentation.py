"""Static documentation lifecycle. No remote commands or network dependencies."""
import argparse
import fcntl
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from xml.etree import ElementTree

PROJECT = Path(__file__).resolve().parents[1]
OUTPUT = PROJECT / 'dist/documentation'
ORIGIN = 'https://doc.aegisadmin.fr'
LANGS = ('fr','en')
MANIFEST = 'manifest.json'


def require(valid, message):
    if not valid:
        raise ValueError(message)


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), f'Dossier invalide : {root}')
    data = {}
    for f in sorted(root.rglob('*')):
        require(not f.is_symlink(), f'Lien symbolique refusé : {f}')
        if f.is_dir():
            continue
        name = f.relative_to(root).as_posix()
        require(f.is_file() and f.stat().st_nlink == 1, f'Fichier invalide : {name}')
        if name == MANIFEST:
            continue
        require(re.fullmatch(r'(?:(?:fr|en)/(?:[a-z0-9-]+/)*index\.html|assets/(?:fr|en)-[a-z0-9-]+\.[0-9a-f]{16}\.webp|assets/(?:app|language|search-en|search-fr|style)\.[0-9a-f]{16}\.(?:js|css)|index\.html|404\.html|robots\.txt|sitemap\.xml)',name),f'Fichier inattendu : {name}')
        data[name] = hashlib.sha256(f.read_bytes()).hexdigest()
    return data


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.commands = re.findall(r'<pre><code>(.*?)</code>',path.read_text(),re.S)
        self.ids = set()
        self.headings = set()
        self.links = []
        self.alternates = {}
        self.canonical = self.lang = self.switch = ''
        self.feed(path.read_text(encoding='utf-8'))
        self.close()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if 'id' in a:
            require(a['id'] not in self.ids, f"Identifiant dupliqué : {a['id']}")
            self.ids.add(a['id'])
            if tag=='h2':
                self.headings.add(a['id'])
        if tag=='html':
            self.lang=a['lang']
        if tag=='link' and a.get('rel')=='canonical':
            self.canonical=a['href']
        if tag=='link' and a.get('rel')=='alternate':
            self.alternates[a['hreflang']]=a['href']
        if tag=='a' and a.get('class')=='language':
            self.switch=a['href']
        for field in ('href','src'):
            if field in a:
                self.links.append(a[field])


def check(root):
    files=inventory(root)
    require(files==json.loads((root/MANIFEST).read_text()),'Empreintes ou liste de fichiers incorrectes')
    pages={}
    for name,digest in files.items():
        if name.startswith('assets/'):
            require(name.split('.')[1]==digest[:16],f'Ressource obsolète : {name}')
        if name.endswith('.html'):
            pages['/'+name.removesuffix('index.html')]=Page(root/name)
    images = {name for name in files if name.endswith('.webp')}
    require(len(images) == 46, 'Captures FR/EN incomplètes')
    for name in images:
        header = (root/name).read_bytes()[:12]
        require(header[:4] == b'RIFF' and header[8:] == b'WEBP', name)
    expected={ORIGIN+path for path in pages if path.startswith(('/fr/','/en/'))}
    listed=ElementTree.parse(root/'sitemap.xml').findall('.//{*}loc')
    require(len(listed)==len(expected)==50 and {v.text for v in listed}==expected,'Plan du site incomplet')
    require('/404.html' in pages and '/' in pages and ORIGIN+'/sitemap.xml' in (root/'robots.txt').read_text(),'Racine, robots ou 404 absents')
    for path,page in pages.items():
        for link in page.links:
            u=urlsplit(link.removeprefix(ORIGIN))
            if u.scheme=='https' and u.hostname in ('aegisadmin.fr','github.com'):
                continue
            target=u.path or path
            require(not u.scheme and not u.netloc and (target in pages or target[1:] in files),f'{path} → {link}')
            if u.fragment:
                require(target in pages and u.fragment in pages[target].ids,f'Ancre absente : {path} → {link}')
        if path in ('/','/404.html'):
            continue
        lang=path.split('/')[1]
        shots = [link for link in page.links if link.endswith('.webp')]
        if path not in (f'/{lang}/', f'/{lang}/installation/'):
            require(len(shots) == 2 and shots[0] == shots[1] and shots[0].startswith('/assets/'+lang+'-'), path)
        other='en' if lang=='fr' else 'fr'
        require(page.lang==lang and page.canonical==ORIGIN+path and page.alternates.get(lang)==page.canonical,path)
        require(page.switch.startswith('/'+other+'/') and page.alternates.get(other)==ORIGIN+page.switch and pages[page.switch].switch==path,path)
        require(page.commands==pages[page.switch].commands, f'Commandes divergentes : {path}')
        require(page.headings==pages[page.switch].headings and 'x-default' in page.alternates, f'Traduction incomplète : {path}')
    for lang in LANGS:
        search,=[name for name in files if name.startswith('assets/search-'+lang+'.')]
        entries=json.loads((root/search).read_text().removeprefix('const sections=').removesuffix(';'))
        targets={path+'#'+h for path,p in pages.items() if path.startswith('/'+lang+'/') and path!='/'+lang+'/' for h in p.headings}
        require(len(entries)==len(targets) and targets=={item[0] for item in entries},f'Index incomplet : {lang}')
    print(f'Vérifié : {root} · {len(expected)} pages FR/EN')


def build(output):
    output.parent.mkdir(parents=True,exist_ok=True)
    require(not output.is_symlink() and (not output.exists() or (output/MANIFEST).is_file() or not any(output.iterdir())), 'Destination occupée')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage=Path(tmp)/'site'
        subprocess.run([sys.executable,PROJECT/'documentation/site/build.py',stage],check=True)
        (stage/MANIFEST).write_text(json.dumps(inventory(stage),indent=2)+'\n')
        check(stage)
        old=Path(tmp)/'old'
        if output.exists():
            inventory(output)
            output.rename(old)
        try:
            stage.rename(output)
        except OSError:
            if old.exists():
                old.rename(output)
            raise
    print('Site généré :',output)


def release_id(name):
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9_-]+)?',name), 'Nom de version invalide')
    return name


def pointer(root,name):
    link=root/name
    if not link.is_symlink():
        require(not link.exists(), f'{link} existe et ne peut pas être remplacé')
        return None
    target=os.readlink(link)
    require(target.startswith('releases/'), 'Lien de publication invalide')
    return release_id(target[len('releases/'):])


def switch(root,release,source):
    require(root.is_absolute() and root!=Path('/') and root==root.resolve(), 'Racine absolue dédiée sans liens requise')
    if source:
        check(source)
        require(not root.is_relative_to(source.resolve()),'La racine ne peut pas être dans le site source')
        root.mkdir(mode=0o755,parents=True,exist_ok=True)
    require(root.is_dir() and root.stat().st_mode & 0o022 == 0,'Racine absente ou modifiable par un tiers')
    releases=root/'releases'
    require(not releases.is_symlink(),'Lien releases interdit')
    releases.mkdir(mode=0o755,exist_ok=True)
    require(releases.stat().st_mode & 0o022 == 0,'Dossier releases non protégé')
    with os.fdopen(os.open(root/'.publish.lock',os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        current=pointer(root,'current')
        previous=pointer(root,'previous')
        if not source:
            require(current,'Aucune publication active')
            release=release or previous
        require(release and release!=current,'Version cible absente ou déjà active')
        target=releases/release_id(release)
        with tempfile.TemporaryDirectory(dir=root) as folder:
            temp=Path(folder)
            if source:
                require(not target.exists() and not target.is_symlink(),'Version existante, choisir un suffixe')
                stage=temp/'site'
                shutil.copytree(source,stage,symlinks=True)
                check(stage)
                for f in [stage,*stage.rglob('*')]:
                    f.chmod(0o755 if f.is_dir() else 0o644)
                stage.rename(target)
            else:
                check(target)
            if current:
                (temp/'previous').symlink_to('releases/'+current)
                os.replace(temp/'previous',root/'previous')
            (temp/'current').symlink_to('releases/'+release)
            os.replace(temp/'current',root/'current')
        print('Publication active :',release)


def main():
    parser=argparse.ArgumentParser()
    commands=parser.add_subparsers(dest='operation',required=True)
    for cmd in ('build','check','publish','rollback'):
        p=commands.add_parser(cmd)
        if cmd in ('publish','rollback'):
            p.add_argument('--root',required=True,type=Path)
            p.add_argument('--release',required=cmd=='publish')
        if cmd!='rollback':
            p.add_argument('--output' if cmd=='build' else '--site',dest='site',type=Path,default=OUTPUT)
    args=parser.parse_args()
    if args.operation=='build':
        build(args.site.absolute())
    elif args.operation=='check':
        check(args.site)
    else:
        switch(args.root,args.release,getattr(args,'site',None))


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,KeyError,ElementTree.ParseError,subprocess.CalledProcessError) as err:
        sys.exit(f'Erreur : {err}')
