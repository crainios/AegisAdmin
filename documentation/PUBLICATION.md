# Documentation bilingue de doc.aegisadmin.fr

Les fichiers sous documentation/*.html restent consultables hors ligne en français. Le site bilingue utilise des chemins absolus depuis la racine du sous-domaine. Il faut donc le consulter en HTTP ou HTTPS. Le dossier à servir est **dist/documentation**, jamais la racine du dépôt. Aucun service applicatif, outil Node ou accès à une base de données n’est requis pour servir ces fichiers.

## Prévisualisation

Depuis la racine du dépôt ou de l’archive extraite sous Linux, avec Python 3.9 ou ultérieur et un shell POSIX :

```sh
./packaging/build-documentation.sh
./packaging/check-documentation.sh
./packaging/preview-documentation.sh
```

Ouvrir http://127.0.0.1:8090/ puis arrêter avec Ctrl+C. Le lanceur accepte un port différent en argument. Le serveur de prévisualisation est local et ne reproduit ni TLS ni la page d’erreur Apache.

La racine sélectionne la première langue prise en charge par le navigateur, avec repli en français. Sans JavaScript, deux liens sont proposés. Les URL explicites /fr/ et /en/ restent toujours prioritaires. Le sélecteur conserve les identifiants de section. Exemple :

- /fr/securite/pots-de-miel/#diagnostic
- /en/security/honeypots/#diagnostic

## Mettre à jour un guide

1. Modifier le contenu français entre le h1 et la navigation pager du fichier HTML concerné dans documentation/. Conserver les liens internes de type apache.html et les identifiants de rubrique. Les versions autonomes françaises restent disponibles.
2. Modifier le fragment anglais correspondant dans documentation/site/en/. Les noms de fichiers sources et les ancres sont communs. Les titres et chemins publics sont définis dans documentation/site/pages.json. Utiliser les mêmes identifiants sur les h2 dans les deux langues. Les blocs de commandes des deux versions doivent rester identiques.
3. Les deux accueils, la navigation et les index de recherche publics sont générés par documentation/site/build.py. Mettre à jour VERSION dans ce script après vérification des contenus pour une nouvelle version applicative. La charte commune est dans documentation/assets/style.css et les ajustements du sous-domaine dans documentation/site/site.css.
4. Reconstruire et contrôler. Le validateur attend 25 pages par langue pour cette édition. Adapter le contrôle et le catalogue lors d’un ajout de module. Le fichier assets/search.js de la maquette française hors ligne est indépendant des deux index publics régénérés.
5. Pour vérifier le cycle complet en répertoire temporaire, exécuter ./packaging/test-documentation.sh. Les erreurs attendues des tests négatifs sont suivies du message de réussite.

## Préparer Apache

Vérifier que le DNS de doc.aegisadmin.fr pointe vers le serveur prévu. Vérifier également IPv6 si une entrée AAAA existe. Prévoir un certificat valide et son renouvellement. Le modèle packaging/apache/doc.aegisadmin.fr.conf suppose les chemins Let’s Encrypt standards et les modules Apache ssl, headers, dir, alias et authz_core. Adapter les chemins avant activation. Le modèle redirige tout le trafic HTTP vers HTTPS. Prévoir le mécanisme de validation du certificat avant la bascule.

La racine /var/www/doc.aegisadmin.fr est dédiée à ce site. Son propriétaire est le compte de publication, sans écriture pour le groupe, les autres utilisateurs ou le serveur web. Apache doit pouvoir traverser les répertoires et lire les fichiers. Le VirtualHost sert uniquement current. Les versions conservées ne doivent pas être exposées par un alias. Après la première publication, vérifier la syntaxe Apache avant activation ou rechargement. Un changement de version statique ultérieur ne nécessite pas de recharger Apache.

## Publier sur l’hôte cible

Les scripts agissent sur le système de fichiers de la machine où ils sont exécutés. Ils ne contactent aucun serveur automatiquement. Transférer l’archive via un canal authentifié, comparer son empreinte SHA-256 avec celle obtenue sur le poste de préparation, puis extraire dans un espace privé hors du DocumentRoot. Le manifeste contrôle l’intégrité du contenu, sans authentifier sa provenance.

Depuis la racine de l’archive extraite sur le serveur, avec le compte de publication :

```sh
./packaging/check-documentation.sh
./packaging/publish-documentation.sh --root /var/www/doc.aegisadmin.fr --release 0.2.104
```

Pour une correction éditoriale indépendante du paquet, choisir un identifiant inédit tel que 0.2.104-doc2. Le script contrôle le site, verrouille les opérations concurrentes, copie les fichiers, revérifie les empreintes, puis remplace atomiquement le lien current. Le lien previous conserve la version antérieure. Les dossiers releases/ ne sont jamais purgés automatiquement. Prévoir une sauvegarde indépendante du serveur.

Contrôler les deux accueils, une recherche, la page des pots de miel et sa section diagnostic dans les deux langues. Vérifier le statut 404 pour une URL absente, la redirection HTTP, le certificat, les en-têtes et le plan du site. Le manifeste n’est pas destiné à être public.

## Revenir en arrière

Après au moins deux publications, revenir à la version précédente ou choisir explicitement une version conservée. Exécuter une seule de ces deux variantes :

```sh
./packaging/rollback-documentation.sh --root /var/www/doc.aegisadmin.fr
./packaging/rollback-documentation.sh --root /var/www/doc.aegisadmin.fr --release 0.2.104
```

La cible est contrôlée avant la bascule. Vérifier ensuite les pages publiques. Le lien previous désigne alors la version qui vient d’être remplacée.
