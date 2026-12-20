# Honeypots HTTP

## Utilisation

La migration SQLite 014 inscrit le module dans Sécurité. Le module est visible selon les droits habituels. Le niveau modify est nécessaire pour prévisualiser et appliquer. Après installation le mode est désactivé et les 16 pièges sont inactifs. Aucun fichier n’est créé dans les sites.

1. Choisir Observation et activer quelques chemins dans les listes thématiques. Indiquer les noms de VirtualHosts en minuscules séparés par des espaces ou laisser le champ vide pour tous les sites. Les seuls jokers acceptés sont les suffixes /* et .*.
2. Examiner la prévisualisation. Vérifier les routes applicatives, les redirections, les alias et les accès de supervision. La détection utilise les DocumentRoot reconnus par le module Apache, le site par défaut et des avertissements pour les CMS. Elle ne peut pas découvrir toutes les routes dynamiques.
3. Appliquer et vérifier les événements. Observation utilise GlobalLog, y compris si un VirtualHost définit son propre CustomLog. Les chaînes de requête et les corps HTTP ne sont pas collectés.
4. Si la topologie est compatible, compléter la liste blanche et vérifier les trois politiques, en secondes. Protection utilise une condition Apache avec Require all denied et renvoie normalement 403. Les adresses exemptées restent hors interception. Les refus dépendent aussi de la fusion des directives d’autorisation du site.
5. Pour arrêter, prévisualiser puis appliquer Désactivé. Les journaux sont conservés. Désactiver avant de retirer le paquet ou de modifier la topologie.

## Limites de confiance

Seuls les serveurs directement exposés sont pris en charge en Protection. Une présence de proxy, de CDN, d’équilibreur ou un doute sur le chemin réseau impose Observation. La configuration Apache locale ne suffit pas à démontrer l’absence d’intermédiaire externe.

Le daemon exige une attestation locale préparée par root après vérification des flux IPv4 et IPv6, des IP vues depuis des clients externes connus et de tous les accès d’administration. Le fichier /etc/aegisadmin-system/honeypots-direct doit appartenir à root, en mode 0600 recommandé, sans lien symbolique. Son contenu est le mot direct-only suivi des IP ou réseaux CIDR à préserver pour l’administration et la supervision, séparés par des espaces. Aucun exemple n’est installé automatiquement. Un changement de ce fichier nécessite une nouvelle application. Son retrait seul ne désactive pas des règles déjà chargées.

### Diagnostic de la protection depuis la version 0.2.103

Le panneau affiche le mode enregistré, même pendant la prévisualisation d’un autre mode. Il vérifie l’attestation, la syntaxe Apache, la présence du module, les directives RemoteIP, UFW actif avec IPV6=yes et la réponse de Fail2ban au ping. Le résultat ne prouve pas qu’une jail particulière fonctionne. Une alerte ne désactive pas une protection déjà appliquée. En cas de changement de topologie, repasser en Observation avant de modifier le réseau.

Le daemon relance les contrôles avant toute écriture en Protection. La présence de mod_remoteip seul est admise. Toute directive RemoteIP non commentée, même dans une section conditionnelle ou explicitement désactivée, verrouille la protection. Les macros ou inclusions ambiguës peuvent aussi entraîner un refus. Le mode Observation reste disponible.

Le daemon lit les chemins signalés par apache2ctl -t -D DUMP_INCLUDES depuis /etc/apache2/apache2.conf, avec résolution des liens Debian en lecture seule. Les cibles acceptées se situent dans /etc/apache2/ ou correspondent exactement à /etc/letsencrypt/options-ssl-apache.conf ou /etc/phpmyadmin/apache.conf. Le diagnostic indique le chemin inclus lorsqu’un fichier bloque la vérification. Elles doivent être contrôlées par root. Une sortie inattendue, un fichier illisible ou une limite atteinte empêche la validation. Limites de 1 024 entrées, moins de 2 Mio par fichier et 16 Mio au total. Le contrôle porte sur les fichiers sur disque. Un CDN externe ne peut pas être exclu de cette façon.

Apache compare REMOTE_ADDR à CONN_REMOTE_ADDR. Les requêtes avec les en-têtes de transfert connus restent hors du journal de bannissement. Ces en-têtes peuvent être simulés et ne servent jamais à identifier une IP. Les réseaux locaux usuels et les IP des interfaces lors de l’application sont exemptés. Une attestation erronée ou devenue obsolète peut exposer un intermédiaire non identifié. Aucun support automatique des CDN.

## Fichiers et reprise

Le client web appelle le domaine honeypots du daemon via la socket existante. Les seules commandes du domaine sont status, preview et apply. Le daemon valide les chemins, hôtes, réseaux, politiques et la révision. Il sérialise les opérations et journalise l’identifiant de l’utilisateur et le résultat dans le journal du service. Le fichier privé /etc/aegisadmin-system/honeypots.json contient l’état et les exemptions utilisées pour la dernière génération. La sauvegarde .bak contient les anciennes configurations et l’état au format JSON.

La configuration Apache conf-available/aegisadmin-honeypots.conf est chargée par un fichier Include dédié dans conf-enabled. Les fichiers sont comparés à la dernière génération avant remplacement atomique. Les trois filtres et le fichier jail.d/aegisadmin-honeypots.local utilisent les journaux /var/log/apache2/aegisadmin-honeypot-{critical,high,low}.log. Une révision distingue les nouvelles entrées des anciennes observations. Les trois profils de /etc/ufw/applications.d/aegisadmin-honeypots ciblent TCP 80 et 443. L’action Fail2ban action.d/aegisadmin-honeypots.conf utilise un profil distinct par jail pour que la suppression d’une règle ne supprime pas les deux autres. Réserver ces noms au module. Les ports non standard nécessitent une évolution.

La cible est une installation Debian ou Ubuntu avec apache2ctl, Apache 2.4 avec GlobalLog, systemd et, pour Protection, /usr/bin/fail2ban-client, /usr/sbin/ufw actif avec IPv6 et la base de récidive Fail2ban. Les chemins personnalisés ne sont pas couverts. Les tests de syntaxe précèdent les rechargements des services concernés. En cas d’échec les anciens fichiers sont restaurés puis les rechargements déjà tentés sont rejoués. Si un rechargement de reprise échoue, le daemon vérifie que le service était actif avant les écritures et que systemd indique maintenant failed. Il valide de nouveau la configuration restaurée avant de demander le démarrage du seul service concerné. Il attend ensuite la réponse de Fail2ban à ping ou l’état actif d’Apache. Une unité inactive ou arrêtée volontairement ne doit pas être démarrée. Si la restauration des fichiers est incomplète, le daemon signale l’erreur et suspend les rechargements de reprise. L’application initiale reste signalée en échec même après une reprise réussie. Vérifier les journaux si la restauration échoue. Il n’y a pas de transaction distribuée sur le pare-feu, ni de reprise automatique après coupure brutale. Les journaux initialisés restent présents. Les bans antérieurs à une modification de la liste blanche peuvent nécessiter un débannissement dans chaque jail concernée.

## Mesures

La page analyse les journaux courants et les rotations numériques jusqu’à .31, y compris gzip. Plafond de 2 Mio par fichier et 6 Mio par source décompressée. Les données sont des estimations sur les 30 derniers jours, par tranches glissantes de 24 h. Les compteurs par piège utilisent les motifs actuels. Les listes récentes sont limitées à 50 entrées. Le fichier /etc/logrotate.d/apache2 examiné couvre déjà /var/log/apache2/*.log et conserve 14 rotations. Aucune seconde rotation n’est ajoutée. Les données plus anciennes peuvent donc manquer.

Les bans actifs proviennent de l’union des IP des trois jails. Le tiret signale une valeur indisponible. L’historique et les récidives utilisent /var/log/fail2ban.log, hors journald seul. Les données Fail2ban ne constituent pas une vérification des paquets effectivement filtrés. Les liens vers Fail2ban donnent accès aux durées si --with-time est disponible et au débannissement sous les droits de ce module.

## Vérification et suite

Les tests Go couvrent la migration répétée, les permissions et CSRF, la validation, les trois modes, les profils distincts, la distinction entre module chargé et directives RemoteIP, les rotations et la restauration simulée. Contrôles complémentaires en isolation avec Apache sur la boucle locale, Fail2ban 1.1.0 extrait sans installation et les classes UFW en mémoire. Les 404 sont conservées en observation. Les trois chemins ciblés renvoient 403 en protection. Le filtre accepte les événements de protection IPv4 et IPv6 et ignore ceux d’observation. La VM QEMU a ensuite servi à vérifier le filtrage réel décrit ci-dessous. Les tests suivants couvrent aussi deux démarrages de la VM et une panne de Fail2ban. Les unités systemd de production, la rotation en charge et une coupure électrique pendant une écriture restent à tester.

### Bannissements simultanés

Avec UFW 0.36.2 et une règle IPv4 déjà présente, la commande insert 1 échouait en IPv6 avec le message Invalid position. Fail2ban 1.1.0 comptait alors les IP comme bannies alors que le noyau ne bloquait rien. Le générateur utilise désormais ufw prepend pour positionner chaque refus en tête de la famille concernée. La prochaine application accepte l’ancienne action si elle correspond exactement au contenu généré pour une protection déjà gérée. Les modifications manuelles restent protégées. Pour une installation utilisant l’ancienne action, vérifier séparément les IP déjà annoncées comme bannies, car le changement du fichier ne garantit pas une nouvelle exécution des actions passées.

Le test de régression dans backend/go/internal/domain/honeypots/testdata/vm utilise un invité QEMU sans carte réseau externe. Python 3.14 sert de témoin HTTP et injecte des lignes au format Apache dans les trois journaux. Fail2ban lit ces lignes avec les vrais filtres, atteint les seuils de 1, 2 et 3 tentatives et appelle UFW dans l’invité. Le test compare les listes des jails, les refus présents dans iptables-save ou ip6tables-save et les nouvelles connexions du client isolé.

| IP | Ordre de levée | Résultat |
|---|---|---|
| 192.0.2.2 | high, critical, low | 3, 2 puis 1 refus. Accès rétabli à 0. |
| 2001:db8::2 | low, high, critical | 3, 2 puis 1 refus. Accès rétabli à 0. |
| 192.0.2.3 | expiration de low puis levée manuelle de critical | Blocage maintenu après expiration, puis accès rétabli. |

Le scénario d’expiration utilise une durée raccourcie dans la VM. Les politiques livrées restent inchangées. Le port 443 utilise un témoin HTTP en clair pour mesurer la connectivité TCP indépendamment de TLS.

### Rejouer le test

Depuis backend/go, produire l’archive de configuration avec `go run ./internal/domain/honeypots/testdata/vm > /tmp/honeypots-guest.tar`. Extraire cette archive uniquement dans la racine de construction d’un initramfs jetable. Copier les fichiers init et check.py du même dossier à la racine de cet invité. Prévoir BusyBox statique, iproute2 dans /bin/ip, les modules noyau veth et netfilter, les utilitaires iptables-nft, UFW initialisé avec des règles vierges, Python avec os.setns et Fail2ban sans autres jails actives. Créer les trois fichiers de journal vides sous /var/log/apache2 dans l’image. Démarrer l’invité avec QEMU, les options -nic none et -no-reboot, une console série et le paramètre noyau aegis.vm=honeypots. Aucun montage partagé ni disque de production. Vérifier la ligne PASS sur la console avant l’arrêt de la VM. Une simple sortie de QEMU ne prouve pas le succès.

### Persistance et reprise après panne

Deux démarrages QEMU distincts ont utilisé le même disque ext4 pour /var/lib/fail2ban, /etc/ufw et /var/log. Le test a contrôlé les nouvelles connexions sur TCP 80 et 443 ainsi que les règles noyau et les jails.

- Après arrêt puis démarrage de Fail2ban, les trois jails bloquaient toujours les deux clients IPv4 et IPv6. Les échéances étaient conservées à une seconde près.
- Les deux bans high ont été levés avant l’arrêt propre de la VM. Au démarrage suivant, seuls les quatre bans critical et low étaient présents. La levée de low a laissé les clients bloqués. Après la levée de critical, les deux ports étaient accessibles.
- Dans une autre VM, le test Go de la transaction a chargé une configuration Apache faisant passer /.env de 404 à 403, puis interrompu brutalement le processus Fail2ban avant son rechargement. Avant correction, les fichiers et le 404 étaient rétablis, mais le serveur Fail2ban ne répondait plus. Après correction, le test a retrouvé le 404, les fichiers initiaux, la réponse pong et le seuil critique initial de 1 au lieu de 7. Le second passage avec quatre bans actifs a confirmé leur restauration sans doublon et la suppression indépendante des règles après débannissement.

BusyBox gère le démarrage de l’invité. Le test Go remplace les appels systemctl par les commandes directes des services et déduit l’état de Fail2ban de sa réponse à ping. Les processus, SQLite, les rechargements, la panne et le filtrage UFW sont réels. Cette procédure ne mesure pas la durée d’une éventuelle fenêtre d’accès pendant le démarrage.

Pour reproduire les tests, reprendre l’image de base décrite plus haut. Les chemins ci-dessous concernent uniquement l’invité jetable.

1. Pour la persistance, utiliser init-persistence comme /init et placer persistence.py avec check.py à la racine. Créer /disk. Attacher un volume virtuel vierge formaté en ext4 comme /dev/vda, sans disque hôte. Démarrer deux fois avec le même volume. Contrôler RESTART PASS et CLEAN first, puis BOOT PASS et CLEAN second.
2. Pour la panne, compiler depuis backend/go avec `CGO_ENABLED=0 go test -tags honeypotvm -c -o /tmp/rollback.test ./internal/domain/honeypots`. Placer le binaire et crash.py à la racine de l’invité. Utiliser init-rollback comme /init et le paramètre noyau aegis.vm=rollback. Ajouter Apache avec prefork, authz_core, authz_host, leurs bibliothèques et le compte 65534. Installer les fichiers de test apache2.conf sous /etc/apache2 et apache2ctl dans /usr/sbin. Préparer /var/www/html, /etc/aegisadmin-system et les deux dossiers Apache conf-available et conf-enabled en mode 0755, propriété de root. Vérifier les marqueurs PASS du test Go et CRASH PASS du contrôle des règles.

## Phase 3 — Analyse des accès Apache

Dans Pots de miel, lancer « Analyser les journaux » avant de modifier le formulaire. Le lien recharge la page. La consultation du module suffit pour cette analyse à la demande, même en mode désactivé. Seuls les utilisateurs autorisés à modifier le module peuvent préparer un piège.

Le daemon reçoit la commande analyze sans argument. Il lit les fichiers de /var/log/apache2 dont le nom contient access et se termine par .log, ainsi que les rotations .1 à .7, éventuellement gzip. Les journaux courants sont prioritaires. Formats reconnus : combined et vhost_combined avec adresse IPv4 ou IPv6 et horodatage Apache standard. Le VirtualHost explicite est prioritaire. À défaut, le nom du journal <site>-access.log est rapproché du fichier <site>.conf activé avec un seul ServerName. Vérifier cette correspondance pour les configurations personnalisées. Un site inconnu reste consultable sans bouton de préparation.

Sur sept jours glissants, chaque couple site et chemin exact doit présenter au moins trois 404 sans autre statut observé. Les paramètres de requête sont retirés. Les motifs génériques reçus, chemins non valides et chemins déjà couverts par un piège même désactivé sont écartés. Les 30 premiers résultats sont classés par IP distinctes puis par nombre de 404. Les IP ne sont pas envoyées au navigateur par cette analyse. Aucun historique supplémentaire en base. Des journaux qui enregistrent deux fois le même trafic peuvent gonfler les compteurs. Une adresse de proxy peut regrouper plusieurs clients.

La lecture est limitée à 64 fichiers, 2 Mio chacun et 16 Mio au total après décompression, 20 000 couples et environ 2 048 entrées de répertoire. Les fichiers texte sont lus depuis la fin, les gzip depuis le début. Les lignes de 2 048 octets ou plus sont ignorées. La mention de lecture partielle signale notamment une limite atteinte ou un fichier illisible. Les compteurs décrivent seulement les données lues.

Une 404 répétée peut provenir d’un lien cassé. Vérifier le site et les routes avant de préparer un piège. Le bouton ajoute une ligne locale inactive au niveau Suspect pour le seul VirtualHost indiqué. Relire, choisir le niveau et éventuellement cocher Actif, puis prévisualiser et confirmer. L’analyse seule ne modifie aucun fichier et ne déclenche aucun bannissement.

### Vérifications

Depuis backend/go, lancer go test -count=1 ./..., go vet ./... et go build ./..., puis node --check internal/webapp/assets/app.js. Les tests couvrent les rotations gzip et texte, les liens symboliques, les statuts mixtes, le filtrage des chemins, les IP distinctes, les sites inconnus et le rendu des brouillons. Le rejeu local d’un extrait de 61 accès a retrouvé 25 réponses 404, dont 13 sur un même chemin pour une seule IP. Cet extrait privé ne fait pas partie du dépôt.
