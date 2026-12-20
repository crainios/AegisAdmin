#!/bin/sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
umask 022
site="$work/site"
root="$work/www"
./build-documentation.sh --output "$site"
./check-documentation.sh --site "$site"
./publish-documentation.sh --site "$site" --root "$root" --release 0.2.104
./publish-documentation.sh --site "$site" --root "$root" --release 0.2.104-doc2
test "$(readlink "$root/current")" = releases/0.2.104-doc2
./rollback-documentation.sh --root "$root"
test "$(readlink "$root/current")" = releases/0.2.104
refuse() {
    if "$@"; then echo "Échec : opération acceptée à tort" >&2; exit 1; fi
    test "$(readlink "$root/current")" = releases/0.2.104
}
refuse ./publish-documentation.sh --site "$site" --root "$root" --release 0.2.104-doc2
refuse ./rollback-documentation.sh --root "$root" --release ../autre
ln -s index.html "$site/alias"
refuse ./check-documentation.sh --site "$site"
unlink "$site/alias"
printf 'modification' >> "$site/en/index.html"
refuse ./publish-documentation.sh --site "$site" --root "$root" --release 0.2.104-doc3
printf 'modification' >> "$root/releases/0.2.104-doc2/fr/index.html"
refuse ./rollback-documentation.sh --root "$root"
echo "Publication et restauration en isolation réussies."
