#!/bin/sh
# go-licenses.sh DIR PACKAGE — copies the license and notice files of every
# module compiled into PACKAGE to DIR/<module>@<version>/, and Go's own to
# DIR/go/. A module may keep more than one, next to the packages they cover: the
# files beside each compiled package count, and those of the directories above it
# up to the module's root. A module without a license at its root stops the build.
set -eu

out="$1"
package="$2"

# Not a pipe: a go list that fails must stop the build.
list="$(mktemp)"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}} {{$.Dir}}{{end}}{{end}}' "$package" > "$list"
sort -u -o "$list" "$list"
[ -s "$list" ] || { echo "error: $package lists no modules" >&2; exit 1; }

# The shell alone picks the names, in either case: the packages have some ten thousand
# files, and a process for each takes longer than the copying.
while read -r module root dir; do
  while :; do
    for file in "$dir"/[Ll][Ii][Cc][Ee][Nn][CcSs][Ee]* "$dir"/[Cc][Oo][Pp][Yy][Ii][Nn][Gg]* \
      "$dir"/[Nn][Oo][Tt][Ii][Cc][Ee]* "$dir"/[Pp][Aa][Tt][Ee][Nn][Tt][Ss]*; do
      case "$file" in *.[Gg][Oo]) continue ;; esac
      [ -f "$file" ] || continue # a directory, or a pattern nothing matched
      target="$out/$module${dir#"$root"}"
      [ ! -f "$target/${file##*/}" ] || continue # another package below was here
      mkdir -p "$target"
      cp "$file" "$target/"
      chmod 0644 "$target/${file##*/}"
    done
    [ "$dir" != "$root" ] || break
    dir="${dir%/*}"
  done
done < "$list"

missing="$(cut -d' ' -f1 "$list" | uniq | while read -r module; do
  ls "$out/$module" 2>/dev/null | grep -qiE '^(licen[sc]e|copying)' || echo "$module"
done)"
[ -z "$missing" ] || { echo "error: no license file at the root of: $missing" >&2; exit 1; }

mkdir -p "$out/go"
cp "$(go env GOROOT)/LICENSE" "$out/go/"
echo "licenses of $(cut -d' ' -f1 "$list" | uniq | wc -l) modules in $out"
