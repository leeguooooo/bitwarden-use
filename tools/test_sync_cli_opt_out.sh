#!/bin/sh
# hooks/sync-cli.sh must not touch the CLI when any opt-out variable is set.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/bitwarden-use" <<EOF
#!/bin/sh
echo "\$*" >> "$tmp/calls"
case \$1 in --version) echo "bitwarden-use 0.0.1" ;; --help) echo "  upgrade  Upgrade" ;; esac
EOF
chmod +x "$tmp/bin/bitwarden-use"
hook() {
  rm -rf "$tmp/calls" "$tmp/cache"
  env -i HOME="$tmp" XDG_CACHE_HOME="$tmp/cache" PATH="$tmp/bin:/usr/bin:/bin" "$@" sh "$root/hooks/sync-cli.sh" > /dev/null
}
hook A=1
grep -q '^upgrade --tag v' "$tmp/calls" || { echo "FAIL: an old CLI was not upgraded" >&2; exit 1; }
for var in CI BITWARDEN_USE_NO_AUTO_UPGRADE USE_NO_AUTO_UPGRADE USE_NO_AUTOUPDATE; do
  hook "$var=1"
  [ ! -e "$tmp/calls" ] || { echo "FAIL: $var did not stop the hook" >&2; exit 1; }
done
echo "ok: sync-cli opt-outs"
