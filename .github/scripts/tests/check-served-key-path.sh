#!/usr/bin/env bash
set -euo pipefail

gate="$(cd "$(dirname "$0")/.." && pwd)/check-served-key-path.sh"
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/repo/.github/scripts" "$fixture/bin"
cp "$gate" "$fixture/repo/.github/scripts/"
git -C "$fixture/repo" init -q
touch "$fixture/repo/example.txt"
gate="$fixture/repo/.github/scripts/check-served-key-path.sh"

bash "$gate" >/dev/null
failed=0
real_git=$(command -v git)
export real_git
cat > "$fixture/bin/git" <<'STUB'
#!/usr/bin/env bash
if [[ "$1" == ls-files && "${2:-}" == -co ]]; then
    exit 17
fi
exec "$real_git" "$@"
STUB
chmod +x "$fixture/bin/git"
if PATH="$fixture/bin:$PATH" bash "$gate" >/dev/null 2>&1; then
    echo 'File-list failure must fail the gate' >&2
    failed=1
fi
rm "$fixture/bin/git"

cat > "$fixture/bin/xargs" <<'STUB'
#!/usr/bin/env bash
exit 18
STUB
chmod +x "$fixture/bin/xargs"
if PATH="$fixture/bin:$PATH" bash "$gate" >/dev/null 2>&1; then
    echo 'Scanner invocation failure must fail the gate' >&2
    failed=1
fi

[ "$failed" -eq 0 ] || exit "$failed"
echo 'Served-key path gate failure handling passed'
