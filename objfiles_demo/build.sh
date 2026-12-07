#!/bin/sh
# Build the objfiles_demo static site: objfiles_demo/build.sh [out-dir]
# With esbuild on PATH (as in CI) the generated MoonBit JS bundle is minified.
set -eu

caller_pwd=$(pwd)
repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

if [ $# -ge 1 ] && [ -n "$1" ]; then
  case "$1" in
    .|./|..|../|/)
      echo "refusing unsafe output directory: $1" >&2
      exit 1
      ;;
    /*) out="$1" ;;
    *) out="$caller_pwd/$1" ;;
  esac
else
  out="$repo_root/_build/demo-site"
fi

# Strip trailing slashes and trailing /. components before safety check
while true; do
  case "$out" in
    */) [ "$out" = "/" ] && break; out="${out%/}" ;;
    */.) out="${out%/.}" ;;
    *) break ;;
  esac
done

case "$out" in
  /|""|"$repo_root"|"$caller_pwd")
    echo "refusing unsafe output directory: $out" >&2
    exit 1
    ;;
esac

cd "$repo_root"
moon -C objfiles_demo build --target js --release --deny-warn
js="_build/js/release/build/bobzhang/objfiles_demo/objfiles_demo.js"
test -f "$js" || { echo "$js not built" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/samples"
cp objfiles_demo/web/index.html objfiles_demo/web/style.css objfiles_demo/web/app.js "$out"/
for f in objfiles_demo/web/samples/*; do
  base=$(basename "$f")
  [ "$base" = ".DS_Store" ] && continue
  cp "$f" "$out/samples/$base"
done

if command -v esbuild >/dev/null 2>&1; then
  esbuild "./$js" --minify --format=esm --outfile="$out/objfiles_demo.js" --log-level=warning
else
  cp "$js" "$out/objfiles_demo.js"
fi
touch "$out/.nojekyll"
echo "built $out ($(du -sh "$out" | cut -f1))"
