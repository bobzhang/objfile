#!/bin/sh
# Build the objfiles_demo static site: objfiles_demo/build.sh [out-dir]
# With esbuild on PATH (as in CI) the generated MoonBit JS bundle is minified.
set -eu
cd "$(dirname "$0")/.."
out=${1:-_build/demo-site}
moon -C objfiles_demo build --target js --release
js=$(find _build/js/release/build -name objfiles_demo.js -path '*/objfiles_demo/*' | head -n 1)
test -n "$js" || { echo "objfiles_demo.js not built" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$out"
cp -R objfiles_demo/web/* "$out"/
if command -v esbuild >/dev/null 2>&1; then
  esbuild "./$js" --minify --format=esm --outfile="$out/objfiles_demo.js" --log-level=warning
else
  cp "$js" "$out/objfiles_demo.js"
fi
touch "$out/.nojekyll"
echo "built $out ($(du -sh "$out" | cut -f1))"
