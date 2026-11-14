#!/bin/sh
# Build the plugin and its names helper, and stage them for install:
#   dist/redact/plugin.json
#   dist/redact/lib/libschrodinger_plugin_redact.dylib
#   dist/redact/lib/schrodinger-names      (the macOS language tagger, for names)
#   dist/redact/lib/loupe-red.dylib        (loupe, for reading text in pictures)
set -eu
cd "$(dirname "$0")/.."

cargo build --release

OUT=dist/redact
rm -rf "$OUT"
mkdir -p "$OUT/lib"
cp plugin.json "$OUT/"
cp target/release/libschrodinger_plugin_redact.dylib "$OUT/lib/"

swiftc -O -target arm64-apple-macos13.0 helper/main.swift -o "$OUT/lib/schrodinger-names"

# loupe reads the text in pictures. Other plugins bundle their own copy,
# and macOS hands a library that is already loaded to whoever asks for one
# by the same name, whatever its version. So this copy gets its own name
# (it must fit the slot of the original: at most two characters longer).
LOUPE=loupe-red.dylib
SRC=$(ls -t target/release/build/loupe-rs-*/out/libloupe.dylib | head -n1)
cp "$SRC" "$OUT/lib/$LOUPE"
install_name_tool -id "@rpath/$LOUPE" "$OUT/lib/$LOUPE"
install_name_tool -change @rpath/libloupe.dylib "@rpath/$LOUPE" "$OUT/lib/libschrodinger_plugin_redact.dylib"
install_name_tool -add_rpath @loader_path "$OUT/lib/libschrodinger_plugin_redact.dylib"

# Ad hoc unless CODESIGN_IDENTITY names a certificate.
codesign --force --sign "${CODESIGN_IDENTITY:--}" "$OUT/lib/$LOUPE" "$OUT/lib/schrodinger-names" "$OUT/lib/libschrodinger_plugin_redact.dylib"

echo "Staged in $OUT. Install with:"
echo "  rsync -a --delete $OUT/ ~/.schrodinger/plugins/redact/"
