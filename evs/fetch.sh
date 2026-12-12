#!/bin/sh
# Downloads 3GPP's EVS reference code (TS 26.442, the fixed-point C code) into evs/3gpp/, where
# the build finds it. easyims doesn't include this code: it is ETSI's, and EVS is covered by
# patents, so mind its licence and the patent pool before shipping binaries built with it.
#
#   evs/fetch.sh
#   cargo build --release --features evs --bin easyims-phone
set -eu

# TS 26.442 V19.0.0 (2025-11): the ANSI-C code inside is the EVS codec 16.4.0 (2021-11)
VERSION=26442-j00
URL="https://www.3gpp.org/ftp/Specs/archive/26_series/26.442/$VERSION.zip"
SHA256=892693cb5c35299e862e7ecf45a8c8b5071cded8049d5fda41ecbd29e044bd85

here=$(cd "$(dirname "$0")" && pwd)
dest="$here/3gpp"
if [ -d "$dest/c-code/lib_com" ]; then
    echo "already there: $dest/c-code"
    exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "downloading $URL"
curl -fL --retry 3 -o "$tmp/$VERSION.zip" "$URL"

if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$VERSION.zip" | cut -d' ' -f1)
else
    got=$(shasum -a 256 "$tmp/$VERSION.zip" | cut -d' ' -f1)
fi
if [ "$got" != "$SHA256" ]; then
    echo "the download isn't the expected file (sha256 $got)" >&2
    exit 1
fi

# the spec's zip holds the specification and another zip with the code
unzip -q "$tmp/$VERSION.zip" -d "$tmp/spec"
inner=$(ls "$tmp/spec"/*ANSI-C*.zip | head -n 1)
mkdir -p "$dest"
unzip -q "$inner" -d "$dest"
# the code comes with Windows programs built by someone else: not needed, not run
rm -f "$dest/c-code"/*.exe
echo "ready: $dest/c-code"
