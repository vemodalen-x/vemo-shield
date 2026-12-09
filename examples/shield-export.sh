#!/bin/sh
# Invoke after xcodebuild -exportArchive with the exact export directory.
set -eu
if [ "$#" -ne 3 ]; then
    echo "Usage: sh shield-export.sh POLICY EXPORT_DIR NEW_REPORT" >&2
    exit 2
fi
exec vemo-shield-release --policy "$1" --artifact-dir "$2" --report "$3"
