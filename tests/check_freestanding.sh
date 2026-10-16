#!/bin/sh
# Fails if proto/ objects need any symbol beyond the four freestanding mem* routines.
# Symbols that one proto/ object defines for another do not count.
set -eu
allowed='^(memcpy|memmove|memset|memcmp)$'
[ $# -gt 0 ] || { echo "no objects given" >&2; exit 1; }
for f in "$@"; do
    [ -f "$f" ] || { echo "missing object: $f" >&2; exit 1; }
done
undef=$(nm -u "$@" | awk 'NF >= 2 { print $NF }' | sort -u)
defined=$(nm --defined-only "$@" | awk 'NF >= 3 { print $NF }' | sort -u)
# names listed twice never survive uniq -u, so only undefined names without a definition remain
external=$(printf '%s\n%s\n%s\n' "$defined" "$defined" "$undef" | sort | uniq -u)
bad=$(printf '%s\n' "$external" | grep -Ev "$allowed" | grep -v '^$' || true)
if [ -n "$bad" ]; then
    echo "proto/ depends on non-freestanding symbols:" >&2
    echo "$bad" >&2
    exit 1
fi
echo "freestanding: ok ($(printf '%s\n' "$external" | tr '\n' ' '))"
