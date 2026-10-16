#!/bin/sh
# Fails if proto/ objects need any symbol beyond the four freestanding mem* routines.
set -eu
allowed='^(memcpy|memmove|memset|memcmp)$'
bad=$(nm -u "$@" | awk 'NF >= 2 { print $NF }' | sort -u | grep -Ev "$allowed" || true)
if [ -n "$bad" ]; then
    echo "proto/ depends on non-freestanding symbols:" >&2
    echo "$bad" >&2
    exit 1
fi
echo "freestanding: ok ($(nm -u "$@" | awk 'NF >= 2 { print $NF }' | sort -u | tr '\n' ' '))"
