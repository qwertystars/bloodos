#!/bin/bash
# Inert local mock of pinned Blood 0.0.23 cache-root selection. It never
# compiles, builds, executes a compiler, or creates/uses an external cache.
# The fallback token below is a literal sentinel, not a written path.
set -euo pipefail
: "${BLOOD_CACHE_DIR:?mock requires BLOOD_CACHE_DIR}"
marker="${MOCK_INVOCATION_MARKER:-}"
if [ -n "$marker" ]; then
    printf 'mock-blood-invoked\n' >> "$marker"
fi

if [ "${MOCK_FORCE_WARNING:-}" = "var" ]; then
    printf 'blood: ignoring BLOOD_CACHE_DIR (must be an absolute path without dot segments, control bytes, or padding); using "<mock-external-cache-not-touched>"\n'
    printf 'ok: mock var-warning fallback\n'
    exit 0
fi

reject() {
    printf 'blood: ignoring cache directory "%s" (%s); using "<mock-external-cache-not-touched>"\n' \
        "$BLOOD_CACHE_DIR" "$1"
    printf 'ok: mock cache fallback\n'
    exit 0
}

validate_path() {
    local path="$1"
    [ -n "$path" ] || return 1
    case "$path" in
        /*) ;;
        *) return 1;;
    esac
    [ "${path#//}" = "$path" ] || return 1
    [ "${path# }" = "$path" ] && [ "${path% }" = "$path" ] || return 1
    case "/$path/" in
        */./*|*/../*) return 1;;
    esac
    return 0
}
if ! validate_path "$BLOOD_CACHE_DIR"; then
    reject "must be an absolute path without dot segments, control bytes, or padding"
fi
if [ -L "$BLOOD_CACHE_DIR" ]; then
    reject "is a symlink"
fi
if [ ! -d "$BLOOD_CACHE_DIR" ]; then
    reject "is not a directory"
fi
owner="$(stat -c '%u' -- "$BLOOD_CACHE_DIR")"
if [ "$owner" != "$(id -u)" ]; then
    reject "owned by another user"
fi
mode="$(stat -c '%a' -- "$BLOOD_CACHE_DIR")"
if (( (8#$mode & 8#022) != 0 )); then
    reject "writable by group or others; remove write permission with chmod go-w"
fi
if [ ! -w "$BLOOD_CACHE_DIR" ]; then
    reject "is not writable"
fi
if [ ! -x "$BLOOD_CACHE_DIR" ]; then
    reject "is not searchable"
fi
printf 'ok: mock accepted cache "%s"\n' "$BLOOD_CACHE_DIR"
