#!/bin/bash
# Portable cache-directory guards derived from pinned Blood 0.0.23 cache
# selection (compiler/drive_core/paths.blood, compiler/dev/worker.blood,
# compiler/host/cache_paths.blood, compiler/host/confined_fs.blood).
# Host shell only; no compiler, build, external scratch, scope, or Git write.

cache_guard_fail() {
    printf 'cache_guard: %s\n' "$*" >&2
    return 1
}

cache_guard_private_dir() {
    local path="$1" label="$2" owner uid mode
    [ -n "$path" ] || { cache_guard_fail "$label empty path"; return 1; }
    if [ -L "$path" ]; then
        cache_guard_fail "$label must not be a symlink: $path"; return 1
    fi
    [ -d "$path" ] || { cache_guard_fail "$label is not a directory: $path"; return 1; }
    owner="$(stat -c '%u' -- "$path" 2>/dev/null)" || {
        cache_guard_fail "$label cannot be inspected: $path"; return 1;
    }
    uid="$(id -u)" || { cache_guard_fail "$label cannot resolve euid"; return 1; }
    [ "$owner" = "$uid" ] || {
        cache_guard_fail "$label owned by uid $owner, expected $uid: $path"; return 1;
    }
    mode="$(stat -c '%a' -- "$path" 2>/dev/null)" || {
        cache_guard_fail "$label mode cannot be inspected: $path"; return 1;
    }
    [ "$mode" = "700" ] || {
        cache_guard_fail "$label mode $mode is not private 0700: $path"; return 1;
    }
    return 0
}

cache_guard_canonical_dir() {
    local path="$1" label="$2" real
    [ -n "$path" ] || { cache_guard_fail "$label empty path"; return 1; }
    case "$path" in
        /*) ;;
        *) cache_guard_fail "$label must be absolute: $path"; return 1;;
    esac
    if [ -L "$path" ]; then
        cache_guard_fail "$label must not be a symlink: $path"; return 1
    fi
    [ -d "$path" ] || { cache_guard_fail "$label missing directory: $path"; return 1; }
    real="$(CDPATH= cd -- "$path" && pwd -P)" || {
        cache_guard_fail "$label cannot resolve: $path"; return 1;
    }
    [ "$real" = "$path" ] || {
        cache_guard_fail "$label is not canonical ($path -> $real)"; return 1;
    }
    return 0
}

cache_guard_not_under() {
    local path="$1" forbidden="$2" label="$3"
    [ -n "$path" ] && [ -n "$forbidden" ] && [ -n "$label" ] || {
        cache_guard_fail "cache_guard_not_under usage"; return 1;
    }
    case "$path" in
        "$forbidden"|"$forbidden"/*)
            cache_guard_fail "$label forbidden prefix: $path"; return 1;;
    esac
    return 0
}

cache_guard_under_lane() {
    local scr="$1" lane="$2" leaf="${3:-.gated-scratch}" real_lane
    [ -n "$leaf" ] || { cache_guard_fail "scratch leaf empty"; return 1; }
    case "$leaf" in
        */*|.|..) cache_guard_fail "scratch leaf invalid: $leaf"; return 1;;
    esac
    cache_guard_canonical_dir "$scr" scratch || return 1
    cache_guard_canonical_dir "$lane" lane || return 1
    real_lane="$lane"
    case "$scr" in
        "$real_lane/$leaf") ;;
        *) cache_guard_fail "scratch escapes lane: $scr"; return 1;;
    esac
    return 0
}

cache_guard_scratch_tree() {
    local scr="$1" lane="$2" leaf="${3:-.gated-scratch}" rel path
    cache_guard_under_lane "$scr" "$lane" "$leaf" || return 1
    cache_guard_private_dir "$scr" "scratch" || return 1
    local dirs=(
        "work" "work/tmp" "work/.git" "work/db" "work/workspace"
        "work/workspace/scripts" "cache" "cache/pkgcache" "cache/xdg"
        "home" "art"
    )
    for rel in "${dirs[@]}"; do
        path="$scr/$rel"
        cache_guard_private_dir "$path" "scratch/$rel" || return 1
    done
    return 0
}

cache_guard_compiler_cache_dir() {
    # Pinned compiler cache-root invariants: owner-euid real directory, no
    # group/other write bits (mode & 022 == 0), and write/search access.
    local path="$1" label="$2" owner uid mode
    [ -n "$path" ] || { cache_guard_fail "$label empty path"; return 1; }
    if [ -L "$path" ]; then
        cache_guard_fail "$label must not be a symlink: $path"; return 1
    fi
    [ -d "$path" ] || { cache_guard_fail "$label is not a directory: $path"; return 1; }
    owner="$(stat -c '%u' -- "$path" 2>/dev/null)" || {
        cache_guard_fail "$label cannot be inspected: $path"; return 1;
    }
    uid="$(id -u)" || { cache_guard_fail "$label cannot resolve euid"; return 1; }
    [ "$owner" = "$uid" ] || {
        cache_guard_fail "$label owned by uid $owner, expected $uid: $path"; return 1;
    }
    mode="$(stat -c '%a' -- "$path" 2>/dev/null)" || {
        cache_guard_fail "$label mode cannot be inspected: $path"; return 1;
    }
    if (( (8#$mode & 8#022) != 0 )); then
        cache_guard_fail "$label writable by group or others ($mode): $path"; return 1
    fi
    [ -w "$path" ] || { cache_guard_fail "$label is not writable: $path"; return 1; }
    [ -x "$path" ] || { cache_guard_fail "$label is not searchable: $path"; return 1; }
    return 0
}

cache_guard_log_no_fallback() {
    local log="$1"
    [ -n "$log" ] || { cache_guard_fail "fallback log path empty"; return 1; }
    [ -f "$log" ] && [ ! -L "$log" ] || {
        cache_guard_fail "fallback log missing or symlink: $log"; return 1;
    }
    if grep -Eq '(^blood: ignoring |^warning: ignoring .*cache)' -- "$log"; then
        cache_guard_fail "cache fallback/disable warning observed in $log"
        return 1
    fi
    return 0
}
