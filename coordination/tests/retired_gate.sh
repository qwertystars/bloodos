#!/bin/bash
# Lightweight host-shell regression test for retired heavy-gate compiler runners.
#
# Targets: boot/test.sh and every tracked immediate components/*/test.sh.
# Contract:
#   - each compiler runner refuses unconditionally with exit 77, including when
#     fake heavy serial markers (BLOODOS_HEAVY_SERIAL=1, BLOODOS_BUILD_JOBS=1)
#     are present;
#   - explicit shell-only STATIC_ONLY options remain usable (fdtable, pipe),
#     while compiler-dependent static-only options remain preserved but blocked
#     behind the retired-gate refusal (ipc, vfs);
#   - no target invokes a compiler, Python, or the retired heavy-job gate.
#
# Only the prefix through the unconditional guard is copied for execution.
# Mutations end in a sentinel, never in the compiler suite. A nested checkout
# alone cannot prevent root discovery from reaching the outer checkout.
# Every target execution happens in a fresh isolated checkout under
# .bloodos/tmp with an empty .bloodos/toolchains tree, a sanitized environment,
# and safe PATH stubs that log and exit 97 if a compiler/emulator/Python command
# is ever invoked. Stubs are diagnostics, not an isolation boundary.
#
# Mutation tests remove each exit-77 guard and, for shell-only static-only
# lanes, disable the static-only branch in an isolated copy to prove this suite
# detects regressions and still invokes no compiler on the mutated path.
#
# Host shell only: no compiler, Python, heavy job, network, or Git writes.
set -u

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd -P)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
SCRATCH_PARENT="$REPO_ROOT/.bloodos/tmp"

if [ -L "$REPO_ROOT/.bloodos" ] || [ -L "$SCRATCH_PARENT" ]; then
    echo "retired_gate/tests: refusing symlinked .bloodos scratch path" >&2
    exit 2
fi
mkdir -p -m 0700 "$SCRATCH_PARENT" || {
    echo "retired_gate/tests: cannot create checkout .bloodos/tmp" >&2
    exit 2
}
SCRATCH="$(mktemp -d "$SCRATCH_PARENT/retired-gate-test.XXXXXX")" || {
    echo "retired_gate/tests: cannot create scratch directory" >&2
    exit 2
}
SCRATCH="$(CDPATH= cd -- "$SCRATCH" && pwd -P)"
cleanup() {
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

STUB_DIR="$SCRATCH/stubs"
mkdir -p "$STUB_DIR" || exit 2
for stub in \
    blood clang clang++ gcc g++ cc c++ ld ld.lld lld llvm-ar as nasm \
    qemu-system-x86_64 python python3 python3.10 python3.11 python3.12 pypy3; do
    cat > "$STUB_DIR/$stub" <<'STUB'
#!/bin/sh
printf '%s\n' "${0##*/}" >> "${RETIRED_GATE_STUB_LOG:-/dev/null}"
exit 97
STUB
    chmod +x "$STUB_DIR/$stub"
done

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

# Names that must never be invoked, even by a mutated script. The QEMU stub is
# included in the stub directory so a mutated boot runner also cannot reach a
# real emulator, but only compiler/Python invocations are treated as failures.
forbidden_stub_regex='.'

TARGETS=("boot/test.sh")
if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        TARGETS+=("$rel")
    done < <(
        git -C "$REPO_ROOT" ls-files -- 'components/*/test.sh' \
            | awk -F/ 'NF == 3 && $1 == "components" && $3 == "test.sh" { print }' \
            | LC_ALL=C sort
    )
else
    for rel in components/*/test.sh; do
        [ -f "$REPO_ROOT/$rel" ] || continue
        TARGETS+=("$rel")
    done
fi

if [ "${#TARGETS[@]}" -lt 2 ]; then
    bad "discover tracked immediate components/*/test.sh targets"
fi

strip_comments() {
    grep -v '^[[:space:]]*#' "$1" || true
}

setup_iso() {
    local iso="$1" rel="$2" copy_lane="$3"
    rm -rf "$iso"
    mkdir -p \
        "$iso/.bloodos/tmp" "$iso/.bloodos/cache" "$iso/.bloodos/toolchains" \
        "$iso/.test-home" "$iso/.test-tmp" || return 1
    chmod 700 \
        "$iso/.bloodos/tmp" "$iso/.bloodos/cache" "$iso/.bloodos/toolchains" \
        "$iso/.test-home" "$iso/.test-tmp" || return 1
    case "$rel" in
        boot/test.sh)
            mkdir -p "$iso/boot" || return 1
            cp "$REPO_ROOT/boot/test.sh" "$iso/boot/test.sh" || return 1
            ;;
        components/*/test.sh)
            local lane
            lane="${rel#components/}"
            lane="${lane%/test.sh}"
            mkdir -p "$iso/components/$lane" || return 1
            if [ "$copy_lane" = "1" ]; then
                rm -rf "$iso/components/$lane"
                cp -R "$REPO_ROOT/components/$lane" "$iso/components/$lane" || return 1
                case "$lane" in
                    pipe)
                        rm -rf "$iso/components/ipc"
                        cp -R "$REPO_ROOT/components/ipc" "$iso/components/ipc" || return 1
                        ;;
                    fdtable)
                        rm -rf "$iso/components/vfs"
                        cp -R "$REPO_ROOT/components/vfs" "$iso/components/vfs" || return 1
                        ;;
                    vm)
                        rm -rf "$iso/components/elf" "$iso/components/memory"
                        cp -R "$REPO_ROOT/components/elf" "$iso/components/elf" || return 1
                        cp -R "$REPO_ROOT/components/memory" "$iso/components/memory" || return 1
                        ;;
                    journal)
                        rm -rf "$iso/components/recovery"
                        cp -R "$REPO_ROOT/components/recovery" "$iso/components/recovery" || return 1
                        ;;
                    introspection)
                        rm -rf "$iso/components/sessions"
                        cp -R "$REPO_ROOT/components/sessions" "$iso/components/sessions" || return 1
                        ;;
                esac
            else
                cp "$REPO_ROOT/$rel" "$iso/components/$lane/test.sh" || return 1
            fi
            ;;
        *)
            return 1
            ;;
    esac
    # Fail before running anything if the guard is absent or moved. For the
    # two longer shell-only prefixes require equality to the reviewed pre-gate
    # source through the end of the static branch.
    local src="$REPO_ROOT/$rel" prefix="$iso/guard-prefix"
    [[ -f $src && ! -L $src && ! -L $iso/$rel ]] || return 1
    awk '/^exit 77$/ {found=1; print; exit} {print} END {exit !found}' "$src" >"$prefix" || return 1
    case "$rel" in
        components/pipe/test.sh|components/fdtable/test.sh)
            local reference="$iso/reference"
            git -C "$REPO_ROOT" show "0edc41d:$rel" >"$reference" || return 1
            sed -i '/^if \[ ! -x "\$BLOOD" \]; then/,$d' "$reference" || return 1
            cmp -s "$reference" <(head -c "$(wc -c <"$reference")" "$prefix") || return 1
            tail -c "+$(($(wc -c <"$reference")+1))" "$prefix" >"$iso/guard" || return 1
            ;;
        *)
            sed '/^#/d; /^$/d' "$prefix" >"$iso/guard" || return 1
            grep -Exq 'set -(u|eu|euo pipefail)' <(head -1 "$iso/guard") || return 1
            sed -i '1d' "$iso/guard" || return 1
            ;;
    esac
    local lane="${rel%/test.sh}"
    lane="${lane##*/}"
    printf '%s\n' "printf '%s\\n' '$lane/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2" \
        'exit 77' >"$iso/expected" || return 1
    sed '/^#/d; /^$/d' "$iso/guard" | cmp -s "$iso/expected" - || return 1
    printf '\nexit 96\n' >>"$prefix" || return 1
    mv "$prefix" "$iso/$rel" || return 1
    chmod +x "$iso/$rel" || return 1
    return 0
}

run_iso() {
    local iso="$1" rel="$2" log="$3" out="$4" err="$5"
    shift 5
    : > "$log"
    (
        cd "$iso" || exit 125
        # The isolated checkout lives under the real checkout's ignored .bloodos/tmp,
        # so checkout-root discovery can still walk up to the real checkout. Pin the
        # workspace, toolchain, and compiler path to the empty isolated .bloodos tree
        # so even a mutated/regressed script cannot reach the real warm toolchain.
        env -i \
            PATH="$STUB_DIR:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
            HOME="$iso/.test-home" \
            TMPDIR="$iso/.test-tmp" TMP="$iso/.test-tmp" TEMP="$iso/.test-tmp" \
            LC_ALL=C LANG=C \
            BLOODOS_WORKSPACE_ROOT="$iso" \
            BLOODOS_TOOLCHAIN="$iso/.bloodos/toolchains/bloodos-toolchain" \
            BLOOD="$iso/.bloodos/toolchains/bloodos-toolchain/v0.0.23/blood" \
            RETIRED_GATE_STUB_LOG="$log" \
            "$@" \
            timeout 20 /bin/bash "$iso/$rel"
    ) >"$out" 2>"$err"
}

needs_lane_for_default() {
    case "$1" in
        components/fdtable/test.sh|components/pipe/test.sh) printf '1' ;;
        *) printf '0' ;;
    esac
}

summary_output() {
    local out="$1" err="$2"
    {
        cat "$out" 2>/dev/null
        cat "$err" 2>/dev/null
    } | tr '\n' ' ' | cut -c1-240
}

# ---------------------------------------------------------------------------
# Static checks: syntax, no retired Python gate/Python invocation, exit 77 guard.
# ---------------------------------------------------------------------------
for rel in "${TARGETS[@]}"; do
    src="$REPO_ROOT/$rel"
    if [ ! -f "$src" ] || [ -L "$src" ]; then
        bad "target exists and is not a symlink: $rel"
        continue
    else
        ok "target exists and is not a symlink: $rel"
    fi
    if [ -x "$src" ]; then
        ok "target is executable: $rel"
    else
        bad "target is executable: $rel"
    fi
    if bash -n "$src" 2>/dev/null; then
        ok "shell syntax: $rel"
    else
        bad "shell syntax: $rel"
    fi

    code="$(strip_comments "$src")"
    if printf '%s\n' "$code" | grep -q 'heavy_job\.py'; then
        bad "no retired heavy-job gate reference: $rel"
    else
        ok "no retired heavy-job gate reference: $rel"
    fi
    if printf '%s\n' "$code" \
        | grep -Eq '(^|[;&|[:space:]])(python[0-9]*(\.[0-9]+)?|pypy3?)([[:space:]]|$)'; then
        bad "no Python invocation: $rel"
    else
        ok "no Python invocation: $rel"
    fi
    if printf '%s\n' "$code" \
        | grep -Eq '^[[:space:]]*exit[[:space:]]+77([[:space:]]|$)'; then
        ok "exit-77 guard present: $rel"
    else
        bad "exit-77 guard present: $rel"
    fi
done

# ---------------------------------------------------------------------------
# Default invocation must exit 77, with and without fake serial markers.
# ---------------------------------------------------------------------------
iso="$SCRATCH/iso-default"
log="$SCRATCH/default.stub.log"
out="$SCRATCH/default.out"
err="$SCRATCH/default.err"
for rel in "${TARGETS[@]}"; do
    copy_lane="$(needs_lane_for_default "$rel")"

    if ! setup_iso "$iso" "$rel" "$copy_lane"; then
        bad "isolated checkout setup: $rel"
        continue
    fi
    run_iso "$iso" "$rel" "$log" "$out" "$err"
    rc=$?
    if [ "$rc" -eq 77 ]; then
        ok "default invocation exits 77: $rel"
    else
        bad "default invocation exits 77: $rel (status $rc; output: $(summary_output "$out" "$err"))"
    fi
    if [ -s "$log" ]; then
        bad "default invocation invokes no safe stub/compiler: $rel ($(tr '\n' ' ' < "$log"))"
    else
        ok "default invocation invokes no safe stub/compiler: $rel"
    fi

    if ! setup_iso "$iso" "$rel" "$copy_lane"; then
        bad "isolated checkout setup for fake markers: $rel"
        continue
    fi
    run_iso "$iso" "$rel" "$log" "$out" "$err" \
        BLOODOS_HEAVY_SERIAL=1 BLOODOS_BUILD_JOBS=1
    rc=$?
    if [ "$rc" -eq 77 ]; then
        ok "fake serial markers still exit 77: $rel"
    else
        bad "fake serial markers still exit 77: $rel (status $rc; output: $(summary_output "$out" "$err"))"
    fi
    if [ -s "$log" ]; then
        bad "fake-marker invocation invokes no safe stub/compiler: $rel ($(tr '\n' ' ' < "$log"))"
    else
        ok "fake-marker invocation invokes no safe stub/compiler: $rel"
    fi
done

# ---------------------------------------------------------------------------
# Explicit static-only options. Shell-only options remain runnable; compiler-
# dependent static-only options remain preserved but blocked at exit 77.
# Format: target:variable:expected-status
# ---------------------------------------------------------------------------
STATIC_OPTIONS=(
    "components/fdtable/test.sh:BLOODOS_FDTABLE_STATIC_ONLY:0"
    "components/ipc/test.sh:BLOODOS_IPC_STATIC_ONLY:77"
    "components/pipe/test.sh:BLOODOS_PIPE_STATIC_ONLY:0"
    "components/vfs/test.sh:BLOODOS_VFS_STATIC_ONLY:77"
)

for spec in "${STATIC_OPTIONS[@]}"; do
    rel="${spec%%:*}"
    rest="${spec#*:}"
    var="${rest%%:*}"
    want="${rest#*:}"
    src="$REPO_ROOT/$rel"
    code="$(strip_comments "$src")"
    if printf '%s\n' "$code" \
        | grep -Eq "(^|[^A-Za-z0-9_])${var}([^A-Za-z0-9_]|$)"; then
        ok "static-only option preserved in executable text: $var ($rel)"
    else
        bad "static-only option preserved in executable text: $var ($rel)"
    fi

    if ! setup_iso "$iso" "$rel" 1; then
        bad "isolated checkout setup for $var ($rel)"
        continue
    fi
    run_iso "$iso" "$rel" "$log" "$out" "$err" "${var}=1"
    rc=$?
    if [ "$rc" -eq "$want" ]; then
        ok "static-only ${var}=1 exits $want ($rel)"
    else
        bad "static-only ${var}=1 exits $want ($rel; status $rc; output: $(summary_output "$out" "$err"))"
    fi
    if [ "$want" -eq 0 ]; then
        if grep -qi 'static-only' "$out" "$err" 2>/dev/null; then
            ok "static-only branch ran ($rel)"
        else
            bad "static-only branch ran ($rel)"
        fi
    fi
    if [ -s "$log" ]; then
        bad "static-only invokes no safe stub/compiler ($rel; $(tr '\n' ' ' < "$log"))"
    else
        ok "static-only invokes no safe stub/compiler ($rel)"
    fi
done

# ---------------------------------------------------------------------------
# Mutation: removing exit-77 guards must be caught, and the mutated path still
# must not invoke any compiler/Python (isolated checkout + safe stubs).
# ---------------------------------------------------------------------------
iso_mut="$SCRATCH/iso-mutant"
mut_file="$SCRATCH/mutated-script"
for rel in "${TARGETS[@]}"; do
    copy_lane="$(needs_lane_for_default "$rel")"
    if ! setup_iso "$iso_mut" "$rel" "$copy_lane"; then
        bad "mutation isolated checkout setup: $rel"
        continue
    fi
    src="$iso_mut/$rel"
    if ! awk '
        /^[[:space:]]*exit[[:space:]]+77([[:space:]]|$)/ {
            print ": retired-gate mutation removed exit 77"
            removed++
            next
        }
        { print }
        END { exit (removed > 0 ? 0 : 1) }
    ' "$src" > "$mut_file"; then
        bad "mutation removed exit-77 guard: $rel (no guard line found)"
        continue
    fi
    cp "$mut_file" "$src" || { bad "mutation install: $rel"; continue; }
    chmod +x "$src" || { bad "mutation chmod: $rel"; continue; }
    if cmp -s "$src" "$REPO_ROOT/$rel"; then
        bad "mutation changed target: $rel"
        continue
    fi

    run_iso "$iso_mut" "$rel" "$log" "$out" "$err" \
        BLOODOS_HEAVY_SERIAL=1 BLOODOS_BUILD_JOBS=1
    rc=$?
    if [ "$rc" -ne 96 ]; then
        bad "mutation must reach sentinel: $rel (status $rc)"
    else
        ok "mutation catches removed exit-77 guard: $rel (mutant status $rc)"
    fi
    if grep -Eq "$forbidden_stub_regex" "$log" 2>/dev/null; then
        bad "mutant invokes no compiler/Python stub: $rel ($(tr '\n' ' ' < "$log"))"
    else
        ok "mutant invokes no compiler/Python stub: $rel"
    fi
done

# Mutation for shell-only static-only preservation: disabling the static-only
# branch must be caught when the explicit option is requested.
for spec in \
    "components/fdtable/test.sh:BLOODOS_FDTABLE_STATIC_ONLY" \
    "components/pipe/test.sh:BLOODOS_PIPE_STATIC_ONLY"; do
    rel="${spec%%:*}"
    var="${spec#*:}"
    if ! setup_iso "$iso_mut" "$rel" 1; then
        bad "static-only mutation isolated checkout setup: $rel"
        continue
    fi
    src="$iso_mut/$rel"
    if ! awk -v var="$var" '
        index($0, var ":-0}") > 0 && $0 ~ /= "1"/ {
            sub(/= "1"/, "= \"0\"")
            changed++
        }
        { print }
        END { exit (changed > 0 ? 0 : 1) }
    ' "$src" > "$mut_file"; then
        bad "static-only mutation disabled branch: $rel (pattern not found)"
        continue
    fi
    cp "$mut_file" "$src" || { bad "static-only mutation install: $rel"; continue; }
    chmod +x "$src" || { bad "static-only mutation chmod: $rel"; continue; }
    if cmp -s "$src" "$REPO_ROOT/$rel"; then
        bad "static-only mutation changed target: $rel"
        continue
    fi

    run_iso "$iso_mut" "$rel" "$log" "$out" "$err" "${var}=1"
    rc=$?
    if [ "$rc" -ne 77 ]; then
        bad "static-only mutation must reach refusal: $rel (status $rc)"
    else
        ok "static-only mutation is caught: $rel (mutant status $rc)"
    fi
    if grep -Eq "$forbidden_stub_regex" "$log" 2>/dev/null; then
        bad "static-only mutant invokes no compiler/Python stub: $rel ($(tr '\n' ' ' < "$log"))"
    else
        ok "static-only mutant invokes no compiler/Python stub: $rel"
    fi
done

printf 'retired_gate/tests: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then
    exit 1
fi
exit 0
