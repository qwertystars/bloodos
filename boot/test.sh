#!/bin/bash
# Reproducible boot milestone verification: builds the Blood payload and Blood image
# emitter, boots the image in QEMU, runs positive and negative controls, and publishes
# the deterministic boot artifact under boot/out/.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
if [ -f "$TOOL/env.sh" ]; then
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
QEMU="${QEMU:-qemu-system-x86_64}"
WORK="${BLOODOS_BOOT_WORK:-$TOOL/boot-test}"
OUT="$ROOT/boot/out"
mkdir -p "$WORK" "$OUT"

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

expect_eq() {
    label="$1"
    got="$2"
    want="$3"
    if [ "$got" = "$want" ]; then ok "$label (exit $got)"; else bad "$label (got $got, want $want)"; fi
}

expect_nonzero_not() {
    label="$1"
    got="$2"
    forbidden="$3"
    if [ "$got" != "0" ] && [ "$got" != "$forbidden" ]; then
        ok "$label (exit $got, not $forbidden)"
    else
        bad "$label (got $got, forbidden $forbidden/0)"
    fi
}

run_qemu() {
    image="$1"
    set +e
    timeout 8 "$QEMU" -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot >/dev/null 2>&1
    rc=$?
    printf '%s' "$rc"
}

if [ ! -x "$BLOOD" ]; then
    echo "boot/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
if ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "boot/test: missing QEMU at $QEMU" >&2
    exit 2
fi

# 1. Check and compile the Blood kernel payload via the direct x64 standalone backend.
(
    cd "$ROOT/boot/kernel" || exit 1
    "$BLOOD" check . >/dev/null
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
        "$BLOOD" build --dev boot.kernel.main -o "$WORK/kernel-payload.elf" >/dev/null
) || { bad "build Blood kernel payload"; exit 1; }
ok "build Blood kernel payload"

# 2. Check and compile the Blood image emitter on the host.
(
    cd "$ROOT/toolchain/boot_emit" || exit 1
    "$BLOOD" check . >/dev/null
    "$BLOOD" build --dev boot.emit.main -o "$WORK/boot-emit" >/dev/null
) || { bad "build Blood image emitter"; exit 1; }
ok "build Blood image emitter"

# 3. Emit the multiboot image twice and verify determinism.
rm -f "$WORK/boot-image.elf" "$WORK/boot-image-2.elf"
"$WORK/boot-emit" "$WORK/kernel-payload.elf" "$WORK/boot-image.elf" >/dev/null 2>&1 || bad "emit positive image"
"$WORK/boot-emit" "$WORK/kernel-payload.elf" "$WORK/boot-image-2.elf" >/dev/null 2>&1 || bad "emit positive image again"
if cmp -s "$WORK/boot-image.elf" "$WORK/boot-image-2.elf"; then ok "image emitter is deterministic"; else bad "image emitter determinism"; fi

# 4. Compiled Blood payload returns 42 on host Linux (its standalone startup uses only exit_group).
set +e
"$WORK/kernel-payload.elf"
got=$?
set -e
expect_eq "Blood payload host return" "$got" 42

# 5. Positive QEMU boot: AL=42 -> isa-debug-exit 85.
got="$(run_qemu "$WORK/boot-image.elf")"
expect_eq "positive QEMU boot" "$got" 85

# 6. Negative control: alternate Blood payload returns 41 -> QEMU 83, not 85.
(
    cd "$ROOT/boot/tests/negative" || exit 1
    "$BLOOD" check . >/dev/null
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
        "$BLOOD" build --dev boot.negative.main -o "$WORK/negative-payload.elf" >/dev/null
) || bad "build negative Blood payload"
set +e
"$WORK/negative-payload.elf"
got=$?
set -e
expect_eq "negative Blood payload host return" "$got" 41
"$WORK/boot-emit" "$WORK/negative-payload.elf" "$WORK/negative-image.elf" >/dev/null 2>&1 || bad "emit negative image"
got="$(run_qemu "$WORK/negative-image.elf")"
expect_eq "negative Blood payload QEMU boot" "$got" 83

# 7. Negative control: emitter --skip-call exits 1 (value 0), never 85.
"$WORK/boot-emit" "$WORK/kernel-payload.elf" "$WORK/skip-image.elf" --skip-call >/dev/null 2>&1 || bad "emit skip-call control"
got="$(run_qemu "$WORK/skip-image.elf")"
expect_eq "skip-call control QEMU boot" "$got" 1

# 8. Negative control: invalid input is refused and writes no output.
printf 'not an elf\n' > "$WORK/bad-input.bin"
rm -f "$WORK/bad-image.elf"
set +e
"$WORK/boot-emit" "$WORK/bad-input.bin" "$WORK/bad-image.elf" >"$WORK/bad-emit.out" 2>&1
bad_emit_rc=$?
set -e
expect_nonzero_not "emitter rejects non-ELF input" "$bad_emit_rc" 0
if [ ! -e "$WORK/bad-image.elf" ]; then ok "rejected input creates no image"; else bad "rejected input left an image"; fi

# 9. Negative control: QEMU refuses the raw ELF64 payload without the multiboot image wrapper.
got="$(run_qemu "$WORK/kernel-payload.elf")"
expect_nonzero_not "QEMU rejects raw ELF64 payload" "$got" 85

# 10. Guest image properties: ELF32 static dynamic-free, no libc strings.
if readelf -h "$WORK/boot-image.elf" 2>/dev/null | grep -q 'Class:.*ELF32'; then ok "image is ELF32"; else bad "image is not ELF32"; fi
if readelf -d "$WORK/boot-image.elf" 2>&1 | grep -qi 'no dynamic section'; then ok "image has no dynamic section"; else bad "image has unexpected dynamic section"; fi
if ! strings -a "$WORK/boot-image.elf" 2>/dev/null | grep -Eiq 'libc\.so|ld-linux|glibc'; then ok "image has no foreign libc strings"; else bad "image contains foreign libc strings"; fi

# 11. Publish deterministic positive artifacts and checksums.
cp "$WORK/boot-image.elf" "$OUT/boot-image.elf"
cp "$WORK/kernel-payload.elf" "$OUT/kernel-payload.elf"
chmod 644 "$OUT/boot-image.elf"
chmod 755 "$OUT/kernel-payload.elf"
( cd "$OUT" && sha256sum boot-image.elf kernel-payload.elf > SHA256SUMS )
ok "published boot/out/boot-image.elf and SHA256SUMS"

printf 'boot/test: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then exit 1; fi
