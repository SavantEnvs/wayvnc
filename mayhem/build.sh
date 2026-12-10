#!/usr/bin/env bash
#
# mayhem/build.sh — build wayvnc's fuzz harnesses and its unit tests.
#
# wayvnc's meson build needs a full Wayland/VNC stack for the wayvnc binary; the harnesses need only
# the parsers wayvnc owns, so each harnessed source file under src/ is compiled here directly, with the
# same defines meson passes (-D_GNU_SOURCE -DAML_UNSTABLE_API=1 -DPROJECT_VERSION), instrumented with
# $SANITIZER_FLAGS, and linked against the pinned aml/neatvnc in /opt/toolchains/deps (Dockerfile).
# Everything lands in mayhem/build/ (gitignored by upstream's `build` rule), so re-runs are idempotent.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${PKG_CONFIG_PATH:=/opt/toolchains/deps/aml-1.0.0/lib/pkgconfig:/opt/toolchains/deps/neatvnc-1.1-dev/lib/pkgconfig}"
export PKG_CONFIG_PATH

cd "${SRC:-/mayhem}"
OUT=mayhem/build
rm -rf "$OUT"
mkdir -p "$OUT/obj" "$OUT/tests"

DEFS=(-D_GNU_SOURCE -DAML_UNSTABLE_API=1 '-DPROJECT_VERSION="0.11-dev"' -std=gnu11 -Iinclude)
# shellcheck disable=SC2207
DEP_CFLAGS=($(pkg-config --cflags jansson wayland-client neatvnc aml1))
# shellcheck disable=SC2207
NVNC_LIBS=($(pkg-config --static --libs neatvnc aml1))
# shellcheck disable=SC2207
BASE_LIBS=($(pkg-config --libs jansson wayland-client) -lpthread -lm)

# 1) The project sources the harnesses reach, sanitized + SanCov-instrumented (DWARF 3).
# shellcheck disable=SC2086
FUZZ_CFLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1)
INSTR=(-fsanitize=fuzzer-no-link)
[ -n "$LIB_FUZZING_ENGINE" ] || INSTR=()
SRCS=(cfg ctl-server ctl-client ctl-commands json-ipc util strlcpy option-parser table-printer)
for s in "${SRCS[@]}"; do
  "$CC" "${FUZZ_CFLAGS[@]}" "${INSTR[@]}" "${DEFS[@]}" "${DEP_CFLAGS[@]}" -c "src/$s.c" -o "$OUT/obj/$s.o" &
done
"$CC" "${FUZZ_CFLAGS[@]}" -c mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o" &
"$CC" "${FUZZ_CFLAGS[@]}" -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o" &
wait

o() { for s in "$@"; do printf '%s ' "$OUT/obj/$s.o"; done; }
declare -A OBJS LIBS
OBJS[fuzz_ctl_server]="$(o ctl-server json-ipc ctl-commands util strlcpy)"
LIBS[fuzz_ctl_server]="${NVNC_LIBS[*]} ${BASE_LIBS[*]}"
OBJS[fuzz_ctl_client]="$(o ctl-client json-ipc ctl-commands util strlcpy option-parser table-printer)"
LIBS[fuzz_ctl_client]="${BASE_LIBS[*]}"
OBJS[fuzz_cfg_load]="$(o cfg)"
LIBS[fuzz_cfg_load]=""
OBJS[fuzz_option_parser]="$(o option-parser table-printer strlcpy)"
LIBS[fuzz_option_parser]=""

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for h in fuzz_ctl_server fuzz_ctl_client fuzz_cfg_load fuzz_option_parser; do
  "$CC" "${FUZZ_CFLAGS[@]}" "${INSTR[@]}" "${DEFS[@]}" "${DEP_CFLAGS[@]}" \
      -c "mayhem/harnesses/$h.c" -o "$OUT/obj/$h.o"
  # shellcheck disable=SC2086
  "$CC" "${FUZZ_CFLAGS[@]}" $LIB_FUZZING_ENGINE "$OUT/obj/$h.o" ${OBJS[$h]} "$OUT/obj/lsan_off.o" \
      ${LIBS[$h]} -o "$OUT/$h"
  # shellcheck disable=SC2086
  "$CC" "${FUZZ_CFLAGS[@]}" "$OUT/obj/$h.o" "$OUT/obj/standalone_main.o" ${OBJS[$h]} "$OUT/obj/lsan_off.o" \
      ${LIBS[$h]} -o "$OUT/$h-standalone"
done

# 3) Upstream's unit tests (test/meson.build), with normal flags, for mayhem/test.sh.
# shellcheck disable=SC2086
"$CC" -O2 $COVERAGE_FLAGS "${DEFS[@]}" test/table-printer-test.c src/table-printer.c -o "$OUT/tests/table-printer"
# shellcheck disable=SC2086
"$CC" -O2 $COVERAGE_FLAGS "${DEFS[@]}" test/option-parser-test.c src/option-parser.c src/table-printer.c src/strlcpy.c \
    -o "$OUT/tests/option-parser"
# A known-answer check of cfg_load() (the config parser two targets above fuzz).
# shellcheck disable=SC2086
"$CC" -O2 $COVERAGE_FLAGS "${DEFS[@]}" mayhem/cfg-test.c src/cfg.c -o "$OUT/tests/cfg"

echo "built: $(ls "$OUT")"
