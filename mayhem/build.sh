#!/usr/bin/env bash
#
# mayhem/build.sh — builds every fuzz target and the functional test suites.
#
# Each target is a Zephyr application built for native_sim/native/64 with
# CONFIG_ARCH_POSIX_LIBFUZZER=y: Zephyr's own build links the whole kernel +
# subsystem under test into a host executable that IS a libFuzzer binary
# (arch/posix adds -fsanitize=fuzzer). Zephyr's CMake drives the compile
# (host/llvm toolchain = clang by name), so the sanitizers are switched on
# through Kconfig (CONFIG_ASAN / CONFIG_UBSAN, derived from $SANITIZER_FLAGS so
# an empty --build-arg SANITIZER_FLAGS= builds without them) and the debug
# flags go in through Zephyr's EXTRA_CFLAGS. No west and no external module
# is needed: ZEPHYR_BASE is this tree.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
export ZEPHYR_BASE="$SRC" ZEPHYR_TOOLCHAIN_VARIANT=host/llvm PYTHONDONTWRITEBYTECODE=1
# Build trees live under build-mayhem/ (gitignored by upstream's `build*/`).
OUT="$SRC/build-mayhem"
mkdir -p "$OUT/bin"

asan=n; ubsan=n
case "$SANITIZER_FLAGS" in *address*) asan=y ;; esac
case "$SANITIZER_FLAGS" in *undefined*) ubsan=y ;; esac

zbuild() { # <name> <app dir> <extra cmake args...>
  local name="$1" app="$2"; shift 2
  # A configured tree is only rebuilt: ninja re-runs Zephyr's CMake by itself when a CMake/Kconfig
  # input changed, while a second explicit configure of a Zephyr build dir errors out (Zephyr moves
  # BOARD etc. out of the cache on the first configure).
  if [ -f "$OUT/$name/build.ninja" ]; then
    ninja -C "$OUT/$name" -j"$MAYHEM_JOBS"
    return
  fi
  cmake -GNinja -B "$OUT/$name" -S "$app" -DBOARD=native_sim/native/64 \
    -DUSER_CACHE_DIR="$OUT/cache" "$@"
  ninja -C "$OUT/$name" -j"$MAYHEM_JOBS"
}

# 1) Fuzz targets (sanitized libFuzzer binaries, DWARF 3). LeakSanitizer is turned off by linking
#    mayhem/lsan_off.c into the runner (mayhem/native_runner.cmake).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
fuzz() { # <target> <app dir>
  zbuild "fuzz-$1" "$2" -DCONFIG_ASAN=$asan -DCONFIG_UBSAN=$ubsan \
    -DEXTRA_CFLAGS="$DEBUG_FLAGS" -DEXTRA_LDFLAGS="$DEBUG_FLAGS" \
    -DCMAKE_PROJECT_INCLUDE="$SRC/mayhem/native_runner.cmake" -DLSAN_OFF_OBJ="$OUT/lsan_off.o" \
    -DMAYHEM_DEBUG_FLAGS="$DEBUG_FLAGS"
  install -m 0755 "$OUT/fuzz-$1/zephyr/zephyr.exe" "$OUT/bin/$1"
}
fuzz dhcpv4-server "$SRC/tests/net/fuzz/dhcpv4/server"
fuzz coap-parse    "$SRC/mayhem/harnesses/coap_parse"
fuzz json-parse    "$SRC/mayhem/harnesses/json_parse"
fuzz http-parser   "$SRC/mayhem/harnesses/http_parser"
fuzz net-ip        "$SRC/mayhem/harnesses/net_ip"
fuzz tftp-client   "$SRC/mayhem/harnesses/tftp_client"
fuzz coap-client   "$SRC/mayhem/harnesses/coap_client"
fuzz dns-parse     "$SRC/mayhem/harnesses/dns_parse"
fuzz mqtt-client   "$SRC/mayhem/harnesses/mqtt_client"

# 2) Upstream's own ztest suites for the fuzzed libraries, with normal flags
#    (no sanitizers), run by mayhem/test.sh.
for t in lib/json net/lib/coap net/lib/http_header_fields; do
  zbuild "test-${t//\//_}" "$SRC/tests/$t" -DEXTRA_CFLAGS="$COVERAGE_FLAGS" -DEXTRA_LDFLAGS="$COVERAGE_FLAGS"
done
