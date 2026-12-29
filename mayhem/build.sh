#!/usr/bin/env bash
#
# mayhem/build.sh — builds (1) the upstream test binaries (relaytest, sendmetric) with the project's
# NORMAL flags, out of tree in mayhem/build-test, for mayhem/test.sh; (2) the sanitized project objects
# and the two libFuzzer harnesses (+ -standalone reproducers). Re-runnable and offline.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

# SanCov instrumentation for libFuzzer coverage feedback, on every project + harness object (the standalone
# reproducers link the same objects; sanitizer runtimes provide the coverage callbacks there).
COV="-fsanitize=fuzzer-no-link"
cd "$SRC"
T="$SRC/mayhem/build-test"
F="$SRC/mayhem/build-fuzz"

# 1) Test build, project's normal flags, from a copy of the sources (mayhem/build-test/src) carrying ONE fix:
#    server.c's server_new() malloc()s the server struct and never initialises reopen_con. With a non-zero
#    leftover, the server thread takes the "reopen" branch on its first pass and calls strmclose() on a stream it
#    never opened, whose zeroed handle is fd 0: close(0). Harmless in the foreground (fd 0 is stdin) but under
#    -D, which closes fds 0-2 first, fd 0 is the first listening socket, so the daemon silently loses it (the
#    heap contents decide, which is why it "sometimes" happens; it did for buftest and dual-*). The fuzz build
#    below uses the unpatched upstream server.c. Upstream ships the bison/flex output, so make must not try to
#    regenerate it (no bison/flex needed): touch the generated files in dependency order.
mkdir -p "$T"
TS="$T/src"
rm -rf "$TS"; mkdir -p "$TS"
git ls-files -z | grep -zv '^mayhem/' | xargs -0 cp -P --parents -t "$TS"
sed -i 's/^\tret->failover = 0;$/\tret->reopen_con = 0;\n&/' "$TS/server.c"
grep -q 'ret->reopen_con = 0;' "$TS/server.c" || { echo "failed to patch server.c" >&2; exit 1; }
( cd "$TS" && touch aclocal.m4 configure Makefile.in config.h.in conffile.tab.c conffile.tab.h conffile.yy.c )
cd "$T"
[ -f Makefile ] || env -u CFLAGS -u LDFLAGS -u CPPFLAGS "$TS/configure" --disable-maintainer-mode \
    CC=clang CFLAGS="-O2 -pipe $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" >/dev/null
env -u CFLAGS -u LDFLAGS make -j"$MAYHEM_JOBS" relaytest sendmetric >/dev/null
cd "$SRC"

# 2) Sanitized project objects. Compiled with the configure-generated config.h (HAVE_GZIP etc. as found).
mkdir -p "$F"
INC="-I$SRC -I$T -DHAVE_CONFIG_H -DGIT_VERSION=\"mayhem\" -pthread"
OBJS=""
for f in md5 consistent-hash receptor allocator router queue server collector aggregator conffile.tab conffile.yy; do
  # router.c:1146 calls stat(pemcert) with pemcert==NULL for every plain (non-TLS) listener when built with
  # OpenSSL; harmless in practice (EFAULT -> mtime 0) but UBSan nonnull-attribute halts on every `listen`
  # config. Relax only that one check, only for that file.
  RELAX=""; [ "$f" = router ] && RELAX="-fno-sanitize=nonnull-attribute"
  $CC $SANITIZER_FLAGS $COV $RELAX $DEBUG_FLAGS -O1 $INC -c "$SRC/$f.c" -o "$F/$f.o"
  OBJS="$OBJS $F/$f.o"
done
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/dispatcher.c" -o "$F/dispatcher.o"
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/mayhem/relay_stubs.c" -o "$F/relay_stubs.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$F/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$F/standalone_main.o"
# libs the configure run found (compression/ssl/regex) — same set the relay links
LIBS=$(sed -n 's/^LIBS = //p' "$T/Makefile")
LIBS="$LIBS $(sed -n 's/^LIBGZIP = //p;s/^LIBLZ4 = //p;s/^LIBSSL = //p;s/^LIBPCRE2 = //p;s/^LIBPCRE = //p;s/^LIBONIGURUMA = //p' "$T/Makefile" | tr '\n' ' ')"

# fuzz_config links dispatcher.o; fuzz_route #includes dispatcher.c itself (static function), so it doesn't.
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/mayhem/fuzz_config.c" -o "$F/fuzz_config.o"
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/mayhem/fuzz_route.c" -o "$F/fuzz_route.o"
# fuzz_gzip / fuzz_lz4: one source, #includes dispatcher.c, compiled once per compression format
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -DFUZZ_GZIP -c "$SRC/mayhem/fuzz_stream.c" -o "$F/fuzz_gzip.o"
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -DFUZZ_LZ4 -c "$SRC/mayhem/fuzz_stream.c" -o "$F/fuzz_lz4.o"
COMMON="$OBJS $F/relay_stubs.o $F/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$F/fuzz_config.o" $COMMON "$F/dispatcher.o" $LIBS -lpthread -lm -o /mayhem/fuzz_config
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS "$F/standalone_main.o" "$F/fuzz_config.o" $COMMON "$F/dispatcher.o" $LIBS -lpthread -lm -o /mayhem/fuzz_config-standalone
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$F/fuzz_route.o" $COMMON $LIBS -lpthread -lm -o /mayhem/fuzz_route
$CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS "$F/standalone_main.o" "$F/fuzz_route.o" $COMMON $LIBS -lpthread -lm -o /mayhem/fuzz_route-standalone
for t in fuzz_gzip fuzz_lz4; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$F/$t.o" $COMMON $LIBS -lpthread -lm -o /mayhem/$t
  $CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS "$F/standalone_main.o" "$F/$t.o" $COMMON $LIBS -lpthread -lm -o /mayhem/$t-standalone
done
