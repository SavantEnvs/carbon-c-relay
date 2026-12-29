#!/usr/bin/env bash
#
# mayhem/test.sh — RUN upstream's own functional suite (test/run-test.sh) against the relaytest binary that
# mayhem/build.sh built with normal flags. Each test feeds metrics to `relaytest -t -f <config>` and diffs the
# routing/rewrite/aggregation output against upstream's golden `.out` file. The server tests (.stst) start
# relaytest as a daemon on a unix socket in a temp dir and feed it with sendmetric (plain, udp, tcp, gzip, lz4).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build-test"
if [ ! -x "$B/relaytest" ]; then
  echo "missing $B/relaytest: mayhem/build.sh must build it" >&2
  emit_ctrf "carbon-c-relay-run-test" 0 1
  exit 1
fi

# run-test.sh hardcodes EXEC=../relaytest; point it at the out-of-tree build
# The server tests connect right after the daemonised relay returns; on a loaded container that races the
# relay's start-up (broken pipe on the first send), so the copy waits until the relay logs that it is up.
# Only timing changes: the payloads, configs and the diff against the expected output are upstream's.
sed -e "s#^EXEC=.*#EXEC=$B/relaytest#" -e "s#^SMEXEC=.*#SMEXEC=$B/sendmetric#" \
    -e 's#^\( *\)echo -n "relay ${id} "$#&; for _w in $(seq 100); do grep -q "startup sequence complete" "${output}" 2>/dev/null \&\& break; sleep 0.1; done#' \
    test/run-test.sh > "$B/run-test.sh"
grep -q 'startup sequence complete' "$B/run-test.sh" || { echo "failed to patch run-test.sh" >&2; emit_ctrf "carbon-c-relay-run-test" 0 1; exit 1; }

# upstream's own list (Makefile.am CRTESTS): the non-SSL `make check` set, config and server tests alike, all of it.
# (buftest, dual-udp, dual-tcp and dual-lz4 used to fail here: a malloc'd, never-initialised server flag made a
# server thread close(0), which under -D is the first listening socket. build.sh's test build fixes that one
# line; see the comment there.) EXCLUDE is kept for any test that cannot run, by name with its reason; empty now.
EXCLUDE=" "
names=$(sed -n '/^CRTESTS = /,/NULL/p' Makefile.am | grep -oE '^\s+[a-z0-9-]+' | tr -d '\t ' | tr '\n' ' ')
[ -n "$names" ] || { echo "no CRTESTS found in Makefile.am" >&2; emit_ctrf "carbon-c-relay-run-test" 0 1; exit 1; }

# One run-test.sh invocation per test: it exits at the first send failure and leaves its relays running,
# which would hold the fixed TCP port 3020 for the next test.
passed=0; failed=0; skipped=0; failedlist=""
for t in $names; do
  case "$EXCLUDE" in *" $t "*) echo "$t: SKIP (excluded, see EXCLUDE)"; skipped=$((skipped+1)); continue;; esac
  out=$(cd test && timeout 300 bash "$B/run-test.sh" "$t" 2>&1)
  pkill -f "$B/relaytest" 2>/dev/null; sleep 1
  echo "$out" | grep -vE '^[.+*-]|^generating|^Certificate|^subject' | tail -15
  line=$(echo "$out" | grep -E '^Ran [0-9]+ tests with [0-9]+ failing' | tail -1)
  n=$(echo "$line" | sed -nE 's/^Ran ([0-9]+) tests.*/\1/p'); f=$(echo "$line" | sed -nE 's/.* with ([0-9]+) failing.*/\1/p')
  if [ -z "$n" ] || [ "$n" -eq 0 ]; then failed=$((failed+1)); failedlist="$failedlist $t"; continue; fi
  passed=$((passed+n-f)); failed=$((failed+f)); [ "$f" -eq 0 ] || failedlist="$failedlist $t"
done
[ -z "$failedlist" ] || echo "failed:$failedlist"
[ $((passed+failed)) -gt 0 ] || failed=1
emit_ctrf "carbon-c-relay-run-test" "$passed" "$failed" "$skipped"
