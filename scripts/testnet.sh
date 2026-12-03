#!/usr/bin/env bash
#
# testnet.sh -- spin up a self-contained MOOR network on loopback and prove a
# client can build a circuit and carry traffic through it end to end.
#
# This is MOOR's equivalent of Tor's chutney: one command stands up a DA, a
# set of relays, and a client (all with TestingNetwork enabled), waits for a
# consensus to form, then fetches a page from a local origin server *through*
# the onion circuit and checks the bytes come back intact. Exits non-zero on
# any failure, so it also serves as the network's end-to-end regression test.
#
# Usage:   scripts/testnet.sh [NUM_RELAYS] [RUN_DIR]
#   NUM_RELAYS  number of relays to launch (default 3; minimum 3 for a 3-hop
#               circuit with distinct hops)
#   RUN_DIR     where to put keys/logs (default: a fresh mktemp dir)
#
# Env:     MOOR=/path/to/moor   override the binary (default: ./moor)
#
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOOR="${MOOR:-$HERE/moor}"
NREL="${1:-3}"
RUN="${2:-$(mktemp -d /tmp/moor-testnet.XXXXXX)}"

DIRPORT=9030
OR_BASE=9040          # relay r{n} listens on OR_BASE+n
SOCKS=19050
ORIGIN=18080          # local origin HTTP server the exit connects to

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  # kill any stragglers we launched under this RUN dir
  pkill -f "DataDirectory $RUN/" 2>/dev/null
  [ -n "${ORIGIN_PID:-}" ] && kill "$ORIGIN_PID" 2>/dev/null
}
trap cleanup EXIT INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
[ -x "$MOOR" ] || fail "moor binary not found/executable at $MOOR (run 'make' first)"
[ "$NREL" -ge 3 ] || fail "need at least 3 relays for a 3-hop circuit"

echo "== MOOR testnet =="
echo "   binary : $MOOR"
echo "   run dir: $RUN"
echo "   relays : $NREL"
rm -rf "$RUN"; mkdir -p "$RUN/DA" "$RUN/cli" "$RUN/www" "$RUN/hs" "$RUN/hskeys"
for n in $(seq 1 "$NREL"); do mkdir -p "$RUN/r$n"; done

# --- local origin server (the "website" the exit connects to) ---
pkill -f "http.server $ORIGIN" 2>/dev/null; sleep 1
echo "moor-testnet-ok $(date +%s)" > "$RUN/www/probe.txt"
( cd "$RUN/www" && exec python3 -m http.server "$ORIGIN" --bind 127.0.0.1 ) \
    >"$RUN/origin.log" 2>&1 &
ORIGIN_PID=$!
# Confirm the origin actually bound — a stale server on this port would
# otherwise serve the wrong bytes and make the circuit test lie.
sleep 1
probe_want="$(cat "$RUN/www/probe.txt")"
if [ "$(curl -s --max-time 5 "http://127.0.0.1:$ORIGIN/probe.txt" 2>/dev/null)" != "$probe_want" ]; then
    fail "origin server did not bind cleanly on :$ORIGIN (port already in use?)"
fi

# --- DA enclave keypair ---
echo "== keygen DA enclave =="
"$MOOR" --keygen-enclave --advertise 127.0.0.1 --data-dir "$RUN/DA" >"$RUN/kg.out" 2>/dev/null
grep -aE "^127\.0\.0\.1:$DIRPORT [0-9a-f]" "$RUN/kg.out" | head -1 > "$RUN/net.enclave"
[ -s "$RUN/net.enclave" ] || fail "keygen produced no enclave line (see $RUN/kg.out)"

launch() {  # launch LOGFILE -- args...
  local log="$1"; shift
  setsid "$@" >"$log" 2>&1 </dev/null &
  PIDS+=("$!")
}

common=(--enclave "$RUN/net.enclave" --testing-network -v)

echo "== launch DA (:$DIRPORT) =="
launch "$RUN/DA.log" "$MOOR" --mode da --DirPort "$DIRPORT" \
  --DataDirectory "$RUN/DA" --advertise 127.0.0.1 "${common[@]}"

# wait for DA to listen
for i in $(seq 1 30); do grep -qa "DA listening" "$RUN/DA.log" && break; sleep 0.3; done

echo "== launch $NREL relays =="
for n in $(seq 1 "$NREL"); do
  launch "$RUN/r$n.log" "$MOOR" --mode relay --ORPort "$((OR_BASE+n))" \
    --DataDirectory "$RUN/r$n" --advertise 127.0.0.1 --Nickname "r$n" \
    --guard --exit "${common[@]}"
done

# wait for the consensus to carry all relays
echo -n "== waiting for consensus with $NREL relays "
ok=0
for i in $(seq 1 60); do
  if grep -aqE "consensus built with $NREL relays" "$RUN/DA.log"; then ok=1; break; fi
  echo -n "."; sleep 1
done
echo
[ "$ok" = 1 ] || fail "DA never built a consensus with $NREL relays (see $RUN/DA.log)"
echo "   consensus OK"

echo "== launch hidden service (forwards .moor -> origin :$ORIGIN) =="
launch "$RUN/hs.log" "$MOOR" --mode hs --hs-dir "$RUN/hskeys" --hs-port "$ORIGIN" \
  --DataDirectory "$RUN/hs" "${common[@]}"
# wait for the HS to publish its descriptor and establish intro points
echo -n "== waiting for HS descriptor publish + intro circuits "
ok=0
for i in $(seq 1 60); do
  if grep -aqE "registered intro circuit" "$RUN/hs.log"; then ok=1; break; fi
  echo -n "."; sleep 1
done
echo
HS_ADDR="$(cat "$RUN/hskeys/hostname" 2>/dev/null)"
[ "$ok" = 1 ] && [ -n "$HS_ADDR" ] || fail "HS never published / established intros (see $RUN/hs.log)"
echo "   HS published: $HS_ADDR"

echo "== launch client (SOCKS :$SOCKS) =="
launch "$RUN/cli.log" "$MOOR" --mode client --SocksPort "$SOCKS" \
  --DataDirectory "$RUN/cli" "${common[@]}"

# wait for a prebuilt circuit
echo -n "== waiting for a built circuit "
ok=0
for i in $(seq 1 60); do
  if grep -aqE "built: 3 hops|circuit .* ready" "$RUN/cli.log"; then ok=1; break; fi
  echo -n "."; sleep 1
done
echo
[ "$ok" = 1 ] || fail "client never built a circuit (see $RUN/cli.log)"
echo "   circuit OK"

echo "== fetch through the circuit =="
got="$(curl -s --max-time 30 -x "socks5h://127.0.0.1:$SOCKS" \
        "http://127.0.0.1:$ORIGIN/probe.txt" 2>/dev/null)"
want="$(cat "$RUN/www/probe.txt")"
[ "$got" = "$want" ] || { echo "   got : '$got'"; echo "   want: '$want'";
  fail "plain-exit payload mismatch through circuit (logs in $RUN)"; }
echo "   >>> exit circuit OK: fetched '$got' through a 3-hop PQ circuit"

echo "== fetch the hidden service ($HS_ADDR) =="
hsgot="$(curl -s --max-time 45 -x "socks5h://127.0.0.1:$SOCKS" \
          "http://$HS_ADDR/probe.txt" 2>/dev/null)"
[ "$hsgot" = "$want" ] || { echo "   got : '$hsgot'"; echo "   want: '$want'";
  fail "hidden-service payload mismatch (logs in $RUN)"; }
echo "   >>> hidden service OK: fetched '$hsgot' via rendezvous"

echo
echo "PASS: exit circuit + hidden service both carry traffic end to end"
exit 0
