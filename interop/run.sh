#!/bin/bash
# End-to-end FLIC interoperability test: ndn-cxx (C++) <-> ndnd (Go) <-> icn-clj (Clojure).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/interop/work"
BIN="$ROOT/build/bin"
CPP="$ROOT/build/cpp/bin"
if [[ -z "${NDND_BIN:-}" ]]; then
  if command -v ndnd >/dev/null 2>&1; then
    NDND_BIN="$(command -v ndnd)"
  elif [[ -x "$HOME/Documents/ndn-ice/bin/ndnd" ]]; then
    NDND_BIN="$HOME/Documents/ndn-ice/bin/ndnd"
  else
    NDND_BIN="ndnd"
  fi
fi
NDND_CONFIG="$ROOT/interop/ndnd-flic.yml"
SOCKET="/tmp/flic-ndnd.sock"
PORT=7373

CLJ_DIR="$ROOT/clj"
if ! command -v java >/dev/null 2>&1 && [[ -x /opt/homebrew/opt/openjdk/bin/java ]]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk
  export PATH="$JAVA_HOME/bin:$PATH"
fi
if command -v clojure >/dev/null 2>&1; then
  HAVE_CLJ=1
  clj-put() { (cd "$CLJ_DIR" && clojure -M:flic-put "$@"); }
  clj-get() { (cd "$CLJ_DIR" && clojure -M:flic-get "$@"); }
  clj-serve() { (cd "$CLJ_DIR" && clojure -M:flic-serve "$@"); }
else
  HAVE_CLJ=0
  clj-put() { echo "clojure not found" >&2; exit 1; }
  clj-get() { echo "clojure not found" >&2; exit 1; }
  clj-serve() { echo "clojure not found" >&2; exit 1; }
fi

mkdir -p "$WORK"
cd "$WORK"

make -C "$ROOT" all >/dev/null

python3 - <<'PY'
import random
r = random.Random(42)
with open('input.bin', 'wb') as f:
    f.write(bytes(r.randrange(256) for _ in range(1024 * 1024)))
PY

COMMON_PUT=(--chunk 4096 --data-ptrs 32 --manifest-ptrs 8
            --data-prefix /test/data --manifest-prefix /test/mfst
            --locator /locator/a --locator /locator/b)
COMMON_GO=(-chunk 4096 -data-ptrs 32 -manifest-ptrs 8
           -data-prefix /test/data -manifest-prefix /test/mfst
           -locator /locator/a -locator /locator/b)

echo "== local store interop =="
rm -rf store_cpp store_go
"$CPP/flic-put" "${COMMON_PUT[@]}" input.bin store_cpp >/dev/null
"$BIN/flic-put" "${COMMON_GO[@]}" input.bin store_go >/dev/null
diff -r store_cpp store_go
echo "PASS: stores are byte-identical"

"$CPP/flic-get" store_go out_cpp_from_go.bin >/dev/null
"$BIN/flic-get" store_cpp out_go_from_cpp.bin >/dev/null
cmp input.bin out_cpp_from_go.bin
cmp input.bin out_go_from_cpp.bin
echo "PASS: cross-language fetch (both directions)"

if [[ $HAVE_CLJ = 1 ]]; then
  rm -rf store_clj
  clj-put "${COMMON_PUT[@]}" "$WORK/input.bin" "$WORK/store_clj" >/dev/null
  diff -r store_cpp store_clj
  echo "PASS: Clojure store byte-identical with C++/Go"

  clj-get "$WORK/store_cpp" "$WORK/out_clj_from_cpp.bin" >/dev/null
  "$CPP/flic-get" store_clj out_cpp_from_clj.bin >/dev/null
  "$BIN/flic-get" store_clj out_go_from_clj.bin >/dev/null
  cmp input.bin out_clj_from_cpp.bin
  cmp input.bin out_cpp_from_clj.bin
  cmp input.bin out_go_from_clj.bin
  echo "PASS: Clojure cross-language fetch (both directions)"
else
  echo "SKIP: clojure CLI not found"
fi

echo "== build option variants =="
rm -rf ns_cpp ns_go
"$CPP/flic-put" --chunk 4096 --data-ptrs 16 --manifest-ptrs 4 \
  --data-prefix /t/d --manifest-prefix /t/m --no-sizes --no-digests \
  input.bin ns_cpp >/dev/null
"$BIN/flic-put" -chunk 4096 -data-ptrs 16 -manifest-ptrs 4 \
  -data-prefix /t/d -manifest-prefix /t/m -sizes=false -digests=false \
  input.bin ns_go >/dev/null
diff -r ns_cpp ns_go
"$BIN/flic-get" ns_cpp ns_out.bin >/dev/null
cmp input.bin ns_out.bin
echo "PASS: no sizes/digests"

rm -rf pf_cpp pf_go
"$CPP/flic-put" --naming prefix --chunk 4096 --data-ptrs 16 --manifest-ptrs 4 \
  --data-prefix /t/pd --manifest-prefix /t/pm input.bin pf_cpp >/dev/null
"$BIN/flic-put" -naming prefix -chunk 4096 -data-ptrs 16 -manifest-ptrs 4 \
  -data-prefix /t/pd -manifest-prefix /t/pm input.bin pf_go >/dev/null
diff -r pf_cpp pf_go
"$CPP/flic-get" pf_go pf_out.bin >/dev/null
cmp input.bin pf_out.bin
echo "PASS: prefix naming"

: > empty.bin
rm -rf em_cpp em_go
"$CPP/flic-put" --data-prefix /e/d --manifest-prefix /e/m empty.bin em_cpp >/dev/null
"$BIN/flic-put" -data-prefix /e/d -manifest-prefix /e/m empty.bin em_go >/dev/null
diff -r em_cpp em_go
"$BIN/flic-get" em_cpp em_out.bin >/dev/null
cmp empty.bin em_out.bin
echo "PASS: empty input"

if [[ $HAVE_CLJ = 1 ]]; then
  rm -rf ns_clj pf_clj em_clj
  clj-put --chunk 4096 --data-ptrs 16 --manifest-ptrs 4 \
    --data-prefix /t/d --manifest-prefix /t/m --no-sizes --no-digests \
    "$WORK/input.bin" "$WORK/ns_clj" >/dev/null
  diff -r ns_cpp ns_clj
  echo "PASS: Clojure no sizes/digests"

  clj-put --naming prefix --chunk 4096 --data-ptrs 16 --manifest-ptrs 4 \
    --data-prefix /t/pd --manifest-prefix /t/pm "$WORK/input.bin" "$WORK/pf_clj" >/dev/null
  diff -r pf_cpp pf_clj
  echo "PASS: Clojure prefix naming"

  clj-put --data-prefix /e/d --manifest-prefix /e/m "$WORK/empty.bin" "$WORK/em_clj" >/dev/null
  diff -r em_cpp em_clj
  echo "PASS: Clojure empty input"
fi

echo "== AEAD manifest encryption interop =="
KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
rm -rf store_enc_cpp store_enc_go
"$CPP/flic-put" "${COMMON_PUT[@]}" --key "$KEY" --key-num 7 input.bin store_enc_cpp >/dev/null
"$BIN/flic-put" "${COMMON_GO[@]}" -key "$KEY" -key-num 7 input.bin store_enc_go >/dev/null
"$BIN/flic-get" -key "$KEY" store_enc_cpp out_go_from_enc_cpp.bin >/dev/null
"$CPP/flic-get" --key "$KEY" --key-num 7 store_enc_go out_cpp_from_enc_go.bin >/dev/null
cmp input.bin out_go_from_enc_cpp.bin
cmp input.bin out_cpp_from_enc_go.bin
echo "PASS: AEAD cross-language decrypt (both directions)"

if [[ $HAVE_CLJ = 1 ]]; then
  rm -rf store_enc_clj
  clj-put "${COMMON_PUT[@]}" --key "$KEY" --key-num 7 "$WORK/input.bin" "$WORK/store_enc_clj" >/dev/null
  "$BIN/flic-get" -key "$KEY" store_enc_clj out_go_from_enc_clj.bin >/dev/null
  "$CPP/flic-get" --key "$KEY" --key-num 7 store_enc_clj out_cpp_from_enc_clj.bin >/dev/null
  clj-get --key "$KEY" --key-num 7 "$WORK/store_enc_cpp" "$WORK/out_clj_from_enc_cpp.bin" >/dev/null
  cmp input.bin out_go_from_enc_clj.bin
  cmp input.bin out_cpp_from_enc_clj.bin
  cmp input.bin out_clj_from_enc_cpp.bin
  echo "PASS: Clojure AEAD cross-decrypt (both directions)"
fi

if lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1; then
  echo "SKIP: port $PORT is already in use; stopping here"
  echo "ALL LOCAL TESTS PASSED"
  exit 0
fi

if [[ ! -x "$NDND_BIN" ]]; then
  echo "SKIP: ndnd not found at $NDND_BIN"
  echo "ALL LOCAL TESTS PASSED"
  exit 0
fi

cleanup() {
  [[ -n "${SERVE_PID:-}" ]] && kill "$SERVE_PID" 2>/dev/null || true
  [[ -n "${CLJ_SERVE_PID:-}" ]] && kill "$CLJ_SERVE_PID" 2>/dev/null || true
  [[ -n "${NDND_PID:-}" ]] && kill "$NDND_PID" 2>/dev/null || true
  rm -f "$SOCKET"
}
trap cleanup EXIT

echo "== NDN network interop (ndnd forwarder on $PORT) =="
rm -f "$SOCKET"
"$NDND_BIN" fw run "$NDND_CONFIG" > ndnd.log 2>&1 &
NDND_PID=$!
for _ in $(seq 1 50); do
  if lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1; then break; fi
  sleep 0.2
done
if ! lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1; then
  echo "FAIL: ndnd did not start"
  cat ndnd.log
  exit 1
fi

"$BIN/flic-serve" -face "unix://$SOCKET" store_cpp > serve.log 2>&1 &
SERVE_PID=$!
for _ in $(seq 1 50); do
  if grep -q "serving" serve.log 2>/dev/null; then break; fi
  sleep 0.2
done
grep -q "serving" serve.log

ROOT_NAME=$(python3 -c "import json;print(json.load(open('store_cpp/store.json'))['rootName'])")
"$BIN/flic-get" -ndn "$ROOT_NAME" -face "unix://$SOCKET" ignored out_net_go.bin >/dev/null
cmp input.bin out_net_go.bin
echo "PASS: Go consumer over NDN"

"$CPP/flic-get" --ndn "$ROOT_NAME" --face-port "$PORT" --ignore-hints out_net_cpp.bin >/dev/null
cmp input.bin out_net_cpp.bin
echo "PASS: ndn-cxx consumer over NDN"

if [[ $HAVE_CLJ = 1 ]]; then
  clj-get --ndn "$ROOT_NAME" --face "tcp://127.0.0.1:$PORT" \
    "$WORK/out_net_clj_from_go.bin" >/dev/null
  cmp input.bin out_net_clj_from_go.bin
  echo "PASS: Clojure consumer over NDN (Go producer)"

  rm -rf store_clj_net
  clj-put --chunk 4096 --data-ptrs 32 --manifest-ptrs 8 \
    --data-prefix /clj/data --manifest-prefix /clj/mfst \
    "$WORK/input.bin" "$WORK/store_clj_net" >/dev/null
  clj-serve --face "tcp://127.0.0.1:$PORT" "$WORK/store_clj_net" > serve_clj.log 2>&1 &
  CLJ_SERVE_PID=$!
  for _ in $(seq 1 50); do
    if grep -q "serving /clj/mfst" serve_clj.log 2>/dev/null; then break; fi
    sleep 0.2
  done
  grep -q "serving /clj/mfst" serve_clj.log

  clj-get --ndn /clj/mfst/seg=9 --face "tcp://127.0.0.1:$PORT" \
    "$WORK/out_net_clj.bin" >/dev/null
  cmp input.bin out_net_clj.bin
  echo "PASS: Clojure consumer over NDN (Clojure producer)"

  "$CPP/flic-get" --ndn /clj/mfst/seg=9 --face-port "$PORT" --ignore-hints \
    out_net_cpp_from_clj.bin >/dev/null
  cmp input.bin out_net_cpp_from_clj.bin
  echo "PASS: ndn-cxx consumer from Clojure producer"

  "$BIN/flic-get" -ndn /clj/mfst/seg=9 -face "unix://$SOCKET" ignored \
    out_net_go_from_clj.bin >/dev/null
  cmp input.bin out_net_go_from_clj.bin
  echo "PASS: Go consumer from Clojure producer"
fi

echo "ALL TESTS PASSED"
