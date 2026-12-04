# Local native 200ms Base L2 devnet (zero flashblocks, zero secrets).
set positional-arguments := true

up:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "$(git rev-parse --show-toplevel)"
    just build
    build/bin/mako --version
    OS="$(uname -s)"
    if [ "$OS" = "Darwin" ]; then
      LIB="build/libmako_devnet.dylib"
      clang -arch arm64 -dynamiclib -Wl,-all_load build/libmako.a -o "$LIB"
    else
      LIB="build/libmako_devnet.so"
      clang -shared -Wl,--whole-archive build/libmako.a -Wl,--no-whole-archive -o "$LIB"
    fi
    if [ -d .devnet ]; then
      just devnet down >/dev/null 2>&1 || true
    fi
    mkdir -p .devnet/logs
    # Generate ephemeral runtime Engine API JWT secret into git-ignored .devnet/
    PYTHONDONTWRITEBYTECODE=1 python3 -c 'import secrets; print(secrets.token_hex(32))' \
      > .devnet/jwt.hex
    chmod 600 .devnet/jwt.hex
    PY="env PYTHONDONTWRITEBYTECODE=1 python3"
    start_svc() {
      local role="$1"
      nohup $PY etc/devnet/devnet_runtime.py "$role" --lib "$LIB" \
        > ".devnet/logs/${role}.log" 2>&1 < /dev/null &
      echo $! > ".devnet/${role}.pid"
    }
    start_svc l1
    start_svc seq-el
    start_svc seq-cl
    start_svc batcher
    start_svc verifier
    # Wait until L1, Sequencer EL, Batcher, and Verifier respond healthy
    PYTHONDONTWRITEBYTECODE=1 python3 -c '
    import json, time, urllib.request
    ports = [("l1", 18545), ("seq-el", 19545), ("batcher", 19560), ("verifier", 19645)]
    deadline = time.monotonic() + 10.0
    for name, port in ports:
        while True:
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}",
                    data=b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"dev_status\",\"params\":[]}",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=2) as r:
                    st = json.loads(r.read().decode())["result"]
                print(f"devnet: {name:10s} ready on 127.0.0.1:{port} ({st})")
                break
            except Exception:
                if time.monotonic() >= deadline:
                    raise SystemExit(f"devnet: {name} failed to start (see .devnet/logs/{name}.log)")
                time.sleep(0.1)
    '
    echo "devnet: up (L1=900, L2=901, native 200ms blocks / 150ms seal, zero flashblocks)"

smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "$(git rev-parse --show-toplevel)"
    OS="$(uname -s)"
    if [ "$OS" = "Darwin" ]; then
      LIB="build/libmako_devnet.dylib"
    else
      LIB="build/libmako_devnet.so"
    fi
    if [ ! -f .devnet/l1.pid ] || [ ! -f "$LIB" ]; then
      echo "devnet: not running — run 'just devnet up' first" >&2
      exit 1
    fi
    [ -x build/bin/mako-test ] && build/bin/mako-test mako_test_devnet || just test mako_test_devnet
    PYTHONDONTWRITEBYTECODE=1 python3 etc/devnet/smoke.py "$LIB"

status:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "$(git rev-parse --show-toplevel)"
    for pair in l1:18545 seq-el:19545 batcher:19560 verifier:19645; do
      name="${pair%%:*}"
      port="${pair##*:}"
      printf "%-10s " "$name"
      curl -s -X POST "http://127.0.0.1:${port}" \
        -H "Content-Type: application/json" \
        -d '{"jsonrpc":"2.0","id":1,"method":"dev_status","params":[]}' || echo "down"
      echo ""
    done

down:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "$(git rev-parse --show-toplevel)"
    mkdir -p .devnet
    touch .devnet/stop
    for port in 18545 19545 19560 19645; do
      curl -s -X POST "http://127.0.0.1:${port}" \
        -H "Content-Type: application/json" \
        -d '{"jsonrpc":"2.0","id":1,"method":"dev_shutdown","params":[]}' \
        >/dev/null 2>&1 || true
    done
    for pidfile in .devnet/*.pid; do
      [ -f "$pidfile" ] || continue
      pid="$(cat "$pidfile")"
      kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.3
    for pidfile in .devnet/*.pid; do
      [ -f "$pidfile" ] || continue
      pid="$(cat "$pidfile")"
      kill -9 "$pid" 2>/dev/null || true
    done
    rm -rf .devnet
    echo "devnet: stopped and cleaned .devnet/"
