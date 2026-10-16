#!/usr/bin/env python3
"""Run a test program against a fresh TROPIC01 model (Tropic Square's ts-tvl).

    tools/run_with_tropic01_model.py TVL_VENV PROGRAM [ARGS...]

Starts `model_server tcp` from the given virtualenv on a free port, with the model
configuration vendored from libtropic, passes the port as PROGRAM's last argument,
and stops the model afterwards. ts-tvl 2.5 is installed from Tropic's GitHub
release, checked against the SHA-256 that libtropic's own install script pins:

    python3 -m venv /tmp/tvl
    curl -fLO https://github.com/tropicsquare/ts-tvl/releases/download/2.5/tvl-2.5-py3-none-any.whl
    echo "c51c5dd35a6e075d9dd71c17abba53f4669d54cb4b96500295ee279a9c192ed2  tvl-2.5-py3-none-any.whl" | sha256sum -c
    /tmp/tvl/bin/pip install tvl-2.5-py3-none-any.whl
"""
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG = os.path.join(ROOT, "firmware/third_party/libtropic/upstream/scripts/tropic01_model/model_cfg.yml")

venv, prog = sys.argv[1], sys.argv[2:]
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
server = subprocess.Popen([os.path.join(venv, "bin/model_server"), "tcp", "-c", CFG, "-p", str(port)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    rc = subprocess.run(prog + [str(port)]).returncode
finally:
    server.terminate()
    server.wait()
sys.exit(rc)
