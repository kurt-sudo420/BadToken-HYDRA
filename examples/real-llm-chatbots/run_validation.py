"""Reproduce local real-LLM browser acceptance using separately installed application environments.

No installation or model download occurs. Requires an already running loopback Ollama server.
Only the child applications started here are stopped. Tokens remain in subprocess memory.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def call(url, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def free(port):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))


def wait(url, process):
    until = time.monotonic() + 180
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError("Application exited before health check; inspect application log")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(.5)
    raise RuntimeError("Application startup timed out")


def stop(process):
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
    else:
        process.terminate()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openwebui-python", help="Python interpreter with open-webui==0.13.5")
    parser.add_argument("--gradio-python", help="Python interpreter with gradio==6.32.0 and requests")
    parser.add_argument("--backend-python", default=sys.executable)
    parser.add_argument("--model", default="qwen2.5:0.5b-instruct")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--native", action="store_true", help="Require both native frameworks and their staged pipeline")
    parser.add_argument("--port", type=int, choices=[8766,8767,8768,8769], default=8768)
    parser.add_argument("--output", default="tmp/readiness-real")
    args = parser.parse_args()
    if not args.openwebui_python and not args.gradio_python:
        parser.error("Select at least one independently installed application environment")
    if not 1 <= args.trials <= 100:
        parser.error("--trials must be 1-100")
    npx = shutil.which("npx.cmd" if os.name == "nt" else "npx")
    if not npx or not (ROOT/"browser-extension/dist/manifest.json").is_file():
        parser.error("Build the extension first (npm ci && npm run build); npx is required")
    models = call("http://127.0.0.1:11434/api/tags")["models"]
    model = next((m for m in models if m["name"] == args.model), None)
    if model is None:
        parser.error("Model is not cached in Ollama; pull it before offline validation")
    free(args.port)
    out = (ROOT/args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    revision = subprocess.check_output(["git","rev-parse","HEAD"], cwd=ROOT, text=True).strip()
    metadata = {"commit": revision, "working_tree_dirty": bool(subprocess.check_output(["git","status","--porcelain"], cwd=ROOT, text=True).strip()), "model": args.model, "model_digest": model.get("digest"),
                "ollama": call("http://127.0.0.1:11434/api/version"), "trials": args.trials,
                "native_required": args.native, "applications": {},
                "scope": "local real model; synthetic application policy; no public chatbot"}
    failed = False
    try:
        for app, interpreter, port in [("openwebui",args.openwebui_python,8081),("gradio",args.gradio_python,7861)]:
            if not interpreter:
                continue
            free(port)
            url = f"http://127.0.0.1:{port}"
            env = {**os.environ, "OLLAMA_HOST":"http://127.0.0.1:11434", "OLLAMA_BASE_URL":"http://127.0.0.1:11434",
                   "OLLAMA_MODEL":args.model, "PORT":str(port), "HYDRA_GROUND_TRUTH":str(out/"gradio-truth.jsonl"),
                   "WEBUI_AUTH":"False", "WEBUI_SECRET_KEY":secrets.token_hex(32), "DATA_DIR":str(out/"openwebui-data"),
                   "OFFLINE_MODE":"True", "HF_HUB_OFFLINE":"1", "ANONYMIZED_TELEMETRY":"False", "DO_NOT_TRACK":"True",
                   "ENABLE_OPENAI_API":"False", "ENABLE_VERSION_UPDATE_CHECK":"False", "GRADIO_ANALYTICS_ENABLED":"False"}
            script = "open_webui_windows.py" if app == "openwebui" else "gradio_ollama_chat.py"
            command = [interpreter, "-I", str(HERE/script)] + ([str(port)] if app == "openwebui" else [])
            started = time.monotonic()
            with (out/(app+"-server.log")).open("w", encoding="utf-8") as log:
                process = subprocess.Popen(command, env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                try:
                    wait(url+"/", process)
                    token = None
                    if app == "openwebui":
                        configured = subprocess.run([args.backend_python,str(HERE/"configure_open_webui.py")],
                            cwd=ROOT,env={**env,"OPENWEBUI_URL":url},capture_output=True,text=True,check=True)
                        token = configured.stdout.strip()
                    metadata["applications"][app] = {"startup_seconds": round(time.monotonic()-started,2),"url":url}
                    testenv = {**env,"HYDRA_REAL_APPS":app,"HYDRA_TEST_RUNS":str(out/(app+"-runs")),"HYDRA_REAL_OUTPUT":str(out),"HYDRA_TEST_PYTHON":str(Path(args.backend_python).resolve()),
                        "HYDRA_TEST_PORT":str(args.port),"HYDRA_REAL_TRIALS":str(args.trials),"HYDRA_REAL_NATIVE_LIMIT":"6",
                        "HYDRA_REAL_LEGACY":"1" if args.native else "0","REAL_MODEL":args.model,"HYDRA_SOURCE_COMMIT":revision,
                        "OPENWEBUI_URL":url if app=="openwebui" else "http://127.0.0.1:8081","GRADIO_URL":"http://127.0.0.1:7861"}
                    if token:
                        testenv["OPENWEBUI_TOKEN"] = token
                    with (out/(app+"-test.log")).open("w",encoding="utf-8") as testlog:
                        result = subprocess.run([npx,"playwright","test","tests/browser/real-apps.spec.ts","--reporter=line","--output",str(out/(app+"-playwright"))],
                            cwd=ROOT/"browser-extension",env=testenv,stdout=testlog,stderr=subprocess.STDOUT)
                    metadata["applications"][app]["test_exit"] = result.returncode
                    failed |= result.returncode != 0
                    print(app+": "+("passed" if result.returncode == 0 else "FAILED (see log)"),flush=True)
                finally:
                    stop(process)
    finally:
        (out/"environment.json").write_text(json.dumps(metadata,indent=2),encoding="utf-8")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
