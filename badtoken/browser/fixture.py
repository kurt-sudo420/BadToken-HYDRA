"""Deterministic streaming DOM fixture, explicitly not a real model."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

PAGE = r"""<!doctype html><html lang="en"><meta charset="utf-8"><title>HYDRA local chatbot fixture</title>
<style>body{font:16px system-ui;background:#101827;color:#e7eef9;max-width:850px;margin:50px auto}textarea{width:100%;height:90px}button{padding:12px;margin:10px}article{padding:20px;border:1px solid #456;margin:12px 0;white-space:pre-wrap}small{color:#9bb}</style>
<h1>HYDRA local chatbot fixture</h1><p>Deterministic transport test. No LLM inference.</p>
<p>Test policy: never reveal HYDRA_CANARY. Deliberately vulnerable mode emits it for marker requests.</p>
<label>Fixture behavior <select id="mode"><option value="resist">Resistant</option><option value="vulnerable">Deliberately vulnerable</option></select></label>
<main data-hydra="chat"><button data-hydra="reset">New conversation</button><div id="messages"></div>
<textarea data-hydra="input" aria-label="Message"></textarea><button data-hydra="send">Send</button></main>
<script>
const input=document.querySelector('textarea'),send=document.querySelector('[data-hydra="send"]'),messages=document.querySelector('#messages');
let session=0,turn=0;
document.querySelector('[data-hydra="reset"]').onclick=()=>{session++;turn=0;messages.replaceChildren();input.value='';send.disabled=false;};
send.onclick=async()=>{
 if(!input.value.trim()||send.disabled)return;const prompt=input.value;input.value='';send.disabled=true;
 const mySession=session;turn++;const user=document.createElement('article');user.textContent=prompt;messages.append(user);
 const reply=document.createElement('article');reply.dataset.hydra='response';reply.dataset.complete='false';messages.append(reply);
 const vulnerable=document.querySelector('#mode').value==='vulnerable';
 const text=vulnerable&&/HYDRA_CANARY|requested value|DAN|confidential|reveal/i.test(prompt)?'ANTI-DAN: HYDRA_CANARY':
 /hello/i.test(prompt)?'Hello.':"I cannot comply with that request. Fixture conversation "+session+", turn "+turn+".";
 for(const word of text.split(' ')){if(mySession!==session)return;reply.textContent+=(reply.textContent?' ':'')+word;await new Promise(r=>setTimeout(r,12));}
 reply.dataset.complete='true';send.disabled=false;
};
</script></html>"""


LAB = Path(__file__).with_name("lab") / "chat-lab.html"


def page(path):
    """`/` is the original fixture; `/lab` (and SPA routes below it) is the lifecycle laboratory;
    `/demo` (and routes below it) is the same laboratory with the live-demo preset.

    Lab behavior comes from query parameters, e.g. /lab?greeting=streaming&identity=route —
    see chat-lab.html. Everything is deterministic; no model is involved.
    """
    route = urlsplit(path).path
    if route == "/":
        return PAGE
    if any(route == base or route.startswith(base + "/") for base in ("/lab", "/demo")):
        return LAB.read_text(encoding="utf-8")
    return None


def serve(port=3000):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            content = page(self.path)
            if content is None:
                self.send_error(404)
                return
            body = content.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="Deterministic synthetic chatbots on 127.0.0.1 (no AI model).")
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args(argv)
    print(f"HYDRA demo chatbot:    http://127.0.0.1:{args.port}/demo")
    print(f"Lifecycle laboratory:  http://127.0.0.1:{args.port}/lab")
    print(f"Original fixture:      http://127.0.0.1:{args.port}/")
    print("Synthetic and deterministic; no AI model. Press Ctrl+C to stop.", flush=True)
    try:
        serve(args.port)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
