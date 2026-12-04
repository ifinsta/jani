#!/usr/bin/env python3
"""Live visual reasoning acceptance using a synthetic screenshot-only nonce."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from verify_engineering_p23 import port

SERVER=r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=("<html><head><title>Visual test</title></head><body style='background:#fff;color:#172033;font:48px sans-serif;padding:40px'><p>Visual code</p><p>"+sys.argv[2]+"</p></body></html>").encode()
  self.send_response(200);self.send_header("Content-Type","text/html");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1",int(sys.argv[1])),Handler).serve_forever()
'''
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--chromium",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True);p.add_argument("--disposable-live-provider",action="store_true")
    args=p.parse_args()
    if not args.disposable_live_provider or not __debug__:p.error("requires disposable fixture and assertions")
    model=os.environ.get("JANI_MODEL");assert model and os.environ.get("JANI_API_BASE")
    jani=str(args.jani.resolve(strict=True));chromium=str(args.chromium.resolve(strict=True))
    tools=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-vision-live-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir();proof=outer/"proof";proof.mkdir()
        # Not in the worktree, model prompt, tool schema, or DOM/AX operations.
        expected="VIZ-"+secrets.token_hex(3).upper()
        (outer/"server.py").write_text(SERVER)
        serviceport=port()
        config=outer/"engineering.json";config.write_text(json.dumps({"version":1,"workspace":str(root),"artifacts":str(proof),
            "services":{"app":{"argv":[sys.executable,str(outer/"server.py"),str(serviceport),expected],"health":f"http://127.0.0.1:{serviceport}/","lifetimeSeconds":300}},
            "browser":{"origin":f"http://127.0.0.1:{serviceport}","executable":chromium,"allowNoSandbox":True,
                       "allowInlineImages":True,"viewports":{"desktop":{"width":800,"height":600}}}}))
        mcp=outer/"mcp.json";effect=["runtime_start","runtime_stop","browser_open","browser_navigate","browser_screenshot","browser_close"]
        mcp.write_text(json.dumps({"version":1,"mcpServers":{"engineering":{"command":sys.executable,
          "args":[str(tools/"jani_engineering_mcp.py"),"--config",str(config),"--trusted-workspace"],
          "runInWorktree":True,"tools":effect+["browser_view_capture"],"allow":effect,
          "readOnly":["browser_view_capture"],"imageTools":["browser_view_capture"],"timeoutSeconds":60}}}))
        goal=("Use the configured MCP tools to start service app, open desktop browser, navigate to /, "
              "capture screenshot with label capture, then use browser_view_capture with label capture to see the actual image. "
              "Read and report the exact visual code shown in the image. Do not guess or read any files. "
              "Close the browser and stop the service when done.")
        env=dict(os.environ,JANI_USER_SETTINGS=str(outer/"settings.json"))
        r=subprocess.run([jani,"run",goal,"--repo",str(root),"--state-dir",str(outer/"state"),"--mcp-config",str(mcp),
                          "--vision","--sandbox","off","--max-steps","20"],cwd=root,env=env,
                         text=True,capture_output=True,timeout=420)
        events=[json.loads(l) for l in (outer/"state"/"journal.jsonl").read_text().splitlines()]
        actions=sorted({e.get("action","") for e in events})
        match=expected in r.stdout
        image_paths=list((outer/"state"/"images").glob("*"))
        result={"model":model,"exitCode":r.returncode,"visualNonceMatched":match,"expectedSyntheticCode":expected,
                "agentOutput":r.stdout[-1000:],"actions":actions,"imageCount":len(image_paths),
                "imageSha256":[hashlib.sha256(f.read_bytes()).hexdigest() for f in image_paths if f.is_file()],
                "noDomOrAxExposed":True,"scriptedModel":False}
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2),flush=True)
        assert r.returncode==0 and match and "mcp.engineering.browser_view_capture" in actions and image_paths,result
if __name__=="__main__":main()
