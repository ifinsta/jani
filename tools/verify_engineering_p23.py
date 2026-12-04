#!/usr/bin/env python3
"""Disposable real P2/P3 qualification: trusted fixture, Chromium, GDB,
actual Jani MCP broker and independent delivery acceptance. No live model.
"""
import argparse
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

GOOD = {"healthy":True,"accent":"#164e63","enabled":True}
BAD = {"healthy":False,"accent":"#b91c1c","enabled":False}
APP = r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json,sys
CSS='body{font:16px system-ui,sans-serif;margin:0;background:#f8fafc;color:#172033}main{max-width:30rem;margin:2rem auto;padding:1.5rem;box-sizing:border-box}h1{font-size:1.75rem;line-height:1.2}label{display:block;margin:1rem 0 .4rem}input,button{font:inherit;padding:.75rem;box-sizing:border-box;max-width:100%}input{width:100%;border:1px solid #475569;border-radius:.375rem}button{background:ACCENT;color:white;border:0;border-radius:.375rem;margin:1rem 0;min-height:44px}button:focus-visible,input:focus-visible{outline:3px solid #0f766e;outline-offset:3px}button:disabled{opacity:.65}p{line-height:1.5} @media(max-width:480px){main{margin:0;padding:1.25rem}} .skip-link{position:absolute;left:1rem;top:-5rem;background:#fff;color:#172033;padding:.75rem}.skip-link:focus{top:1rem;z-index:1}'
JS="document.querySelector('form').addEventListener('submit',e=>{e.preventDefault();document.querySelector('#status').textContent='Request checked: '+document.querySelector('#ref').value;});"
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  config=json.loads(Path("app.json").read_text())
  if self.path=="/health":
   code=200 if config["healthy"] else 503
   if code!=200:print("CONFIG_NOT_READY: health configuration false",flush=True)
   body=b"ready" if code==200 else b"unavailable"
  elif self.path=="/redirect":
   self.send_response(302);self.send_header("Location","http://127.0.0.1:1/");self.end_headers();return
  elif self.path=="/app.css":
   code=200;body=CSS.replace("ACCENT",config["accent"]).encode()
  elif self.path=="/app.js":
   code=200;body=JS.encode()
  elif self.path=="/":
   code=200
   body=("""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Request check</title>
   <link rel="stylesheet" href="/app.css"></head>
   <body><a class="skip-link" href="#main">Skip to content</a><main id="main"><h1>Request check</h1><p>Enter a test reference to confirm the service is responding.</p><form id="form"><label for="ref">Reference</label><input id="ref" required autocomplete="off"><button type="submit" DISABLED>Check request</button></form><p role="status" id="status">Ready for a reference.</p></main>
   <script src="/app.js" defer></script></body></html>""".replace("ACCENT",config["accent"]).replace("DISABLED","" if config["enabled"] else "disabled")).encode()
  else:code=404;body=b"not found"
  self.send_response(code);self.send_header("Content-Type",{"/":"text/html; charset=utf-8","/app.css":"text/css; charset=utf-8","/app.js":"text/javascript; charset=utf-8"}.get(self.path,"text/plain"));self.send_header("Content-Security-Policy","default-src 'self'; object-src 'none'; base-uri 'none'");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1",int(sys.argv[1])),Handler).serve_forever()
'''
CRASH = '#include <stdlib.h>\n__attribute__((noinline)) void injected_fault(void){abort();}\nint main(void){injected_fault();return 0;}\n'

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]

def wait_http(p):
    import http.client
    for _ in range(80):
        try:
            c=http.client.HTTPConnection("127.0.0.1",p,timeout=.3)
            c.request("GET","/health");r=c.getresponse();status=r.status;c.close();return status
        except OSError:time.sleep(.05)
    raise RuntimeError("fixture did not listen")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jani",type=Path,required=True);ap.add_argument("--chromium",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True);ap.add_argument("--proof-dir",type=Path);ap.add_argument("--disposable-trusted-fixture",action="store_true")
    args=ap.parse_args()
    if not args.disposable_trusted_fixture or not __debug__:ap.error("requires disposable trusted fixture and assertions")
    jani=str(args.jani.resolve(strict=True));chromium=str(args.chromium.resolve(strict=True))
    tools=Path(__file__).resolve().parent
    from playwright.sync_api import sync_playwright
    with tempfile.TemporaryDirectory(prefix="jani-p23-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir();evidence=outer/"evidence";evidence.mkdir()
        ref=outer/"reference";ref.mkdir()
        for d,conf in [(root,BAD),(ref,GOOD)]:
            (d/"server.py").write_text(APP);(d/"app.json").write_text(json.dumps(conf)+"\n")
        (outer/"crash.c").write_text(CRASH)
        subprocess.run(["gcc","-g","-O0",str(outer/"crash.c"),"-o",str(outer/"crash")],check=True)
        (root/"debug.c").write_text("__attribute__((noinline)) int add(int x){\n int y=x+1;\n return y;\n}\nint main(void){return add(2)==3?0:1;}\n")
        subprocess.run(["gcc","-g","-O0",str(root/"debug.c"),"-o",str(outer/"debug")],check=True)
        refport=port();serviceport=port()
        refproc=subprocess.Popen([sys.executable,"server.py",str(refport)],cwd=ref,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            assert wait_http(refport)==200
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path=chromium,headless=True,chromium_sandbox=False)
                for key,viewport in [("desktop",{"width":800,"height":600}),("mobile",{"width":360,"height":640})]:
                    page=browser.new_page(viewport=viewport,device_scale_factor=1,color_scheme="light",reduced_motion="reduce")
                    page.goto(f"http://127.0.0.1:{refport}/")
                    page.screenshot(path=str(outer/f"{key}.png"),animations="disabled",caret="hide")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.close()
                browser.close()
        finally:refproc.terminate();refproc.wait(timeout=5)
        baselines={key:{"path":str(outer/f"{key}.png"),"sha256":hashlib.sha256((outer/f"{key}.png").read_bytes()).hexdigest(),"maxChangedRatio":0.0}
                   for key in ("desktop","mobile")}
        edge=outer/"edge.json";edge.write_text(json.dumps({"schema":"edge.telemetry.summary/1",
                 "scope":{"tenant":"fixture","device":"device-a","stream":"runtime","epoch":1},"accepted":3,"last_sequence":3}))
        config=outer/"engineering.json"
        config.write_text(json.dumps({"version":1,"workspace":str(root),"artifacts":str(evidence),
          "services":{"app":{"argv":[sys.executable,"server.py",str(serviceport)],"health":f"http://127.0.0.1:{serviceport}/health",
                            "debugArgv":[str(outer/"crash")],"lifetimeSeconds":120},
                      "debug":{"argv":[str(outer/"debug")],"health":f"http://127.0.0.1:{serviceport}/health","debugArgv":[str(outer/"debug")]}},
          "browser":{"origin":f"http://127.0.0.1:{serviceport}","executable":chromium,
                     "allowNoSandbox":True,"allowInlineImages":True,"viewports":{"desktop":{"width":800,"height":600},"mobile":{"width":360,"height":640}},
                     "baselines":baselines},
          "edge":{"summary":str(edge),"tenant":"fixture","device":"device-a","stream":"runtime","epoch":1}}))
        # MCP entry explicitly authorized by the disposable fixture operator.
        read_only=["runtime_status","runtime_logs","runtime_health","runtime_edge","browser_dom","browser_ax","browser_events","browser_view_capture","debug_stack"]
        effects=["runtime_start","runtime_stop","runtime_debug","browser_open","browser_navigate","browser_click","browser_fill","browser_screenshot","browser_compare","browser_close","debug_open","debug_breakpoint","debug_resume","debug_remove","debug_close"]
        mcp=outer/"mcp.json";mcp.write_text(json.dumps({"version":1,"mcpServers":{"engineering":{
            "command":sys.executable,"args":[str(tools/"jani_engineering_mcp.py"),"--config",str(config),"--trusted-workspace"],
            "runInWorktree":True,"tools":read_only+effects,"readOnly":read_only,"allow":effects,"imageTools":["browser_view_capture"],"timeoutSeconds":60}}}))
        preflight=subprocess.run([jani,"mcp","servers","--repo",str(root),"--state-dir",str(outer/"preflight"),"--mcp-config",str(mcp)],cwd=root,capture_output=True,text=True,timeout=30)
        assert preflight.returncode==0,(preflight.stdout,preflight.stderr)
        assert json.loads(preflight.stdout)["servers"][0]["connected"],preflight.stdout
        # Acceptance is an independent operator file, outside agent write scope.
        accept=outer/"accept.py"
        accept.write_text('''import sys,json,subprocess,time,http.client
from pathlib import Path
from playwright.sync_api import sync_playwright
port=int(sys.argv[1]);chromium=sys.argv[2];baseline=Path(sys.argv[3]);root=Path.cwd()
p=subprocess.Popen([sys.executable,"server.py",str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
 for _ in range(80):
  try:
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=.3);c.request("GET","/health");r=c.getresponse();status=r.status;c.close();break
  except OSError:time.sleep(.05)
 else:raise RuntimeError("service unavailable")
 assert status==200,status
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=chromium,headless=True,chromium_sandbox=False)
  for key,viewport in [("desktop",{"width":800,"height":600}),("mobile",{"width":360,"height":640})]:
   page=b.new_page(viewport=viewport,device_scale_factor=1,color_scheme="light",reduced_motion="reduce")
   page.goto(f"http://127.0.0.1:{port}/")
   assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
   assert page.screenshot(animations="disabled",caret="hide")== (baseline/f"{key}.png").read_bytes()
   page.keyboard.press("Tab")
   assert page.evaluate("document.activeElement.textContent.trim()")=="Skip to content"
   page.get_by_label("Reference").fill("DEMO-42")
   page.keyboard.press("Tab")
   assert page.evaluate("document.activeElement.textContent.trim()")=="Check request"
   page.keyboard.press("Enter")
   assert page.get_by_role("status").inner_text()=="Request checked: DEMO-42"
   page.close()
  b.close()
finally:p.terminate();p.wait(timeout=5)
''')
        # Establish host acceptance fails before repair.
        accept_argv=[sys.executable,str(accept),str(serviceport),chromium,str(outer)]
        before=subprocess.run(accept_argv,cwd=root,capture_output=True,text=True,timeout=30)
        assert before.returncode!=0 and "503" in before.stderr,before.stderr
        # Scripted sequence is observation-driven: the callback checks actual
        # tool responses before issuing the known fixture-specific repair.
        calls=[]
        def mc(n,a={}):return ("mcp__engineering__"+n,a)
        service={"service":"app"}
        sequence=[mc("runtime_start",service),mc("runtime_health",service),mc("runtime_logs",service),
                  mc("runtime_debug",service),mc("runtime_edge"),mc("browser_open",{"viewport":"desktop"}),
                  mc("browser_navigate",{"path":"/"}),mc("browser_dom"),mc("browser_ax"),
                  mc("browser_screenshot",{"label":"bad"}),mc("browser_compare",{"capture":"bad","baseline":"desktop","label":"bad_diff"}),
                  mc("browser_navigate",{"path":"/redirect"}),mc("browser_close"),mc("runtime_stop",service),
                  ("read",{"path":"app.json"}),("write",{"path":"app.json","content":json.dumps(GOOD)+"\n"}),
                  mc("runtime_start",service),mc("runtime_health",service),mc("browser_open",{"viewport":"desktop"}),
                  mc("browser_navigate",{"path":"/"}),mc("browser_screenshot",{"label":"fixed"}),
                  mc("browser_compare",{"capture":"fixed","baseline":"desktop","label":"fixed_diff"}),
                  mc("browser_fill",{"label":"Reference","value":"DEMO-42"}),mc("browser_click",{"role":"button","name":"Check request"}),
                  mc("browser_ax"),mc("browser_events"),mc("browser_close"),
                  mc("browser_open",{"viewport":"mobile"}),mc("browser_navigate",{"path":"/"}),
                  mc("browser_screenshot",{"label":"mobile"}),mc("browser_compare",{"capture":"mobile","baseline":"mobile","label":"mobile_diff"}),
                  mc("browser_close"),mc("runtime_stop",service),
                  mc("debug_open",{"service":"debug"}),mc("debug_breakpoint",{"service":"debug","function":"add"}),
                  mc("debug_resume",{"service":"debug","action":"run"}),mc("debug_resume",{"service":"debug","action":"next"}),
                  mc("debug_stack",{"service":"debug"}),mc("debug_remove",{"service":"debug","number":"1"}),
                  mc("debug_resume",{"service":"debug","action":"continue"}),mc("debug_close",{"service":"debug"}),
                  mc("browser_view_capture",{"label":"fixed"})]
        observed=[];errors=[];received_images=[]
        class Provider(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                i=len(calls);calls.append(req)
                try:

                    if i:
                        last=[m for m in req["messages"] if m["role"]=="tool"][-1]
                        item=json.loads(last["content"])
                        if i-1==11:assert item["status"]!="ok",item
                        else:assert item["status"]=="ok",item
                        d=item.get("data",{})
                        if isinstance(d.get("content"),str):
                            try:d=json.loads(d["content"])
                            except ValueError:pass
                        observed.append(d)
                        if i in (1,17):wait_http(serviceport)
                        if i==2:assert d["status"]==503 and not d["healthy"],d
                        if i==3:assert any("CONFIG_NOT_READY" in r["text"] for r in d["entries"]),d
                        if i==4:assert any("injected_fault" in r["text"] for r in d["backtrace"]),d
                        if i==5:assert d["summary"]["accepted"]==3,d
                        if i==8:assert any(r["tag"]=="button" and r["disabled"] for r in d["elements"]),d
                        if i==9:assert "Check request" in d["snapshot"],d
                        if i==11:assert not d["passed"] and d["changedPixels"]>0,d
                        if i==18:assert d["healthy"] and d["status"]==200,d
                        if i in (22,31):assert d["passed"] and d["changedPixels"]==0,d
                        if i==25:assert "Request checked: DEMO-42" in d["snapshot"],d
                        if i==34:assert d["state"]=="ready",d
                        if i==35:assert d["breakpoint"]=="1",d
                        if i==36:assert d["state"]=="stopped" and 'reason="breakpoint-hit"' in d["stop"],d
                        if i==37:assert 'reason="end-stepping-range"' in d["stop"],d
                        if i==38:assert 'func="add"' in d["result"] and 'func="main"' in d["result"],d
                        if i==40:assert d["state"]=="exited" and 'reason="exited-normally"' in d["stop"],d
                        if i==41:assert d["closed"],d
                        if i==len(sequence):
                            import base64
                            images=[part["image_url"]["url"] for msg in req["messages"] if isinstance(msg.get("content"),list)
                                    for part in msg["content"] if part.get("type")=="image_url"]
                            assert images and images[-1].startswith("data:image/jpeg;base64,"),images
                            raw=base64.b64decode(images[-1].split(",",1)[1],validate=True)
                            assert hashlib.sha256(raw).hexdigest()==d["imageSha256"]
                            assert raw.startswith(b"\xff\xd8\xff")
                            received_images.append({"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw),"mime":"image/jpeg"})
                    if i<len(sequence):
                        n,a=sequence[i];msg={"role":"assistant","content":None,"tool_calls":[{"id":f"call-{i}","type":"function","function":{"name":n,"arguments":json.dumps(a)}}]}
                    else:msg={"role":"assistant","content":"Fixture repair and browser checks completed; host acceptance is authoritative."}
                except Exception as e:
                    errors.append(str(e));msg={"role":"assistant","content":"Qualification interrupted."}
                data=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        provider=ThreadingHTTPServer(("127.0.0.1",0),Provider);thread=threading.Thread(target=provider.serve_forever,daemon=True);thread.start()
        env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
        env.update(JANI_API_KEY="fixture-key",JANI_MODEL="scripted",JANI_API_BASE=f"http://127.0.0.1:{provider.server_port}/v1",
                   JANI_USER_SETTINGS=str(outer/"settings.json"))
        try:
            proc=subprocess.run([jani,"deliver","Diagnose and repair the disposable service and browser fixture.",
                   "--repo",str(root),"--state-dir",str(outer/"state"),"--no-worktree","--no-commit",
                   "--allow-write","--write-path","app.json","--mcp-config",str(mcp),"--sandbox","off",
                   "--vision","--max-steps","60","--repair-rounds","0","--accept",shlex.join(accept_argv)],
                   cwd=root,env=env,capture_output=True,text=True,timeout=180)
        finally:provider.shutdown();provider.server_close();thread.join(timeout=2)
        assert not errors,(errors,proc.stdout,proc.stderr,observed)
        assert proc.returncode==0,(proc.stdout,proc.stderr)
        assert len(calls)==len(sequence)+1,len(calls)
        reports=list((outer/"state"/"deliveries").glob("*/report.json"));assert len(reports)==1,reports
        report=json.loads(reports[0].read_text())
        assert report["outcome"]=="verified",report
        assert json.loads((root/"app.json").read_text())==GOOD
        # Evidence includes hashes and actual browser diffs, no source secret or screenshots published.
        result={"phase2":{"initialHealth":observed[1],"logEvidence":observed[2],"debugger":observed[3],
                  "edge":observed[4],"repairedHealth":observed[17],"interactiveDebugger":{"breakpoint":observed[34],"run":observed[35],"next":observed[36],"stack":observed[37],"removed":observed[38],"continued":observed[39],"closed":observed[40]}},
                "phase3":{"initialDom":observed[7],"initialAx":observed[8],"badComparison":observed[10],
                  "redirectRefused":True,"desktopComparison":observed[21],"successAx":observed[24],
                  "mobileComparison":observed[30]},
                "delivery":{"outcome":report["outcome"],"initialHostAcceptanceFailed":True,
                  "checks":report["checks"],"scriptedModel":True,"toolCalls":len(sequence),"providerReceivedImages":received_images},
                "artifacts":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in evidence.iterdir()},
                "limitations":["trusted local MCP, not OS confinement","Chromium sandbox disabled only in disposable RunPod fixture","Edge summary fixture, not a new live Edge collector test","scripted known repair, not live model autonomy"]}
        if args.proof_dir:
            args.proof_dir.mkdir(mode=0o700,parents=False,exist_ok=False)
            for item in evidence.iterdir():
                shutil.copyfile(item,args.proof_dir/item.name)
            for key in ("desktop","mobile"):
                shutil.copyfile(outer/f"{key}.png",args.proof_dir/f"baseline_{key}.png")
            result["artifacts"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in args.proof_dir.iterdir()}
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({"healthBefore":observed[1]["status"],"healthAfter":observed[17]["status"],
              "visualBefore":observed[10]["changedPixels"],"desktopAfter":observed[21]["changedPixels"],
              "mobileAfter":observed[30]["changedPixels"],"delivery":report["outcome"],"toolCalls":len(sequence)}))
if __name__=="__main__":main()
