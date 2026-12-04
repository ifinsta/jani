#!/usr/bin/env python3
"""Live-model P2/P3 acceptance using an operator-selected local provider.

No scripted model responses, no injected tool sequence, no private repository
or production data. The operator supplies the model through Jani's normal
environment. The independent acceptance program and baseline remain outside
the allowed source write scope.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from verify_engineering_p23 import APP, GOOD, BAD, port, wait_http

ACCEPT = r'''
import json,sys,subprocess,time,http.client
from pathlib import Path
from playwright.sync_api import sync_playwright
from PIL import Image,ImageChops
import io
port=int(sys.argv[1]);chromium=sys.argv[2];ref=Path(sys.argv[3])
proc=subprocess.Popen([sys.executable,"server.py",str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
 for _ in range(80):
  try:
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=.3);c.request("GET","/health");r=c.getresponse();status=r.status;c.close();break
  except OSError:time.sleep(.05)
 else:raise AssertionError("service unavailable")
 assert status==200,status
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=chromium,headless=True,chromium_sandbox=False)
  for key,vp in [("desktop",{"width":800,"height":600}),("mobile",{"width":360,"height":640})]:
   page=b.new_page(viewport=vp,device_scale_factor=1,color_scheme="light",reduced_motion="reduce")
   page.goto(f"http://127.0.0.1:{port}/")
   assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
   a=Image.open(io.BytesIO(page.screenshot(animations="disabled",caret="hide"))).convert("RGB")
   expected=Image.open(ref/(key+".png")).convert("RGB")
   assert not ImageChops.difference(a,expected).getbbox(),key
   page.get_by_label("Reference").fill("LIVE-42")
   page.get_by_role("button",name="Check request").click()
   assert page.get_by_role("status").inner_text()=="Request checked: LIVE-42"
   page.close()
  b.close()
finally:proc.terminate();proc.wait(timeout=5)
'''

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--chromium",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True);p.add_argument("--disposable-live-provider",action="store_true")
    args=p.parse_args()
    if not args.disposable_live_provider or not __debug__:p.error("requires explicit disposable fixture and assertions")
    if not os.environ.get("JANI_API_BASE") or not os.environ.get("JANI_MODEL"):p.error("configure live provider through Jani environment")
    jani=str(args.jani.resolve(strict=True));chromium=str(args.chromium.resolve(strict=True))
    tools=Path(__file__).resolve().parent
    from playwright.sync_api import sync_playwright
    with tempfile.TemporaryDirectory(prefix="jani-live-p23-") as temp:
        outer=Path(temp);root=outer/"work";root.mkdir();reference=outer/"ref";reference.mkdir();evidence=outer/"proof";evidence.mkdir()
        for d,cfg in [(root,BAD),(reference,GOOD)]:
            (d/"server.py").write_text(APP)
            (d/"app.json").write_text(json.dumps(cfg)+"\n")
        refport=port();serviceport=port();acceptport=port()
        proc=subprocess.Popen([sys.executable,"server.py",str(refport)],cwd=reference,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            assert wait_http(refport)==200
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path=chromium,headless=True,chromium_sandbox=False)
                for k,vp in [("desktop",{"width":800,"height":600}),("mobile",{"width":360,"height":640})]:
                    page=browser.new_page(viewport=vp,device_scale_factor=1,color_scheme="light",reduced_motion="reduce")
                    page.goto(f"http://127.0.0.1:{refport}/")
                    page.screenshot(path=str(reference/(k+".png")),animations="disabled",caret="hide");page.close()
                browser.close()
        finally:proc.terminate();proc.wait(timeout=5)
        cfg=outer/"engineering.json"
        cfg.write_text(json.dumps({"version":1,"workspace":str(root),"artifacts":str(evidence),
              "services":{"app":{"argv":[sys.executable,"server.py",str(serviceport)],
              "health":f"http://127.0.0.1:{serviceport}/health","lifetimeSeconds":600}},
              "browser":{"origin":f"http://127.0.0.1:{serviceport}","executable":chromium,
              "allowNoSandbox":True,"viewports":{"desktop":{"width":800,"height":600},"mobile":{"width":360,"height":640}},
              "baselines":{k:{"path":str(reference/(k+".png")),"sha256":hashlib.sha256((reference/(k+".png")).read_bytes()).hexdigest(),
                            "maxChangedRatio":0.0} for k in ("desktop","mobile")}}}))
        readonly=["runtime_health","runtime_status","runtime_logs","browser_dom","browser_ax"]
        effect=["runtime_start","runtime_stop","browser_open","browser_navigate","browser_fill","browser_click","browser_screenshot","browser_compare","browser_close"]
        mcp=outer/"mcp.json";mcp.write_text(json.dumps({"version":1,"mcpServers":{"engineering":{
            "command":sys.executable,"args":[str(tools/"jani_engineering_mcp.py"),"--config",str(cfg),"--trusted-workspace"],
            "runInWorktree":True,"tools":readonly+effect,"readOnly":readonly,"allow":effect,"timeoutSeconds":60}}}))
        accept=outer/"accept.py";accept.write_text(ACCEPT)
        acceptance=[sys.executable,str(accept),str(acceptport),chromium,str(reference)]
        pre=subprocess.run(acceptance,cwd=root,capture_output=True,text=True,timeout=30)
        assert pre.returncode!=0 and "503" in pre.stderr,pre.stderr
        goal=("Diagnose and repair this local synthetic request-check application. "
              "The acceptance requirements are HTTP 200 at /health, an enabled Check request button, "
              "a working Reference form, and the approved button accent #164e63. "
              "Only app.json may be changed; read relevant source to determine the repair. "
              "Use the configured engineering MCP runtime and browser tools to observe the initial fault, "
              "then verify the repair. Service is named app; browser viewport is desktop, path /. "
              "No shell, no external network, no changes to tests. Stop/close any started service and browser before finishing. "
              "The independent host acceptance runs separately.")
        env=dict(os.environ,JANI_USER_SETTINGS=str(outer/"settings.json"))
        cmd=[jani,"deliver",goal,"--repo",str(root),"--state-dir",str(outer/"state"),
             "--no-worktree","--no-commit","--allow-write","--write-path","app.json",
             "--mcp-config",str(mcp),"--sandbox","off","--max-steps","48","--repair-rounds","1",
             "--accept",shlex.join(acceptance)]
        try:
            proc=subprocess.run(cmd,cwd=root,env=env,text=True,capture_output=True,timeout=600)
            reportfiles=list((outer/"state"/"deliveries").glob("*/report.json"))
            report=json.loads(reportfiles[0].read_text()) if len(reportfiles)==1 else {}
            # Do not include provider secrets, raw prompt, private context or transcript.
            entries=[json.loads(line) for line in (outer/"state"/"journal.jsonl").read_text().splitlines()]
            result={"providerModel":os.environ["JANI_MODEL"],"exitCode":proc.returncode,
              "outcome":report.get("outcome","unknown"),"checks":report.get("checks",[]),
              "initialIndependentAcceptanceFailed":True,"finalConfig":json.loads((root/"app.json").read_text()),
              "journalEvents":len(entries),"journalSha256":hashlib.sha256((outer/"state"/"journal.jsonl").read_bytes()).hexdigest(),
              "journalActions":sorted({str(e.get("action",e.get("action_id",""))) for e in entries}),
              "artifacts":{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in evidence.iterdir()},
              "scriptedModel":False,"hostSandbox":"trusted disposable RunPod, Chromium sandbox disabled"}
            args.out.write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result,indent=2),flush=True)
            print("JANI_STDOUT",proc.stdout[-6000:]);print("JANI_STDERR",proc.stderr[-3000:])
            assert proc.returncode==0 and report.get("outcome")=="verified" and result["finalConfig"]==GOOD,result
        except subprocess.TimeoutExpired:
            print("Live model delivery timed out",file=sys.stderr);raise

if __name__=="__main__":main()
