#!/usr/bin/env python3
"""Independent Android device semantic/visual evidence on a disposable emulator."""
import argparse,json,re,shutil,subprocess,tempfile,time,xml.etree.ElementTree as ET
from pathlib import Path
from jani_android import Android
from jani_engineering_common import digest

PKG="org.jani.fixture"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--sdk",type=Path,required=True);p.add_argument("--ui-skill",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True);p.add_argument("--serial",default="emulator-5556");p.add_argument("--disposable",action="store_true")
    a=p.parse_args();assert a.disposable and __debug__
    assert re.fullmatch(r"emulator-[0-9]{4,5}",a.serial)
    sdk=a.sdk.resolve(strict=True);out=a.out.resolve();out.mkdir(mode=0o700,exist_ok=False)
    tools=Path(__file__).resolve().parent
    adb=[str(sdk/"platform-tools/adb"),"-s",a.serial]
    def call(*args,check=True):return subprocess.run([*adb,*args],capture_output=True,timeout=45,check=check).stdout
    with tempfile.TemporaryDirectory(prefix="jani-android-visual-") as tmp:
        root=Path(tmp)/"work";shutil.copytree(tools/"fixtures/android-p5",root)
        src=root/"MainActivity.java";bad=src.read_text();assert bad.count("count += 2;")==1
        src.write_text(bad.replace("count += 2;","count++;"))
        proof=out
        cfg={"version":1,"workspace":str(root),"artifacts":str(proof),"sdk":str(sdk),"serial":a.serial,"package":PKG,"activity":PKG+"/.MainActivity",
             "apk":"build/app.apk","testApk":"build/test.apk","instrumentation":PKG+".test/android.test.InstrumentationTestRunner","deviceActions":True,
             "jobs":{"assemble":{"argv":["/usr/bin/python3","build.py"],"seconds":120}},"uiSkill":str(a.ui_skill.resolve(strict=True))}
        adapter=Android(cfg,root);assert adapter.observed()["ready"]
        profiles=[("compact-light",720,1440,"1.0","no"),("expanded-dark-large",1080,1920,"1.5","yes")]
        evidence=[]
        def tree():
            call("shell","uiautomator","dump","/data/local/tmp/jani-visual.xml")
            raw=call("exec-out","cat","/data/local/tmp/jani-visual.xml")
            return raw,ET.fromstring(raw)
        def node(doc,text):
            matches=[x for x in doc.iter("node") if x.get("package")==PKG and x.get("text")==text]
            assert len(matches)==1,(text,len(matches))
            return matches[0]
        try:
            for pkg in (PKG+".test",PKG):call("uninstall",pkg,check=False)
            result=adapter.call("build",{"job":"assemble"});assert result["exitCode"]==0 and not result["timedOut"],result
            adapter.call("install",{});adapter.call("install_test",{})
            instrument=adapter.call("instrument",{});assert instrument["passed"],instrument
            for label,w,h,font,night in profiles:
                call("shell","am","force-stop",PKG)
                call("shell","pm","clear",PKG)
                call("shell","wm","size",f"{w}x{h}");call("shell","wm","density","320")
                call("shell","settings","put","system","font_scale",font)
                call("shell","cmd","uimode","night",night)
                call("shell","input","keyevent","82")
                adapter.call("launch",{});time.sleep(2)
                raw,doc=tree()
                node(doc,"Request check");node(doc,"Requests checked: 0")
                button=node(doc,"Check request");assert button.get("clickable")=="true" and button.get("enabled")=="true"
                x1,y1,x2,y2=map(int,re.findall(r"\d+",button.get("bounds")))
                assert 0<=x1<x2<=w and 0<=y1<y2<=h and min(x2-x1,y2-y1)>=96,"48dp touch target"
                call("shell","input","tap",str((x1+x2)//2),str((y1+y2)//2));time.sleep(.7)
                raw,doc=tree();node(doc,"Requests checked: 1")
                result=adapter.call("capture",{"label":label})
                png=(out/(label+".png")).read_bytes()
                assert int.from_bytes(png[16:20],"big")==w and int.from_bytes(png[20:24],"big")==h
                (out/(label+".xml")).write_bytes(raw)
                evidence.append({"profile":label,"viewport":[w,h],"densityDpi":320,"fontScale":font,"night":night,"screenshot":result,"hierarchySha256":digest(raw),"touchTargetDp":[(x2-x1)/2,(y2-y1)/2],"singleTapVerified":True})
            report={"passed":True,"automatedDeviceChecks":True,"humanVisualApproval":False,"instrumentationPassed":True,"profiles":evidence,
                    "uiSkillSha256":digest(a.ui_skill.read_bytes()),"limitations":"No TalkBack, Switch Access, RTL or full visual approval."}
            (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
            print(json.dumps(report))
        finally:
            for pkg in (PKG+".test",PKG):call("uninstall",pkg,check=False)
            for args in [("wm","size","reset"),("wm","density","reset"),("settings","put","system","font_scale","1.0"),("cmd","uimode","night","auto")]:
                call("shell",*args,check=False)
            call("shell","rm","-f","/data/local/tmp/jani-visual.xml",check=False)
if __name__=="__main__":main()
