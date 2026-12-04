#!/usr/bin/env python3
"""P5 actual Android SDK/Gradle/ADB instrumentation qualification."""
import argparse,hashlib,json,os,re,shlex,shutil,subprocess,tempfile
from pathlib import Path
from p58_fixture_driver import run,config
from jani_engineering_common import digest

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--jani",type=Path,required=True);p.add_argument("--sdk",type=Path,required=True)
    p.add_argument("--ui-skill",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--serial",default="emulator-5556");p.add_argument("--disposable",action="store_true")
    a=p.parse_args();assert a.disposable and __debug__
    tools=Path(__file__).resolve().parent;fixture=tools/"fixtures/android-p5";sdk=a.sdk.resolve(strict=True);jni=a.jani.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="jani-android-") as tmp:
        outer=Path(tmp);root=outer/"work";shutil.copytree(fixture,root);proof=outer/"proof";proof.mkdir(mode=0o700)
        adb=[str(sdk/"platform-tools/adb"),"-s",a.serial]
        for pkg in ("org.jani.fixture.test","org.jani.fixture"):
            subprocess.run([*adb,"uninstall",pkg],capture_output=True,timeout=30)
        cfg={"version":1,"workspace":str(root),"artifacts":str(proof),"sdk":str(sdk),"serial":a.serial,"package":"org.jani.fixture","activity":"org.jani.fixture/.MainActivity",
          "apk":"build/app.apk","testApk":"build/test.apk","instrumentation":"org.jani.fixture.test/android.test.InstrumentationTestRunner",
          "deviceActions":True,"jobs":{"assemble":{"argv":["/usr/bin/gradle","--offline","--no-daemon","assembleDebug"],"seconds":120}},"uiSkill":str(a.ui_skill.resolve(strict=True))}
        ro=["catalog","status","ui_guidance"];effect=["build","install","install_test","launch","instrument","capture","uninstall"]
        mcp=config(outer,"android",tools/"jani_android.py",cfg,ro,effect,180)
        good=(root/"MainActivity.java").read_text().replace("count += 2;","count++;")
        def mc(n,a={}):return ("mcp__android__"+n,a)
        seq=[mc("catalog"),mc("ui_guidance"),mc("status"),mc("build",{"job":"assemble"}),mc("install"),mc("install_test"),mc("instrument"),
             ("read",{"path":"MainActivity.java"}),("write",{"path":"MainActivity.java","content":good}),mc("build",{"job":"assemble"}),mc("install"),mc("install_test"),mc("instrument"),mc("launch"),mc("capture",{"label":"repaired"})]
        def validate(i,e):
            if i==14 and e["status"]!="ok":
                assert "not focused" in str(e.get("data")) or "not focused" in str(e.get("error")),e
                return
            assert e["status"]=="ok",e
            d=e["data"]
            if i==2:assert d["ready"],d
            if i in (3,9):assert d["exitCode"]==0 and not d["timedOut"],d
            if i==6:assert not d["passed"] and "expected:<Requests checked: [1]>" in d["output"],d
            if i==12:assert d["passed"],d
            if i==14:assert d["bytes"]>1000 and d["sha256"]==digest((proof/"repaired.png").read_bytes())
        # Host executes the instrumentation independently of model observations.
        accept=outer/"accept.py"
        accept.write_text("""import subprocess,sys,re
r=subprocess.run(sys.argv[1:],capture_output=True,text=True,timeout=150)
print(r.stdout)
assert r.returncode==0 and re.search(r'OK \\([1-9][0-9]* tests?\\)',r.stdout) and 'FAILURES!!!' not in r.stdout
""")
        cmd=[str(os.sys.executable),str(accept),*adb,"shell","am","instrument","-w","-r",cfg["instrumentation"]]
        try:
            result=run(jni,root,outer,seq,mcp,deliver=["deliver","Repair the request counter. Only MainActivity.java may change. Use the approved Android tools.","--no-worktree","--no-commit","--allow-write","--write-path","MainActivity.java","--repair-rounds","0","--accept",shlex.join(cmd)],timeout=480,validate=validate)
            report=next((outer/"jani-state"/"deliveries").glob("*/report.json"))
            r=json.loads(report.read_text());assert r["outcome"]=="verified",r
            assert (root/"MainActivity.java").read_text()==good
            result["independentDeliveryOutcome"]=r["outcome"]
            result["screenshotSha256"]=digest((proof/"repaired.png").read_bytes()) if (proof/"repaired.png").exists() else None
            result["cleanVisualVerified"]=False  # requires separate operator render review
            result["uiSkillSha256"]=digest(a.ui_skill.read_bytes())
            result["passed"]=True
            a.out.write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps({"passed":True,"events":len(result["events"]),"independentDeliveryOutcome":r["outcome"],"screenshotSha256":result["screenshotSha256"]}))
        finally:
            for pkg in ("org.jani.fixture.test","org.jani.fixture"):
                subprocess.run([*adb,"uninstall",pkg],capture_output=True,timeout=40)
if __name__=="__main__":main()
