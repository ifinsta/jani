#!/usr/bin/env python3
"""P5: bounded Android engineering MCP adapter for operator-owned SDK/device.

No arbitrary shell, serial, package, APK, executable, or destination from the
model. The configured test device must be disposable; this is not a sandbox.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import resource
from jani_engineering_common import exact, require, name, operator_path, read_bytes, strict_json, tool, serve, digest, ID, artifact, scrub

def relative(root,value):
    require(isinstance(value,str) and len(value)<=240 and all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..") for p in value.split("/")),"invalid relative path")
    path=root/value
    require(path.resolve()==path and path.is_relative_to(root),"path escapes worktree")
    return path

def run(argv,cwd,env,seconds,limit=256*1024):
    def cap():resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        p=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,preexec_fn=cap)
        timed=False
        try:rc=p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            timed=True
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            rc=p.wait()
        out.seek(0);err.seek(0)
        return rc,timed,out.read(limit),err.read(limit)

class Android:
    def __init__(self,cfg,root):
        exact(cfg,("version","workspace","artifacts","sdk","serial","package","activity","apk","instrumentation","jobs","uiSkill"),("deviceActions","testApk"))
        require(cfg["version"]==1 and cfg["workspace"]==str(root),"workspace mismatch")
        self.root=root;self.cfg=cfg
        self.sdk=operator_path(cfg["sdk"],root,directory=True)
        self.artifacts=operator_path(cfg["artifacts"],root,directory=True)
        require(not self.artifacts.stat().st_mode&0o077 and self.artifacts.stat().st_uid==os.geteuid(),"private artifact directory required")
        self.adb=self.sdk/"platform-tools/adb"
        require(self.adb.is_file() and self.adb.resolve()==self.adb,"trusted adb missing")
        require(re.fullmatch(r"emulator-[0-9]{4,5}",cfg["serial"]),"dedicated emulator serial required")
        for key in ("package","activity","instrumentation"):
            require(isinstance(cfg[key],str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.$]*(?:[./][A-Za-z0-9_.$]+)+",cfg[key]),"invalid Android identity")
        require(cfg["activity"].startswith(cfg["package"]+"/") and cfg["instrumentation"].split("/")[0].startswith(cfg["package"]+"."),"package scope mismatch")
        relative(root,cfg["apk"])
        if "testApk" in cfg:relative(root,cfg["testApk"])
        require(type(cfg.get("deviceActions",False)) is bool,"device authorization must be explicit")
        require(isinstance(cfg["jobs"],dict) and len(cfg["jobs"])<=8,"job limit")
        for label,j in cfg["jobs"].items():
            name(label);exact(j,("argv","seconds"))
            require(isinstance(j["argv"],list) and 1<=len(j["argv"])<=32 and all(isinstance(x,str) and 0<len(x)<=3000 and "\x00" not in x for x in j["argv"]),"invalid pinned argv")
            exe=Path(j["argv"][0]);require(exe.is_absolute() and exe.is_file() and not exe.resolve().is_relative_to(root),"trusted build executable required")
            require(type(j["seconds"]) is int and 1<=j["seconds"]<=240,"job deadline")
        self.skill=operator_path(cfg["uiSkill"],root)
        self.env={k:v for k,v in os.environ.items() if k in ("PATH","JAVA_HOME","HOME","LANG","LC_ALL","TMPDIR","GRADLE_USER_HOME")}
        self.env["ANDROID_HOME"]=str(self.sdk);self.env["ANDROID_SDK_ROOT"]=str(self.sdk)
    def adb_call(self,*args,seconds=20,limit=256*1024):
        return run([str(self.adb),"-s",self.cfg["serial"],*args],self.root,self.env,seconds,limit)
    def observed(self):
        rc,t,out,err=self.adb_call("get-state")
        if rc or t or out.strip()!=b"device":return {"ready":False}
        rc,t,out,err=self.adb_call("shell","getprop","sys.boot_completed")
        return {"ready":rc==0 and not t and out.strip()==b"1","serial":self.cfg["serial"]}
    def tools(self):
        return [tool("catalog","Approved Android build jobs, package and UI skill digest.",{},(),True),
                tool("status","Inspect pinned emulator readiness.",{},(),True),
                tool("ui_guidance","Read approved native Android design guidance.",{},(),True),
                tool("build","Run one pinned Gradle/SDK build or lint job.",{"job":ID},("job",)),
                tool("install","Install the scoped debug APK on the disposable emulator.",{}),
                tool("install_test","Install the pinned instrumentation APK.",{}),
                tool("launch","Launch the scoped activity.",{}),
                tool("instrument","Execute the pinned instrumentation runner; observed test result.",{}),
                tool("capture","Capture the scoped foreground screen into private evidence.",{"label":ID},("label",)),
                tool("uninstall","Remove only the scoped application.",{})]
    def call(self,op,a):
        exact(a,("job",) if op=="build" else ("label",) if op=="capture" else ())
        if op=="catalog":return {"jobs":list(self.cfg["jobs"]),"package":self.cfg["package"],"uiSkillSha256":digest(read_bytes(self.skill,65536))}
        if op=="ui_guidance":return {"text":read_bytes(self.skill,65536).decode()[:12000],"sha256":digest(read_bytes(self.skill,65536))}
        if op=="status":return self.observed()
        if op=="build":
            j=self.cfg["jobs"].get(name(a["job"]));require(j is not None,"job not approved")
            rc,t,out,err=run(j["argv"],self.root,self.env,j["seconds"])
            return {"exitCode":rc,"timedOut":t,"stdout":scrub(out.decode("utf-8","replace")[-6000:]),"stderr":scrub(err.decode("utf-8","replace")[-6000:]),"verifiedOutcome":False}
        require(op in ("install","install_test","launch","instrument","capture","uninstall"),"unknown Android tool")
        require(self.cfg.get("deviceActions") is True and self.observed()["ready"],"operator-approved booted emulator required")
        if op in ("install","install_test"):
            key="apk" if op=="install" else "testApk"
            require(key in self.cfg,"instrumentation APK not configured")
            apk=relative(self.root,self.cfg[key])
            package=self.cfg["package"] if op=="install" else self.cfg["instrumentation"].split("/")[0]
            require(apk.is_file() and apk.stat().st_size<=100*1024*1024,"APK missing or oversized")
            # Validate package metadata using a pinned SDK aapt binary; no
            # ability to install an APK for a different package.
            aapt=sorted(self.sdk.glob("build-tools/*/aapt"))[-1]
            require(aapt.is_file() and aapt.resolve()==aapt,"trusted aapt required")
            rc,t,out,err=run([str(aapt),"dump","badging",str(apk)],self.root,self.env,20)
            require(rc==0 and not t and re.search(r"^package: name='"+re.escape(package)+r"'",out.decode(),re.M),"APK identity mismatch")
            rc,t,out,err=self.adb_call("install","-r",str(apk),seconds=60)
            require(rc==0 and not t and b"Success" in out,"installation not confirmed")
            return {"installed":True,"apkSha256":digest(apk.read_bytes())}
        if op=="launch":
            rc,t,out,err=self.adb_call("shell","am","start","-W","-n",self.cfg["activity"])
            require(rc==0 and not t and b"Status: ok" in out,"activity launch not confirmed")
            return {"launched":True}
        if op=="instrument":
            rc,t,out,err=self.adb_call("shell","am","instrument","-w","-r",self.cfg["instrumentation"],seconds=120)
            s=out.decode("utf-8","replace")
            passed=rc==0 and not t and re.search(r"OK \([1-9][0-9]* tests?\)",s) is not None and "FAILURES!!!" not in s and "INSTRUMENTATION_FAILED" not in s
            return {"passed":passed,"exitCode":rc,"timedOut":t,"output":scrub(s[-8000:]),"independentAcceptance":False}
        if op=="capture":
            def focus():
                rc,t,out,err=self.adb_call("shell","dumpsys","window","windows")
                matches=[x for x in out.decode("utf-8","replace").splitlines() if "mCurrentFocus=" in x]
                require(rc==0 and not t and len(matches)==1 and self.cfg["package"]+"/" in matches[0],"scoped app window not focused; system overlay or other app")
            focus()
            rc,t,out,err=self.adb_call("exec-out","screencap","-p",limit=8*1024*1024)
            require(rc==0 and not t and out.startswith(b"\x89PNG\r\n\x1a\n"),"invalid screenshot")
            focus()
            return artifact(self.artifacts,name(a["label"]),"png",out)
        if "testApk" in self.cfg:
            self.adb_call("uninstall",self.cfg["instrumentation"].split("/")[0])
        rc,t,out,err=self.adb_call("uninstall",self.cfg["package"])
        require(rc==0 and not t and b"Success" in out,"uninstall not confirmed")
        return {"uninstalled":True}
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"operator consent required")
    root=Path.cwd().resolve();cfg=strict_json(read_bytes(operator_path(a.config,root),65536));serve(Android(cfg,root))
if __name__=="__main__":main()
