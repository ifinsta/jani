"""Build two disposable signed Android APKs using only the installed SDK/JDK."""
import os, subprocess, zipfile
from pathlib import Path

root=Path.cwd()
sdk=Path(os.environ["ANDROID_HOME"])
bt=sdk/"build-tools/35.0.0"
platform=sdk/"platforms/android-35"
jar=platform/"android.jar"
out=root/"build"
out.mkdir(exist_ok=True)
def call(*args):subprocess.run([str(x) for x in args],check=True)
key=out/"fixture.keystore"
if not key.exists():
    call("keytool","-genkeypair","-keystore",key,"-alias","fixture","-storepass","fixture-pass","-keypass","fixture-pass","-dname","CN=Disposable Android Qualification","-keyalg","RSA","-keysize","2048","-validity","1")
for kind,manifest,source in [("app","AndroidManifest.xml","MainActivity.java"),("test","TestManifest.xml","FeatureTest.java")]:
    classes=out/(kind+"-classes");classes.mkdir(exist_ok=True)
    dex=out/(kind+"-dex");dex.mkdir(exist_ok=True)
    cp=[jar]
    if kind=="test":cp += [platform/"optional/android.test.runner.jar",platform/"optional/android.test.base.jar",out/"app-classes"]
    call("javac","-source","8","-target","8","-classpath",os.pathsep.join(map(str,cp)),"-d",classes,source)
    d8=[bt/"d8","--min-api","23","--lib",jar,"--output",dex]
    if kind=="test":
        d8 += ["--classpath",out/"app-classes"]
        for j in cp[1:-1]:d8 += ["--lib",j]
    call(*d8,*classes.rglob("*.class"))
    unsigned=out/(kind+"-unsigned.apk");aligned=out/(kind+"-aligned.apk");final=out/(kind+".apk")
    manifest_dir=out/(kind+"-manifest");manifest_dir.mkdir(exist_ok=True)
    manifest_file=manifest_dir/"AndroidManifest.xml";manifest_file.write_bytes(Path(manifest).read_bytes())
    call(bt/"aapt","package","-f","-M",manifest_file,"-I",jar,"-F",unsigned)
    with zipfile.ZipFile(unsigned,"a",zipfile.ZIP_DEFLATED) as z:z.write(dex/"classes.dex","classes.dex")
    call(bt/"zipalign","-f","4",unsigned,aligned)
    call(bt/"apksigner","sign","--ks",key,"--ks-pass","pass:fixture-pass","--key-pass","pass:fixture-pass","--out",final,aligned)
    call(bt/"apksigner","verify",final)
    call(bt/"aapt","dump","badging",final)
