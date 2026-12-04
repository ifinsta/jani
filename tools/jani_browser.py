"""P3: persistent Chromium session, bounded DOM/AX and visual evidence."""
from pathlib import Path
import io
import base64
import time
from urllib.parse import urlsplit

from jani_engineering_common import *
from jani_runtime import loopback_url

class Browser:
    def __init__(self,root,artifacts,cfg):
        self.root=root;self.artifacts=artifacts;self.cfg=cfg.get("browser")
        self.pw=self.browser=self.context=self.page=None
        self.events=[];self.blocked=0;self.baselines={};self.captures={}
        if self.cfg:
            exact(self.cfg,("origin","executable","viewports"),("baselines","allowNoSandbox","allowInlineImages"))
            u=loopback_url(self.cfg["origin"])
            require(u.path in ("","/"),"browser origin must not contain path")
            self.origin=f"http://{u.netloc}"
            self.exe=operator_path(self.cfg["executable"],root)
            require(isinstance(self.cfg["viewports"],dict) and 1<=len(self.cfg["viewports"])<=4,"viewport limit")
            for key,v in self.cfg["viewports"].items():
                name(key);exact(v,("width","height"))
                require(all(type(x) is int and 320<=x<=1920 for x in v.values()),"viewport bounds")
            for key,entry in self.cfg.get("baselines",{}).items():
                name(key);exact(entry,("path","sha256","maxChangedRatio"))
                path=operator_path(entry["path"],root)
                require(digest(read_bytes(path,16*1024*1024))==entry["sha256"],"baseline digest mismatch")
                ratio=entry["maxChangedRatio"]
                require(type(ratio) in (int,float) and 0<=ratio<=0.1,"visual threshold bounds")
                self.baselines[key]=(path,entry["sha256"],ratio)
    def tools(self):
        return [
            tool("browser_open","Create an isolated Chromium context at a configured viewport.",{"viewport":ID},("viewport",)),
            tool("browser_navigate","Navigate to a relative path on the configured loopback origin.",{"path":STR},("path",)),
            tool("browser_dom","Observe bounded visible DOM elements and layout.",{},(),True),
            tool("browser_ax","Observe the accessibility tree as ARIA snapshot.",{},(),True),
            tool("browser_click","Click an element by exact accessible role and name.",{"role":STR,"name":STR},("role","name")),
            tool("browser_fill","Fill a field selected by exact accessible label.",{"label":STR,"value":STR},("label","value")),
            tool("browser_events","Observe bounded page errors and HTTP failures.",{},(),True),
            tool("browser_screenshot","Capture a PNG into the operator evidence directory.",{"label":ID},("label",)),
            tool("browser_view_capture","Return bounded screenshot pixels from a capture owned by this session, if explicitly enabled by the operator.",{"label":ID},("label",),True),
            tool("browser_compare","Compare a captured PNG with an operator-pinned baseline.",{"capture":ID,"baseline":ID,"label":ID},("capture","baseline","label")),
            tool("browser_close","Close the owned browser session.",{},()),
        ]
    def record(self,kind,text):
        self.events.append({"kind":kind,"text":scrub(str(text))[:400]})
        self.events=self.events[-40:]
    def same_origin(self,url):
        try:
            u=urlsplit(url)
            return u.scheme=="http" and u.netloc==urlsplit(self.origin).netloc and not u.username and not u.password
        except ValueError:return False
    def route(self,route):
        if not self.same_origin(route.request.url):
            self.blocked+=1
            route.abort()
        else:
            # Playwright routing does not cover every redirect hop. Refuse
            # redirects at the first response, including same-origin redirects.
            try:
                response=route.fetch(max_redirects=0,timeout=3000)
                if 300<=response.status<400:
                    self.blocked+=1;route.abort()
                else:route.fulfill(response=response)
                response.dispose()
            except Exception:
                try:route.abort()
                except Exception:pass
    def close(self):
        for obj in (self.context,self.browser):
            if obj:
                try:obj.close()
                except Exception:pass
        if self.pw:
            try:self.pw.stop()
            except Exception:pass
        self.pw=self.browser=self.context=self.page=None
    def open(self,viewport):
        require(viewport in self.cfg["viewports"],"viewport not configured")
        self.close();self.events=[];self.blocked=0
        from playwright.sync_api import sync_playwright
        self.pw=sync_playwright().start()
        try:
            self.browser=self.pw.chromium.launch(executable_path=str(self.exe),headless=True,
                 chromium_sandbox=not self.cfg.get("allowNoSandbox",False),env=clean_env(),
                 args=["--disable-background-networking","--disable-sync","--no-first-run","--disable-features=MediaRouter"])
            self.context=self.browser.new_context(viewport=self.cfg["viewports"][viewport],
                device_scale_factor=1,service_workers="block",accept_downloads=False,
                color_scheme="light",reduced_motion="reduce")
            self.context.set_default_timeout(3000)
            self.context.route("**/*",self.route)
            self.context.route_web_socket("**/*",lambda ws:ws.close())
            self.page=self.context.new_page()
            self.context.on("page",lambda page:page.close() if page!=self.page else None)
            self.page.on("pageerror",lambda err:self.record("pageerror",err))
            self.page.on("console",lambda msg:self.record("console_error",msg.text) if msg.type=="error" else None)
            self.page.on("response",lambda res:self.record("http_error",f"{res.status} {urlsplit(res.url).path}") if res.status>=400 else None)
            self.page.on("download",lambda d:d.cancel())
            return {"viewport":self.cfg["viewports"][viewport],"browserVersion":self.browser.version,
                    "sandboxRequested":not self.cfg.get("allowNoSandbox",False),"origin":self.origin}
        except Exception:
            self.close();raise
    def compare(self,a):
        from PIL import Image, ImageChops
        cap=name(a["capture"]);base=name(a["baseline"]);label=name(a["label"])
        require(base in self.baselines,"unknown pinned baseline")
        bp,sha,threshold=self.baselines[base]
        b=read_bytes(bp,16*1024*1024);require(digest(b)==sha,"baseline changed")
        require(cap in self.captures,"capture not owned by this session")
        c=read_bytes(self.artifacts/(cap+".png"),16*1024*1024)
        require(digest(c)==self.captures[cap],"capture digest mismatch")
        with Image.open(io.BytesIO(b)) as bi,Image.open(io.BytesIO(c)) as ci:
            require(bi.format==ci.format=="PNG","PNG evidence required")
            require(bi.size==ci.size and bi.width*bi.height<=1920*1920,"viewport dimension mismatch")
            diff=ImageChops.difference(bi.convert("RGB"),ci.convert("RGB"))
            changed=sum(1 for px in diff.getdata() if px!=(0,0,0))
            ratio=changed/(bi.width*bi.height)
            out=io.BytesIO();diff.save(out,format="PNG")
            result=artifact(self.artifacts,label,"png",out.getvalue())
            return {**result,"baselineSha256":sha,"captureSha256":digest(c),"changedPixels":changed,
                    "changedRatio":ratio,"maxChangedRatio":threshold,"passed":ratio<=threshold,
                    "width":bi.width,"height":bi.height,"humanApproval":False}
    def call(self,op,a):
        require(self.cfg is not None,"browser not configured")
        if op=="browser_open":
            exact(a,("viewport",));return self.open(name(a["viewport"]))
        if op=="browser_close":
            exact(a);self.close();return {"closed":True}
        if op=="browser_view_capture":
            exact(a,("label",));label=name(a["label"])
            require(self.cfg.get("allowInlineImages") is True,"inline images not authorized by adapter operator")
            require(label in self.captures,"capture not owned by this session")
            raw=read_bytes(self.artifacts/(label+".png"),16*1024*1024)
            require(digest(raw)==self.captures[label],"capture digest mismatch")
            from PIL import Image
            with Image.open(io.BytesIO(raw)) as source:
                require(source.format=="PNG" and source.width*source.height<=1920*1920,"invalid capture")
                source.thumbnail((1024,1024))
                out=io.BytesIO();source.convert("RGB").save(out,format="JPEG",quality=80,optimize=True)
            encoded=out.getvalue()
            require(len(encoded)<=512*1024,"inline screenshot exceeds budget")
            return {"captureSha256":digest(raw),"imageSha256":digest(encoded),
                    "transcoded":True,"_inline_image":{"type":"image","mimeType":"image/jpeg","data":base64.b64encode(encoded).decode("ascii")}}
        if op=="browser_compare":
            exact(a,("capture","baseline","label"));return self.compare(a)
        require(self.page is not None and not self.page.is_closed(),"no browser session")
        page=self.page
        if op=="browser_navigate":
            exact(a,("path",));p=a["path"]
            require(isinstance(p,str) and 1<=len(p)<=1024 and p.startswith("/") and not p.startswith("//")
                    and "\\" not in p and not any(ord(c)<32 for c in p),"relative path required")
            response=page.goto(self.origin+p,wait_until="domcontentloaded",timeout=5000)
            require(self.same_origin(page.url),"navigation escaped origin")
            return {"status":response.status if response else None,"path":urlsplit(page.url).path,"title":scrub(page.title())}
        require(self.same_origin(page.url),"page not at configured origin")
        if op=="browser_dom":
            exact(a)
            # Fixed read-only expression, no arbitrary evaluate tool.
            data=page.locator("body").evaluate("""body => Array.from(body.querySelectorAll('h1,h2,h3,button,a,input,label,select,textarea,[role],[data-testid]')).slice(0,80).map(e=>{const r=e.getBoundingClientRect();return {tag:e.tagName.toLowerCase(),role:e.getAttribute('role'),label:e.getAttribute('aria-label'),text:(e.innerText||'').slice(0,200),visible:!!(r.width&&r.height),x:Math.round(r.x),y:Math.round(r.y),width:Math.round(r.width),height:Math.round(r.height),disabled:!!e.disabled}})""")
            for entry in data:
                for k in ("text","label"):
                    if entry.get(k):entry[k]=scrub(entry[k])[:200]
            return {"elements":data,"truncated":len(data)==80,"path":urlsplit(page.url).path}
        if op=="browser_ax":
            exact(a);raw=page.locator("body").aria_snapshot(timeout=3000)
            return {"snapshot":scrub(raw),"truncated":len(raw)>12000}
        if op=="browser_click":
            exact(a,("role","name"))
            require(a["role"] in ("button","link","checkbox","radio","tab","menuitem","option"),"unsupported role")
            require(isinstance(a["name"],str) and 0<len(a["name"])<=200,"invalid accessible name")
            page.get_by_role(a["role"],name=a["name"],exact=True).click(timeout=3000)
            return {"clicked":True}
        if op=="browser_fill":
            exact(a,("label","value"))
            require(all(isinstance(a[k],str) and len(a[k])<=1024 for k in a),"invalid field value")
            loc=page.get_by_label(a["label"],exact=True)
            require(loc.get_attribute("type") not in ("password","file","hidden"),"sensitive field refused")
            loc.fill(a["value"],timeout=3000)
            return {"filled":True}
        if op=="browser_events":
            exact(a);return {"events":self.events,"blockedRequests":self.blocked}
        if op=="browser_screenshot":
            exact(a,("label",));raw=page.screenshot(type="png",animations="disabled",caret="hide",timeout=5000)
            label=name(a["label"])
            result=artifact(self.artifacts,label,"png",raw)
            self.captures[label]=result["sha256"]
            return {**result,"path":urlsplit(page.url).path,"viewport":page.viewport_size,"humanApproval":False}
        raise ValueError("unknown browser operation")
