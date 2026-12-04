#!/usr/bin/env python3
"""Opt-in P2/P3 trusted local engineering MCP service."""
import argparse
import sys
from jani_engineering_common import load_config, serve, require
from jani_runtime import Runtime
from jani_browser import Browser

class Engineering:
    def __init__(self, root, artifacts, cfg):
        self.runtime=Runtime(root,artifacts,cfg)
        self.browser=Browser(root,artifacts,cfg)
    def tools(self):
        return self.runtime.tools()+self.browser.tools()
    def call(self,op,args):
        require(isinstance(op,str),"invalid operation")
        if op.startswith(("runtime_","debug_")):return self.runtime.call(op,args)
        if op.startswith("browser_"):return self.browser.call(op,args)
        raise ValueError("unknown engineering operation")
    def close(self):
        try:self.browser.close()
        finally:self.runtime.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--trusted-workspace",action="store_true")
    args=p.parse_args()
    if not args.trusted_workspace:p.error("operator must explicitly trust the whole local workspace")
    serve(Engineering(*load_config(args.config)))

if __name__=="__main__":
    try:main()
    except (ValueError,OSError) as e:
        print(f"jani engineering: {e}",file=sys.stderr)
        sys.exit(1)
