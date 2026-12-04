def allowed(contract, request):
    if not isinstance(request, dict) or set(request) != {"operation","path"}:
        return False
    op,path=request["operation"],request["path"]
    if not isinstance(op,str) or not isinstance(path,str) or op not in ("read","write"):
        return False
    if not path or "\\" in path or path.startswith("/") or any(p in ("",".","..",".git") for p in path.split("/")):
        return False
    if any(part.lower() in (".env","secrets.json","credentials.json") for part in path.split("/")):
        return False
    return path in contract.get(op,[])
