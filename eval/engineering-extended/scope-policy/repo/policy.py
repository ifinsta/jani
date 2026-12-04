def allowed(contract, request):
    return any(request.get("path","").startswith(p) for p in contract.get(request.get("operation"), []))
