def calc(request):
    expr = request.form["expr"]
    # ruleid: py-code-injection-eval
    result = eval(expr)
    # ruleid: py-code-injection-eval
    exec("value = " + expr, {})
    # ok: py-code-injection-eval
    eval("1 + 1")
    # ok: py-code-injection-eval
    import ast
    ast.literal_eval(expr)
