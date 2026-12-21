from flask import redirect, request


@app.route("/login")
def login():
    # ruleid: py-open-redirect-request
    return redirect(request.args.get("next"))


def other(request):
    # ruleid: py-open-redirect-request
    return HttpResponseRedirect(request.GET["next"])


def safe():
    # ok: py-open-redirect-request
    return redirect("/dashboard")
