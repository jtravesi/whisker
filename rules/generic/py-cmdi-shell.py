import os
import subprocess


def ping(request):
    host = request.args.get("host")
    # ruleid: py-cmdi-shell
    os.system("ping -c 1 " + host)
    # ruleid: py-cmdi-shell
    subprocess.run(f"ping -c 1 {host}", shell=True)
    # ruleid: py-cmdi-shell
    subprocess.check_output(command, shell=True, timeout=5)
    # ok: py-cmdi-shell
    subprocess.run(["ping", "-c", "1", host])
    # ok: py-cmdi-shell
    os.system("uptime")
    # ok: py-cmdi-shell
    subprocess.run(["ls", host], shell=False)
