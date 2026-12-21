package main

import (
	"net/http"
	"os/exec"
)

func ping(r *http.Request) {
	host := r.URL.Query().Get("host")
	// ruleid: go-cmdi-shell
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	// ruleid: go-cmdi-shell
	exec.CommandContext(r.Context(), "bash", "-c", host).Run()
	// ok: go-cmdi-shell
	exec.Command("ping", "-c", "1", host).Run()
	// ok: go-cmdi-shell
	exec.Command("sh", "-c", "uptime").Run()
}
