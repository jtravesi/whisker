// Command opengrepscan runs one Opengrep job (F-004). It is the program that
// scan jobs start in the Opengrep image (tools/opengrep): it runs Opengrep
// with the arguments after its own, runs it again with the rules that follow
// values, and adds what they find and the lines around each result. See
// internal/opengrep/codelines.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/opengrep/codelines"
)

// margin is what is left of the job's time when all has to be ready.
const margin = 10 * time.Second

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg := codelines.Config{Tool: "/usr/local/bin/opengrep"}
	flag.StringVar(&cfg.Root, "root", "", "folder of the scanned code")
	flag.IntVar(&cfg.MaxOutput, "max-output", 0, "most bytes to write, with Opengrep's own")
	flag.IntVar(&cfg.MaxKept, "max-kept", 0, "largest output of Opengrep that gets lines around its results")
	flag.StringVar(&cfg.FlowRules, "flow-rules", "", "folder of the rules that follow values, which run apart")
	flag.IntVar(&cfg.FlowMemory, "flow-memory", 0, "MiB of memory for them, between files")
	limit := flag.Duration("timeout", 0, "time limit of the job")
	flag.Parse()
	cfg.Deadline = time.Now().Add(*limit - margin)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := codelines.Run(ctx, cfg, flag.Args(), os.Stdout, os.Stderr, log)
	stop()
	if err != nil {
		log.Error("opengrep could not run", "error", err)
	}
	os.Exit(code)
}
