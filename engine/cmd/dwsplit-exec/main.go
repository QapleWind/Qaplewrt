package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"
)

type options struct {
	dir, config, environment, source, health string
	duration                                 time.Duration
	synthetic                                bool
	action, id                               string
	expected                                 uint64
	bootstrap                                bool
	current                                  bool
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) > 0 && args[0] != "session" {
		return serviceRun(args, out, errOut)
	}
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: dwsplit-exec session --state-dir NEW --config FILE --environment FILE --dwsplit-source DIR [--health FILE]; disposable Linux VM only")
		return 2
	}
	f := flag.NewFlagSet("session", flag.ContinueOnError)
	f.SetOutput(errOut)
	var o options
	f.StringVar(&o.dir, "state-dir", "", "new private experiment directory")
	f.StringVar(&o.config, "config", "", "offline PolicyBundle YAML")
	f.StringVar(&o.environment, "environment", "", "synthetic environment YAML")
	f.StringVar(&o.source, "dwsplit-source", "", "reviewed local dwsplit source")
	f.StringVar(&o.health, "health", "", "local health snapshot")
	f.DurationVar(&o.duration, "duration", 2*time.Minute, "bounded session, 1s..10m; lease must cover the session")
	f.BoolVar(&o.synthetic, "synthetic-fixture", false, "explicitly refresh illustrative fixture lease/health timestamps")
	if e := f.Parse(args[1:]); e != nil {
		if e == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 || o.dir == "" || o.config == "" || o.environment == "" || o.source == "" || o.duration < time.Second || o.duration > 10*time.Minute {
		fmt.Fprintln(errOut, "required paths and duration 1s..10m must be explicit")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, o.duration)
	defer cancel()
	if e := session(ctx, o, in, out); e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	return 0
}
