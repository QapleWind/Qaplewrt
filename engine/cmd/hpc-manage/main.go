package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"homelab-policy-controller/internal/management"
	"homelab-policy-controller/internal/policy"
)

func main() {
	f := flag.NewFlagSet("hpc-manage", flag.ExitOnError)
	listen := f.String("listen", "127.0.0.1:18263", "loopback IP and explicit offline port")
	dir := f.String("state-dir", "", "NEW private local draft directory (required)")
	config := f.String("config", "", "initial offline PolicyBundle; defaults to embedded illustrative lab")
	resume := f.Bool("resume", false, "explicitly reopen an existing private local draft")
	f.Parse(os.Args[1:])
	if *dir == "" || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "explicit --state-dir required")
		os.Exit(2)
	}
	if e := management.ListenAddress(*listen); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	var c *policy.Config
	var e error
	if *config != "" {
		c, e = policy.Load(*config)
		if e != nil {
			fmt.Fprintln(os.Stderr, "invalid initial policy structure")
			os.Exit(1)
		}
	}
	store, e := management.NewStore(*dir, *resume, c)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	app, e := management.NewServer(store, *listen)
	defer store.Close()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	ln, e := net.Listen("tcp", *listen)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	srv := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(end)
	}()
	fmt.Printf("Offline draft UI: http://%s (publishing/execution disabled)\n", *listen)
	if e = srv.Serve(ln); e != nil && e != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "local management server stopped with an error")
		os.Exit(1)
	}
}
