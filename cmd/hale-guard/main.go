// Command hale-guard watches what the assistant does, from inside the kernel, and
// keeps it away from a short list of things that it never has to touch.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/Hale-Linux/guard/internal/config"
	"github.com/Hale-Linux/guard/internal/journal"
	"github.com/Hale-Linux/guard/internal/service"
)

// Version is set when it is built.
var Version = "dev"

func main() {
	paths := service.Paths{Shipped: "/usr/share/hale/guard.json", Local: "/etc/hale/guard.json", Status: "/run/hale/guard.json"}
	version := flag.Bool("version", false, "print the version")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: hale-guard            run as the service\n       hale-guard check     tell whether the settings can be used")
	}
	flag.Parse()
	var err error
	switch {
	case *version:
		fmt.Println("hale-guard", Version)
	case flag.NArg() == 0:
		err = run(paths)
	case flag.NArg() == 1 && flag.Arg(0) == "check":
		err = check(paths)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hale-guard:", err)
		os.Exit(1)
	}
}

func run(paths service.Paths) error {
	if os.Geteuid() != 0 {
		return errors.New("only root can put something into the kernel")
	}
	// It waits for days and works for moments: small matters, not fast.
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(40)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log := journal.Open("hale-guard", journal.Socket, os.Stderr)
	defer log.Close()
	return service.Run(ctx, paths, log)
}

func check(paths service.Paths) error {
	c, err := config.Read(paths.Shipped, paths.Local, time.Now())
	if err != nil {
		return err
	}
	fmt.Println("mode:", c.Mode)
	for _, a := range c.Allow {
		if left := time.Until(a.Until); left > 0 {
			fmt.Printf("exception: %s for %d, %s left\n", a.Rule, a.UID, left.Round(time.Second))
		}
	}
	return nil
}
