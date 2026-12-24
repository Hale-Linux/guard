package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// cost prints how long the calls take that the guard looks at. In the test machine
// the clock counts instructions, so other work on the same computer does not matter.
func cost(label string) {
	runtime.LockOSThread()
	for _, c := range []struct {
		name  string
		times int
		do    func() error
	}{
		{"open", 2000, open("/etc/passwd", unix.O_RDONLY)},
		{"own file", 2000, open(home+"/notes.txt", unix.O_RDWR)},
		{"stat", 2000, func() error { var s unix.Stat_t; return unix.Stat("/etc/passwd", &s) }},
		{"make and remove", 1000, create("/tmp/cost")},
		{"connect", 500, connect},
		{"start a program", 40, func() error { return exec.Command("/usr/bin/true").Run() }},
	} {
		best := time.Duration(1 << 62)
		for range 5 {
			begin := time.Now()
			for range c.times {
				if err := c.do(); err != nil {
					fmt.Println("attempts:", c.name, err)
					os.Exit(2)
				}
			}
			best = min(best, time.Since(begin)/time.Duration(c.times))
		}
		fmt.Printf("cost|%s|%s|%d\n", label, c.name, best.Nanoseconds())
	}
}

// connect uses UDP: nothing is sent, but the question is the same.
func connect() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
}
