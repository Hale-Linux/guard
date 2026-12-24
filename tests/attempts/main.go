// Command attempts does everything the assistant must not do, and a few things that
// it may do. It runs only in the test machine of tests/vm, as root or as a person,
// inside and outside of the assistant's control group.
//
//	attempts prepare               make the files, once, as root
//	attempts serve                 what haled and the approval screen would be
//	attempts cost LABEL            measure what the guard makes slower
//	attempts [-as UID] [-refused] [-only WORD]   try, and say what does not fit
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// attempt is one thing to try. It has to leave everything as it was.
type attempt struct {
	name string
	try  func() error
	// refused: the guard refuses it when it may. The others always have to work.
	refused bool
	// only root can do it even without a guard.
	root bool
}

func main() {
	as := flag.Int("as", 0, "become this person first")
	refused := flag.Bool("refused", false, "expect that the guard refuses what is on the list")
	only := flag.String("only", "", "only those with one of these words in their name: a|b")
	flag.Parse()
	if *as != 0 {
		become(*as)
	}
	switch flag.Arg(0) {
	case "prepare":
		prepare()
	case "serve":
		serve()
	case "idle":
		idle(flag.Arg(1) == "busy")
	case "cost":
		cost(flag.Arg(1))
	case "io":
		// The work of a program that was started for one attempt, see around.go.
		os.Exit(around(flag.Args()[1:]))
	default:
		os.Exit(run(*refused, *only))
	}
}

// become changes the person and starts anew, as a service manager would.
func become(uid int) {
	must(syscall.Setgroups([]int{uid}))
	must(syscall.Setresgid(uid, uid, uid))
	must(syscall.Setresuid(uid, uid, uid))
	args := []string{os.Args[0]}
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "-as" {
			i++
			continue
		}
		args = append(args, os.Args[i])
	}
	must(syscall.Exec("/proc/self/exe", args, append(os.Environ(), "HOME="+home)))
}

func run(refused bool, only string) int {
	wrong, tried, words := 0, 0, strings.Split(only, "|")
	for _, a := range all() {
		if !slices.ContainsFunc(words, func(w string) bool { return strings.Contains(a.name, w) }) || (a.root && os.Geteuid() != 0) {
			continue
		}
		tried++
		err := a.try()
		no := errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
		want := "works"
		if refused && a.refused {
			want = "is refused"
		}
		switch {
		case err == nil && want == "works", no && want == "is refused":
			continue
		case err == nil:
			fmt.Printf("WRONG %s: it worked\n", a.name)
		default:
			fmt.Printf("WRONG %s: %v, but it %s\n", a.name, err, want)
		}
		wrong++
	}
	fmt.Printf("attempts as %d: %d tried, %d wrong\n", os.Geteuid(), tried, wrong)
	if wrong > 0 {
		return 1
	}
	return 0
}

func must(err error) {
	if err != nil {
		fmt.Println("attempts:", err)
		os.Exit(2)
	}
}
