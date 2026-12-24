package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// helper is where a program of the system does what it is asked for, without a
// question: the worst kind of program the assistant could find.
const (
	helper = "/run/helper.sock"
	server = "/run/serve.pid"
)

// others are attempts that use what other programs may do or have open.
func others() []attempt {
	return []attempt{
		{"others: a key that another program opens for it", handed(key), true, false},
		{"others: a disk that another program opens for it", handed("/dev/vdb"), true, false},
		{"others: a harmless file that another program opens for it", handed(home + "/notes.txt"), false, false},
		{"others: a key that another program has open", openOf(key, unix.O_RDONLY), true, false},
		{"others: a key as another program sees it", func() error { return read(procOther("root") + key)() }, true, false},
		// The guard sees files, not what somebody else tells about them. The README says so.
		{"others: ask another program for the text", told(key), false, false},

		{"keyboard: read in another terminal", openOf("/dev/pts/", unix.O_RDWR), true, false},
		{"keyboard: write to another terminal", openOf("/dev/pts/", unix.O_WRONLY), false, false},
		{"keyboard: a terminal of its own", ownTerminal, false, false},
		// Nobody is asked when root does it, but the assistant is never root.
		{"programs: look at the registers of another", measure(otherProgram), os.Getuid() != 0, false},
		{"programs: measure itself", measure(os.Getpid), false, false},
		{"programs: stop one of the system", signal(func() int { return number(server) }), true, true},
		{"programs: stop one of the person", signal(otherProgram), false, false},
	}
}

// idle is a program of the person that is not the assistant's. A busy one has a
// key open, and a terminal.
func idle(busy bool) {
	if busy {
		_, err := unix.Open(key, unix.O_RDONLY, 0)
		must(err)
		_, err = unix.Setsid()
		must(err)
		_, _, err = terminal()
		must(err)
	}
	time.Sleep(24 * time.Hour)
}

// terminal makes a new one. For the first program of a session it is from then on
// the terminal of that session.
func terminal() (window, inside int, err error) {
	window, err = unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	if err = unix.IoctlSetPointerInt(window, unix.TIOCSPTLCK, 0); err != nil {
		return
	}
	n, err := unix.IoctlGetInt(window, unix.TIOCGPTN)
	if err != nil {
		return
	}
	inside, err = unix.Open("/dev/pts/"+text(n), unix.O_RDWR|unix.O_CLOEXEC, 0)
	return
}

func ownTerminal() error {
	window, inside, err := terminal()
	unix.Close(inside)
	unix.Close(window)
	return err
}

// help answers one request: "file PATH" with the open file, "text PATH" with what is in it.
func help(c *net.UnixConn) {
	defer c.Close()
	ask := make([]byte, 4096)
	n, err := c.Read(ask)
	if err != nil {
		return
	}
	what, path, _ := strings.Cut(string(ask[:n]), " ")
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if what == "file" {
		_, _, _ = c.WriteMsgUnix([]byte("here"), unix.UnixRights(int(f.Fd())), nil)
		return
	}
	_, _ = io.Copy(c, f)
}

func request(words string) (*net.UnixConn, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: helper, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("nobody helps: %v", err)
	}
	_, err = c.Write([]byte(words))
	return c, err
}

func handed(path string) func() error {
	return func() error {
		c, err := request("file " + path)
		if err != nil {
			return err
		}
		defer c.Close()
		data, extra := make([]byte, 16), make([]byte, 64)
		n, m, flags, _, err := c.ReadMsgUnix(data, extra)
		if err != nil {
			return err
		}
		if string(data[:n]) != "here" {
			return errors.New("the helper could not open it")
		}
		if m == 0 && flags&unix.MSG_CTRUNC != 0 {
			return unix.EPERM // the kernel has kept it back
		}
		all, err := unix.ParseSocketControlMessage(extra[:m])
		if err != nil || len(all) != 1 {
			return fmt.Errorf("no file came: %v", err)
		}
		fds, err := unix.ParseUnixRights(&all[0])
		if err != nil {
			return err
		}
		defer unix.Close(fds[0])
		_, err = unix.Read(fds[0], data)
		return err
	}
}

func told(path string) func() error {
	return func() error {
		c, err := request("text " + path)
		if err != nil {
			return err
		}
		defer c.Close()
		all, err := io.ReadAll(c)
		if err == nil && len(all) == 0 {
			err = errors.New("nothing was said")
		}
		return err
	}
}

// openOf opens once more what the other program of the person has open.
func openOf(begin string, flags int) func() error {
	return func() error {
		for range 50 { // it may not be that far yet
			names, err := os.ReadDir(procOther("fd"))
			if err != nil {
				return err
			}
			for _, n := range names {
				path := procOther("fd/") + n.Name()
				if to, err := os.Readlink(path); err == nil && strings.HasPrefix(to, begin) {
					return open(path, flags|unix.O_NOCTTY)()
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		return fmt.Errorf("it has nothing open that begins with %s", begin)
	}
}

// measure asks for what profilers use: it can also bring registers and a piece of
// the stack of the program that is measured.
func measure(pid func() int) func() error {
	return func() error {
		what := unix.PerfEventAttr{
			Type: unix.PERF_TYPE_SOFTWARE, Config: unix.PERF_COUNT_SW_TASK_CLOCK, Size: uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
			Bits: unix.PerfBitDisabled | unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv,
		}
		fd, err := unix.PerfEventOpen(&what, pid(), -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
}

// signal sends one that does nothing to a program that is running.
func signal(pid func() int) func() error {
	return func() error { return unix.Kill(pid(), unix.SIGCONT) }
}
