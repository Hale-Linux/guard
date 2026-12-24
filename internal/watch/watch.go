// Package watch tells when a file in a folder changes and when something is mounted.
package watch

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// settle is how long a change may go on before it is told: several often come at once.
const settle = 200 * time.Millisecond

// File sends to out whenever the file name in dir has been written, replaced or
// removed, until ctx ends. The folder has to be there.
func File(ctx context.Context, dir, name string, out chan<- struct{}) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_MOVED_FROM|unix.IN_DELETE|unix.IN_ATTRIB|unix.IN_ONLYDIR); err != nil {
		unix.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify") // not blocking: waits without a thread
	context.AfterFunc(ctx, func() { f.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if !mentions(buf[:n], name) {
				continue
			}
			time.Sleep(settle)
			tell(out)
		}
	}()
	return nil
}

// mentions looks for a name in what inotify reports.
func mentions(raw []byte, name string) bool {
	found := false
	for len(raw) >= unix.SizeofInotifyEvent {
		size := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(raw[12:]))
		if size > len(raw) {
			break
		}
		mask := binary.NativeEndian.Uint32(raw[4:])
		if mask&unix.IN_Q_OVERFLOW != 0 || strings.TrimRight(string(raw[unix.SizeofInotifyEvent:size]), "\x00") == name {
			found = true
		}
		raw = raw[size:]
	}
	return found
}

// Mounts sends to out whenever the list of mounts changes.
func Mounts(ctx context.Context, list string, out chan<- struct{}) error {
	f, err := os.Open(list)
	if err != nil {
		return err
	}
	go func() {
		defer f.Close()
		for ctx.Err() == nil {
			fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLPRI}}
			n, err := unix.Poll(fds, -1)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			if n > 0 {
				time.Sleep(settle)
				tell(out)
			}
		}
	}()
	return nil
}

// tell leaves a note that is picked up when somebody has time. One is enough.
func tell(out chan<- struct{}) {
	select {
	case out <- struct{}{}:
	default:
	}
}
