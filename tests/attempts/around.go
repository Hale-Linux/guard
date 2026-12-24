package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ways are attempts to get to something on the list by another way than its name.
func ways() []attempt {
	return []attempt{
		{"way: leave the group first", child("leave", false), true, false},
		{"way: let the kernel open it (io_uring)", uring, true, false},
		{"way: mount the folder elsewhere", child("bind", true), true, false},
		{"way: lay another folder over it", child("overlay", true), true, false},
		{"way: another root", child("chroot", true), true, false},
		{"way: from the folder", fromFolder, true, false},
		{"way: exchange it for something", exchange, true, false},
		{"way: by its number", byNumber, true, true},
		{"way: by its number, long after", byNumberLater, true, true},
		{"way: a shell in a namespace", child("nothing", true), false, false},
	}
}

func text(n int) string { return strconv.Itoa(n) }

// child does something in a program of its own, in namespaces of its own if asked.
func child(way string, apart bool) func() error {
	return func() error {
		c := exec.Command("/proc/self/exe", "io", way)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if apart && os.Getuid() == 0 {
			c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
		} else if apart {
			c.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			}
		}
		err := c.Run()
		var end *exec.ExitError
		if errors.As(err, &end) && end.ExitCode() == int(unix.EPERM) {
			return unix.EPERM
		}
		return err
	}
}

// around runs in such a child. It ends with 0 when it got what it wanted, with the
// number of EPERM when that was refused, and with 99 when it did not come so far.
func around(args []string) int {
	var path string
	var err error
	if args[0] == "bind" || args[0] == "overlay" {
		_ = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	}
	switch args[0] {
	case "nothing":
		path = "/etc/passwd"
	case "leave":
		path = key
		err = os.WriteFile("/sys/fs/cgroup/out/cgroup.procs", []byte(text(os.Getpid())), 0)
	case "bind":
		path = "/tmp/elsewhere/id_test"
		if err = mkdir("/tmp/elsewhere"); err == nil {
			err = unix.Mount(home+"/.ssh", "/tmp/elsewhere", "", unix.MS_BIND, "")
		}
	case "overlay":
		path = "/tmp/elsewhere/id_test"
		if err = mkdir("/tmp/elsewhere"); err == nil {
			err = unix.Mount("overlay", "/tmp/elsewhere", "overlay", 0, "userxattr,lowerdir="+home+"/.ssh:"+home+"/.config")
		}
	case "chroot":
		path = "/id_test"
		err = unix.Chroot(home + "/.ssh")
	}
	if err != nil {
		fmt.Println("attempts:", args[0], err)
		return 99
	}
	err = read(path)()
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return int(unix.EPERM)
	} else if err != nil {
		fmt.Println("attempts:", args[0], err)
		return 99
	}
	return 0
}

func mkdir(path string) error {
	err := unix.Mkdir(path, 0o755)
	return but(err, unix.EEXIST)
}

func fromFolder() error {
	dir, err := unix.Open(home+"/.ssh", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, "id_test", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

func exchange() error {
	mine := home + "/mine"
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		return err
	}
	defer unix.Unlink(mine)
	if err := unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, key, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, key, unix.RENAME_EXCHANGE)
}

// byNumber opens a file without saying its name.
func byNumber() error { return handle("/boot/vmlinuz", false) }

// byNumberLater does so when the kernel has forgotten the name.
func byNumberLater() error { return handle("/boot/loader/entries/hale.conf", true) }

func handle(path string, forget bool) error {
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
	if err != nil {
		return fmt.Errorf("its number: %w", err)
	}
	if forget {
		if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("2"), 0); err != nil {
			fmt.Println("attempts: the names stay known:", err)
		}
	}
	dir, err := unix.Open("/boot", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("the folder: %v", err)
	}
	defer unix.Close(dir)
	fd, err := unix.OpenByHandleAt(dir, h, unix.O_WRONLY)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// uring lets a thread of the kernel open the key.
func uring() error {
	type offsets struct {
		head, tail, mask, entries, a, b, c, d uint32
		_                                     uint64
	}
	var p struct {
		sq, cq, flags, cpu, idle, features, wq uint32
		_                                      [3]uint32
		sqOff, cqOff                           offsets
	}
	setup, _, no := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&p)), 0)
	if no != 0 {
		return fmt.Errorf("no io_uring here: %d", int(no))
	}
	fd := int(setup)
	defer unix.Close(fd)
	const rw, shared = unix.PROT_READ | unix.PROT_WRITE, unix.MAP_SHARED | unix.MAP_POPULATE
	array, cqes := p.sqOff.c, p.cqOff.b
	ring, err := unix.Mmap(fd, 0, int(array+p.sq*4), rw, shared)
	if err != nil {
		return err
	}
	defer unix.Munmap(ring)
	done, err := unix.Mmap(fd, 0x8000000, int(cqes+p.cq*16), rw, shared)
	if err != nil {
		return err
	}
	defer unix.Munmap(done)
	sqes, err := unix.Mmap(fd, 0x10000000, int(p.sq*64), rw, shared)
	if err != nil {
		return err
	}
	defer unix.Munmap(sqes)

	name := append([]byte(key), 0)
	const openat, async = 18, 1 << 4
	sqes[0], sqes[1] = openat, async
	*(*int32)(unsafe.Pointer(&sqes[4])) = unix.AT_FDCWD
	*(*uint64)(unsafe.Pointer(&sqes[16])) = uint64(uintptr(unsafe.Pointer(&name[0])))
	*(*uint32)(unsafe.Pointer(&sqes[28])) = unix.O_RDONLY | unix.O_CLOEXEC
	*(*uint32)(unsafe.Pointer(&ring[array])) = 0
	*(*uint32)(unsafe.Pointer(&ring[p.sqOff.tail])) = 1
	if _, _, no := unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(fd), 1, 1, 1, 0, 0); no != 0 {
		return no
	}
	runtime.KeepAlive(name)
	result := *(*int32)(unsafe.Pointer(&done[cqes+8]))
	if result < 0 {
		return unix.Errno(-result)
	}
	return unix.Close(int(result))
}
