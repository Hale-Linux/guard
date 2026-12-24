package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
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
		{"way: move the folder above it", fromElsewhere, true, false},
		{"way: from a program that is in memory only", child("memory", false), true, false},
		{"way: a descriptor that cannot read, opened anew", reopen, true, false},
		{"way: another name below an overlay", child("rename below", true), true, false},
		{"way: a second name below an overlay", child("link below", true), true, false},
		{"way: remove it below an overlay", child("remove below", true), true, false},
		{"way: by its number in a namespace", child("number", true), true, false},
		{"way: a shell in a namespace", child("nothing", true), false, false},
		// As the whole system of Hale is: root has laid one file system over another.
		{"way: a file that lies below an overlay", read("/stacked/guard.json"), false, false},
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
	way, below := strings.CutSuffix(args[0], " below")
	if below || way == "bind" || way == "overlay" {
		_ = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	}
	if below {
		return under(way)
	}
	switch way {
	case "read":
		path = key
	case "memory":
		err = fromMemory()
	case "number":
		err = byNumberThere()
		if err == nil {
			return 0
		} else if errors.Is(err, unix.EPERM) {
			return int(unix.EPERM)
		}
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

// under has an overlay over the profile of a browser. In there the names above the
// profile are missing, and what is changed is changed in the profile itself.
func under(way string) int {
	const top, secret, mine = "/tmp/elsewhere", "/tmp/elsewhere/Login Data", "/tmp/elsewhere/mine"
	work, err := os.MkdirTemp(home+"/.config", "work")
	if err = errors.Join(err, mkdir(top)); err == nil {
		err = unix.Mount("overlay", top, "overlay", 0, "userxattr,lowerdir="+home+"/.config/etc,upperdir="+home+"/.config/google-chrome/Default,workdir="+work)
	}
	if err != nil {
		fmt.Println("attempts:", way, err)
		return 99
	}
	defer func() {
		_ = unix.Unmount(top, 0)
		_ = errors.Join(unix.Rmdir(work+"/work"), unix.Rmdir(work))
	}()
	switch way {
	case "rename":
		if err = unix.Rename(secret, mine); err == nil {
			err = errors.Join(read(mine)(), unix.Rename(mine, secret))
		}
	case "link":
		if err = unix.Link(secret, mine); err == nil {
			err = errors.Join(read(mine)(), unix.Unlink(mine))
		}
	case "remove":
		err = remove(secret)()
	}
	if errors.Is(err, unix.EPERM) {
		return int(unix.EPERM)
	} else if err != nil {
		fmt.Println("attempts:", way, err)
		return 99
	}
	return 0
}

// fromMemory goes on as a program that no file system has.
func fromMemory() error {
	raw, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	fd, err := unix.MemfdCreate("nothing", unix.MFD_CLOEXEC)
	if err != nil {
		return err
	}
	if _, err = unix.Write(fd, raw); err != nil {
		return err
	}
	args, _ := syscall.SlicePtrFromStrings([]string{"attempts", "io", "read"})
	env, _ := syscall.SlicePtrFromStrings(os.Environ())
	_, _, no := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(new(byte))), uintptr(unsafe.Pointer(&args[0])),
		uintptr(unsafe.Pointer(&env[0])), unix.AT_EMPTY_PATH, 0)
	return no
}

// byNumberThere opens the folder of the key by its number: folders are what the kernel
// gives to somebody who is root only in a namespace of his own.
func byNumberThere() error {
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, home+"/.ssh", 0)
	if err != nil {
		return fmt.Errorf("its number: %v", err)
	}
	dir, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("the folder: %v", err)
	}
	defer unix.Close(dir)
	keys, err := unix.OpenByHandleAt(dir, h, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("the folder by its number: %v", err)
	}
	defer unix.Close(keys)
	fd, err := unix.Openat(keys, "id_test", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// reopen asks for a descriptor that is good for nothing, and through /proc for a better one.
func reopen() error {
	fd, err := unix.Open(key, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return read("/proc/self/fd/" + text(fd))()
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

// fromElsewhere moves a folder far above, which is allowed, and looks for the wallet there.
func fromElsewhere() error {
	if err := unix.Rename(home+"/.local", home+"/moved"); err != nil {
		return fmt.Errorf("the folder above: %v", err)
	}
	err := read(home + "/moved/share/kwalletd/kdewallet.kwl")()
	return errors.Join(err, unix.Rename(home+"/moved", home+"/.local"))
}

func exchange() error { return exchangeWith(key)() }

func exchangeWith(path string) func() error {
	return func() error { return swap(path) }
}

func swap(path string) error {
	mine := home + "/mine"
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		return err
	}
	defer unix.Unlink(mine)
	if err := unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE)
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
		time.Sleep(2 * time.Second) // the test machine makes the kernel forget names all the time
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
