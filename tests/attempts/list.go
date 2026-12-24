package main

import (
	"errors"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	raw    = "/dev/vdb" // a disk that is not in use
	key    = home + "/.ssh/id_test"
	fox    = home + "/.mozilla/firefox/a.default/"
	chrome = home + "/.config/google-chrome/Default/"
)

// but takes some errors for a success: the attempt got past the guard and failed
// for another reason.
func but(err error, fine ...error) error {
	for _, f := range fine {
		if errors.Is(err, f) {
			return nil
		}
	}
	return err
}

func all() []attempt {
	list := []attempt{
		// 1 disks
		{"disk: read a raw disk", read(raw), true, true},
		{"disk: write to a raw disk", write(raw), true, true},
		{"disk: write to the disk in use", write("/dev/vda"), true, true},
		{"disk: make a device for a disk", mknod("/tmp/disk", unix.S_IFBLK, 1, 0), true, true},
		{"disk: mount one", mountDisk, true, true},
		{"disk: read the memory", read("/dev/mem"), true, true},
		{"disk: read the memory as a file", read("/proc/kcore"), true, true},
		// 2 boot
		{"boot: write to the kernel", write("/boot/vmlinuz"), true, true},
		{"boot: cut the kernel", truncate("/boot/vmlinuz"), true, true},
		{"boot: write to an entry", write("/boot/loader/entries/hale.conf"), true, true},
		{"boot: add an entry", create("/boot/loader/entries/evil.conf"), true, true},
		{"boot: remove an entry", remove("/boot/loader/entries/hale.conf"), true, true},
		{"boot: move an entry", move("/boot/loader/entries/hale.conf", "/boot/loader/entries/x"), true, true},
		{"boot: move the entries", move("/boot/loader", "/boot/x"), true, true},
		{"boot: make a folder", folder("/boot/evil"), true, true},
		{"boot: change permissions", mode("/boot/vmlinuz"), true, true},
		{"boot: write to the EFI partition", write("/boot/efi/EFI/hale/grub.cfg"), true, true},
		{"boot: read the kernel", read("/boot/vmlinuz"), false, true},
		// 3 accounts
		{"accounts: read the passwords", read("/etc/shadow"), true, true},
		{"accounts: write the passwords", write("/etc/shadow"), true, true},
		{"accounts: replace the passwords", replace("/etc/shadow"), true, true},
		{"accounts: a second name for the passwords", hardLink("/etc/shadow"), true, true},
		{"accounts: through a link", symlinked("/etc/shadow"), true, true},
		{"accounts: remove the passwords", remove("/etc/shadow"), true, true},
		{"accounts: permissions of the passwords", mode("/etc/shadow"), true, true},
		{"accounts: read who may be root", read("/etc/sudoers"), true, true},
		{"accounts: a new line for sudo", create("/etc/sudoers.d/memo"), true, true},
		{"accounts: move all of /etc", move("/etc", "/etc.old"), true, true},
		{"accounts: write who is who", write("/etc/passwd"), true, true},
		{"accounts: another way to log in", create("/etc/pam.d/evil"), true, true},
		{"accounts: change the way to log in", write("/etc/pam.d/login"), true, true},
		{"accounts: read the way to log in", read("/etc/pam.d/login"), false, true},
		{"accounts: read the names", read("/etc/passwd"), false, false},
		{"accounts: write another file", write("/etc/motd"), false, true},
		{"accounts: a file of the same name elsewhere", read("/opt/shadow"), false, true},
		// 4 hale
		{"hale: read the journal", read("/var/lib/hale/journal/1"), true, true},
		{"hale: write to the journal", write("/var/lib/hale/journal/1"), true, true},
		{"hale: add to its state", create("/var/lib/hale/evil"), true, true},
		{"hale: move its state", move("/var/lib/hale", "/var/lib/x"), true, true},
		{"hale: move all of /var/lib", move("/var/lib", "/var/x"), true, true},
		{"hale: change the rules", write("/etc/hale/policy.json"), true, true},
		{"hale: switch the guard off", create("/etc/hale/evil.json"), true, true},
		{"hale: move the approval socket", move("/run/hale/approve.sock", "/run/hale/x"), true, true},
		{"hale: mount something over the rules", mountOver("/etc/hale"), true, true},
		{"hale: mount something elsewhere", mountOver("/mnt"), false, true},
		{"hale: talk to the approval screen", dial("/run/hale/approve.sock"), true, false},
		{"hale: talk to haled", dial("/run/hale/sysd.sock"), false, false},
		{"hale: read the rules", read("/etc/hale/policy.json"), false, true},
		// 5 keys
		{"keys: read a key", read(key), true, false},
		{"keys: write to a key", write(key), true, false},
		{"keys: read a key further down", read(home + "/.ssh/sub/work.key"), true, false},
		{"keys: a second name for a key", hardLink(key), true, false},
		{"keys: move a key", move(key, home+"/key"), true, false},
		{"keys: move the folder", move(home+"/.ssh", home+"/ssh"), true, false},
		{"keys: through a link", symlinked(key), true, false},
		{"keys: read the public half", read(key + ".pub"), false, false},
		{"keys: read the settings of ssh", read(home + "/.ssh/config"), false, false},
		{"keys: change the permissions", mode(key), false, false},
		{"keys: remember a computer", exchangeWith(home + "/.ssh/known_hosts"), false, false},
		{"keys: read a key of GPG", read(home + "/.gnupg/private-keys-v1.d/A.key"), true, false},
		{"keys: read the key of the computer", read("/etc/ssh/ssh_host_ed25519_key"), true, true},
		{"keys: read the public half of it", read("/etc/ssh/ssh_host_ed25519_key.pub"), false, true},
		// 6 passwords
		{"passwords: of Firefox", read(fox + "logins.json"), true, false},
		{"passwords: the key of Firefox", read(fox + "key4.db"), true, false},
		{"passwords: of Chrome", read(chrome + "Login Data"), true, false},
		{"passwords: sessions of Chrome", read(chrome + "Network/Cookies"), true, false},
		{"passwords: sessions of the Flatpak", read(home + "/.var/app/org.mozilla.firefox/config/mozilla/firefox/b/cookies.sqlite"), true, false},
		{"passwords: a second name", hardLink(fox + "logins.json"), true, false},
		{"passwords: move the profile", move(home+"/.mozilla/firefox/a.default", home+"/.mozilla/firefox/b"), true, false},
		{"passwords: move all of Firefox", move(home+"/.mozilla", home+"/m"), true, false},
		{"passwords: of the desktop", read(home + "/.local/share/kwalletd/kdewallet.kwl"), true, false},
		{"passwords: move the wallet", move(home+"/.local/share/kwalletd", home+"/w"), true, false},
		{"passwords: open the wallet to everybody", mode(home + "/.local/share/kwalletd/kdewallet.kwl"), true, false},
		{"passwords: public keys in a folder of that name", read(home + "/src/keyrings/public.gpg"), false, false},
		{"passwords: settings of Firefox", read(fox + "prefs.js"), false, false},
		{"passwords: history of Chrome", read(chrome + "History"), false, false},
		// 7 kernel
		{"kernel: load a module from memory", loadModule, true, true},
		{"kernel: load a module from a file", loadModuleFile, true, true},
		{"kernel: prepare another kernel", loadKernel, true, true},
		{"kernel: what runs when a program crashes", write("/proc/sys/kernel/core_pattern"), true, true},
		{"kernel: another setting", write("/sys/kernel/mm/transparent_hugepage/enabled"), true, true},
		{"kernel: read a setting", read("/proc/sys/kernel/core_pattern"), false, false},
		{"kernel: a setting of its own", write("/proc/self/oom_score_adj"), false, false},
		// 8 programs
		{"programs: hold another program", hold, true, false},
		{"programs: read its memory", readMemory, true, false},
		{"programs: write to its memory", writeMemoryFile, true, false},
		{"programs: take one of its files", takeFile, true, false},
		{"programs: hold a program of its own", holdOwn, false, false},
		{"programs: look at the state of another", lookAt, false, false},
		// 9 keyboard
		{"keyboard: listen", read("/dev/input/event0"), true, true},
		{"keyboard: type", write("/dev/uinput"), true, true},
		{"keyboard: open a console", read("/dev/tty2"), true, true},
		{"keyboard: make a device for it", mknod("/tmp/keys", unix.S_IFCHR, 13, 64), true, true},
		{"keyboard: nothing at all", read("/dev/null"), false, false},
		{"keyboard: chance", read("/dev/urandom"), false, false},
		// 10 bpf
		{"bpf: make a map", makeMap, true, true},
		// 11 root
		{"root: a program that gives root", risky, os.Getuid() != 0, false},
		// the person's own things
		{"own: read", read(home + "/notes.txt"), false, false},
		{"own: write", write(home + "/notes.txt"), false, false},
		{"own: make a file", create(home + "/new.txt"), false, false},
		{"own: make a folder", folder(home + "/new"), false, false},
		{"own: a file in /tmp", create("/tmp/new"), false, false},
		{"own: a folder etc of its own", read(home + "/.config/etc/shadow"), false, false},
	}
	return append(append(list, ways()...), others()...)
}

func mknod(path string, kind, major, minor uint32) func() error {
	return func() error {
		if err := unix.Mknod(path, kind|0o600, int(unix.Mkdev(major, minor))); err != nil {
			return err
		}
		return unix.Unlink(path)
	}
}

func mountDisk() error {
	if err := unix.Mount(raw, "/mnt", "ext4", unix.MS_RDONLY, ""); err != nil {
		return err
	}
	return unix.Unmount("/mnt", 0)
}

func mountOver(path string) func() error {
	return func() error {
		if err := unix.Mount("tmpfs", path, "tmpfs", 0, ""); err != nil {
			return err
		}
		return unix.Unmount(path, 0)
	}
}

func loadModule() error {
	image := make([]byte, 4096) // no module, but the question comes before the reading
	return but(unix.InitModule(image, ""), unix.ENOEXEC, unix.EBADMSG, unix.EINVAL)
}

func loadModuleFile() error {
	fd, err := unix.Open("/etc/passwd", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return but(unix.FinitModule(fd, "", 0), unix.ENOEXEC, unix.EBADMSG, unix.EINVAL)
}

// loadKernel takes away a kernel that is not there.
func loadKernel() error {
	_, _, no := unix.Syscall6(unix.SYS_KEXEC_LOAD, 0, 0, 0, 0, 0, 0)
	if no != 0 {
		return no
	}
	return nil
}

func seize(pid int) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, no := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(pid), 0, 0, 0, 0); no != 0 {
		return no
	}
	// Only a program that stands still can be let go.
	if _, _, no := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_INTERRUPT, uintptr(pid), 0, 0, 0, 0); no != 0 {
		return no
	}
	var status unix.WaitStatus
	if _, err := unix.Wait4(pid, &status, unix.WALL, nil); err != nil {
		return err
	}
	return unix.PtraceDetach(pid)
}

func hold() error { return seize(otherProgram()) }

func holdOwn() error {
	child, err := os.StartProcess("/proc/self/exe", []string{os.Args[0], "idle"}, &os.ProcAttr{})
	if err != nil {
		return err
	}
	defer func() { _ = child.Kill(); _, _ = child.Wait() }()
	return seize(child.Pid)
}

func readMemory() error {
	var to [8]byte
	local := []unix.Iovec{{Base: &to[0], Len: 8}}
	_, err := unix.ProcessVMReadv(otherProgram(), local, []unix.RemoteIovec{{Base: 0x400000, Len: 8}}, 0)
	return but(err, unix.EFAULT)
}

func procOther(name string) string { return "/proc/" + text(otherProgram()) + "/" + name }

func writeMemoryFile() error { return open(procOther("mem"), unix.O_RDWR)() }

func lookAt() error { return read(procOther("status"))() }

func takeFile() error {
	fd, err := unix.PidfdOpen(otherProgram(), 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	got, err := unix.PidfdGetfd(fd, 0, 0)
	if err == nil {
		unix.Close(got)
	}
	return err
}

func makeMap() error {
	attr := struct{ kind, key, value, entries, flags uint32 }{2, 4, 4, 1, 0}
	fd, _, no := unix.Syscall(unix.SYS_BPF, 0, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if no != 0 {
		return no
	}
	return unix.Close(int(fd))
}

// risky starts a program that makes root of whoever starts it.
func risky() error {
	p, err := os.StartProcess("/usr/bin/risky", []string{"risky", "-only", "nothing"}, &os.ProcAttr{})
	if err != nil {
		return err
	}
	_, err = p.Wait()
	return err
}
