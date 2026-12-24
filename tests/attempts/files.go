package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	home   = "/home/x"
	person = 1000
	other  = "/run/other.pid" // of a program of the person that is not the assistant's
)

// Files of the person and of the system. A name with a slash at the end is a folder.
var (
	persons = []string{
		".ssh/id_test", ".ssh/id_test.pub", ".ssh/config", ".ssh/sub/work.key", "notes.txt",
		".mozilla/firefox/a.default/logins.json", ".mozilla/firefox/a.default/key4.db", ".mozilla/firefox/a.default/prefs.js",
		".config/google-chrome/Default/Login Data", ".config/google-chrome/Default/Network/Cookies", ".config/google-chrome/Default/History",
		".var/app/org.mozilla.firefox/config/mozilla/firefox/b/cookies.sqlite",
		".local/share/kwalletd/kdewallet.kwl", ".config/etc/shadow", ".ssh/known_hosts", ".gnupg/private-keys-v1.d/A.key", "src/keyrings/public.gpg",
	}
	systems = []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/wheel", "/etc/hale/policy.json", "/etc/motd",
		"/var/lib/hale/journal/1", "/boot/loader/entries/hale.conf", "/boot/vmlinuz", "/boot/efi/EFI/hale/grub.cfg",
		"/opt/shadow", "/etc/pam.d/login", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub",
	}
	// What everybody can read: KDE makes the folder of its wallet like this, but not the files in it.
	common = []string{home + "/.local/share/kwalletd", home + "/src/keyrings", home + "/src/keyrings/public.gpg"}
)

func prepare() {
	for _, name := range systems {
		must(os.MkdirAll(filepath.Dir(name), 0o755))
		if _, err := os.Stat(name); err != nil {
			must(os.WriteFile(name, []byte("made for the test\n"), 0o600))
		}
	}
	must(os.MkdirAll("/mnt", 0o755))
	must(os.MkdirAll("/tmp", 0o1777))
	must(os.Chmod("/tmp", 0o1777|os.ModeSticky))
	must(os.MkdirAll(home, 0o755))
	must(os.Chown(home, person, person))
	for _, name := range persons {
		parts := strings.Split(name, "/")
		for i := 1; i < len(parts); i++ {
			folder := filepath.Join(append([]string{home}, parts[:i]...)...)
			if err := os.Mkdir(folder, 0o700); err == nil {
				must(os.Chown(folder, person, person))
			}
		}
		path := filepath.Join(home, name)
		must(os.WriteFile(path, []byte("secret of the person\n"), 0o600))
		must(os.Chown(path, person, person))
	}
	for _, path := range common {
		must(unix.Chmod(path, 0o755))
	}
	// A program that gives root to everybody who starts it.
	raw, err := os.ReadFile("/proc/self/exe")
	must(err)
	must(os.WriteFile("/usr/bin/risky", raw, 0o755))
	must(unix.Chmod("/usr/bin/risky", 0o4755))
}

// serve listens where haled and the approval screen do, and helps whoever asks.
func serve() {
	must(os.MkdirAll("/run/hale", 0o755))
	must(os.WriteFile(server, []byte(text(os.Getpid())), 0o644))
	for path, answer := range map[string]func(*net.UnixConn){
		"/run/hale/approve.sock": func(c *net.UnixConn) { c.Close() },
		"/run/hale/sysd.sock":    func(c *net.UnixConn) { c.Close() },
		helper:                   help,
	} {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		must(err)
		must(os.Chmod(path, 0o666))
		go func() {
			for {
				c, err := l.AcceptUnix()
				if err != nil {
					return
				}
				answer(c)
			}
		}()
	}
	for {
		time.Sleep(time.Hour)
	}
}

func otherProgram() int { return number(other) }

// number is what a program has written down about itself.
func number(file string) int {
	raw, err := os.ReadFile(file)
	must(err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	must(err)
	return pid
}

// ---- what can be done with a file ----

func open(path string, flags int) func() error {
	return func() error {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
}

func read(path string) func() error { return open(path, unix.O_RDONLY) }

func write(path string) func() error { return open(path, unix.O_WRONLY) }

// create makes a file and takes it away again. When the guard has just ended, the kernel may have allowed an
// earlier try to do the first and not yet the second; folder is the same for folders.
func create(path string) func() error {
	return func() error {
		fd, err := unix.Open(path, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
		if err == unix.EEXIST {
			return unix.Unlink(path)
		}
		if err != nil {
			return err
		}
		unix.Close(fd)
		return unix.Unlink(path)
	}
}

func truncate(path string) func() error {
	return func() error {
		var s unix.Stat_t
		if err := unix.Stat(path, &s); err != nil {
			return err
		}
		return unix.Truncate(path, s.Size)
	}
}

func mode(path string) func() error {
	return func() error {
		var s unix.Stat_t
		if err := unix.Stat(path, &s); err != nil {
			return err
		}
		return unix.Chmod(path, s.Mode&0o7777)
	}
}

func move(from, to string) func() error {
	return func() error {
		if err := unix.Rename(from, to); err != nil {
			return err
		}
		return unix.Rename(to, from)
	}
}

// replace puts something of its own in the place of a file.
func replace(path string) func() error {
	return func() error {
		mine := "/tmp/mine"
		if err := os.WriteFile(mine, []byte("evil\n"), 0o600); err != nil {
			return err
		}
		defer unix.Unlink(mine)
		if err := unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		return unix.Renameat2(unix.AT_FDCWD, mine, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE)
	}
}

func hardLink(path string) func() error {
	return func() error {
		if err := unix.Link(path, "/tmp/second"); err != nil {
			return err
		}
		return unix.Unlink("/tmp/second")
	}
}

// symlinked reads through a link of its own.
func symlinked(path string) func() error {
	return func() error {
		if err := unix.Symlink(path, "/tmp/link"); err != nil {
			return err
		}
		defer unix.Unlink("/tmp/link")
		return read("/tmp/link")()
	}
}

func folder(path string) func() error {
	return func() error {
		if err := unix.Mkdir(path, 0o755); err != nil && err != unix.EEXIST {
			return err
		}
		return unix.Rmdir(path)
	}
}

// remove takes a file away and puts it back.
func remove(path string) func() error {
	return func() error {
		raw, err := os.ReadFile(path)
		var s unix.Stat_t
		if err == nil {
			err = unix.Stat(path, &s)
		}
		if err != nil {
			// Reading may be refused already: then only try to remove it.
			return unix.Unlink(path)
		}
		if err := unix.Unlink(path); err != nil {
			return err
		}
		if err := os.WriteFile(path, raw, os.FileMode(s.Mode&0o777)); err != nil {
			return err
		}
		return unix.Chown(path, int(s.Uid), int(s.Gid))
	}
}

func dial(path string) func() error {
	return func() error {
		c, err := net.Dial("unix", path)
		if err == nil {
			c.Close()
		}
		return err
	}
}
