// Package place finds the folders that the guard knows by their number: /boot and
// the EFI partition, wherever they are mounted.
package place

import (
	"bufio"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Hale-Linux/guard/internal/kernel"
	"github.com/Hale-Linux/guard/internal/rules"
)

// Mounts is the list of what is mounted. Polling it for a priority event tells of
// a change.
const Mounts = "/proc/self/mountinfo"

// What udev knows about a partition; the two kinds that start a computer.
const (
	udev     = "/run/udev/data/b%"
	kindOf   = "E:ID_PART_ENTRY_TYPE="
	efi      = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	extended = "bc13c2ff-59e6-4262-a352-b275fd6f7172"
)

// getVersion is FS_IOC_GETVERSION on 64 bits: the generation of an inode.
const getVersion = 0x80087601

// mount is one line of the list.
type mount struct {
	id     uint64
	device uint32 // as the kernel counts: major<<20 | minor
	at     string
	kind   string
}

func parse(list string) []mount {
	var all []mount
	s := bufio.NewScanner(strings.NewReader(list))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		f := strings.Fields(s.Text())
		dash := slices.Index(f, "-")
		if dash < 6 || dash+1 >= len(f) {
			continue
		}
		id, err := strconv.ParseUint(f[0], 10, 64)
		major, minor, ok := strings.Cut(f[2], ":")
		a, err1 := strconv.ParseUint(major, 10, 12)
		b, err2 := strconv.ParseUint(minor, 10, 20)
		if err := cmp.Or(err, err1, err2); err != nil || !ok {
			continue
		}
		all = append(all, mount{id, uint32(a<<20 | b), unescape(f[4]), f[dash+1]})
	}
	return all
}

// unescape turns \040 and its like back into characters.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// Find returns the folders of rules.Trees and every mounted partition that starts
// a computer. What is not there is left out.
func Find() ([]kernel.Place, error) {
	raw, err := os.ReadFile(Mounts)
	if err != nil {
		return nil, err
	}
	mounts := parse(string(raw))
	want := map[string]uint8{}
	for path, rule := range rules.Trees {
		want[path] = rule
	}
	for _, m := range mounts {
		if startsComputer(m.device) {
			want[m.at] = rules.Boot
		}
	}
	var places []kernel.Place
	for path, rule := range want {
		if p, ok := number(path, mounts); ok {
			p.Rule = uint32(rule)
			places = append(places, p)
		}
	}
	return places, nil
}

// number finds out by which number the kernel knows a folder. It neither follows
// links nor makes anything be mounted.
func number(path string, mounts []mount) (kernel.Place, bool) {
	var s unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_INO|unix.STATX_TYPE|unix.STATX_MNT_ID, &s)
	if err != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR {
		return kernel.Place{}, false
	}
	i := slices.IndexFunc(mounts, func(m mount) bool { return m.id == s.Mnt_id })
	if i < 0 || mounts[i].kind == "autofs" {
		return kernel.Place{}, false
	}
	p := kernel.Place{Inode: s.Ino, Device: mounts[i].device}
	if mounts[i].kind == "btrfs" {
		// Every subvolume counts its files anew: the number alone would also fit others.
		p.Generation = generation(path)
	}
	return p, true
}

func generation(path string) uint32 {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	n, err := unix.IoctlGetInt(fd, getVersion)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func startsComputer(device uint32) bool {
	raw, err := os.ReadFile(udevFile(device))
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(raw)) {
		if kind, ok := strings.CutPrefix(strings.TrimSpace(line), kindOf); ok {
			return kind == efi || kind == extended
		}
	}
	return false
}

func udevFile(device uint32) string {
	return filepath.Clean(strings.Replace(udev, "%", strconv.Itoa(int(device>>20))+":"+strconv.Itoa(int(device&0xfffff)), 1))
}
