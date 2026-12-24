package place

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

const list = `22 1 0:20 / / rw,relatime shared:1 - composefs composefs ro,lowerdir+=/run/ostree
31 22 252:2 / /boot rw,relatime shared:12 - ext4 /dev/vda2 rw
33 31 252:1 / /boot/efi rw,relatime shared:13 - vfat /dev/vda1 rw,fmask=0077
40 22 0:35 /root /var/home/a\040b rw shared:15 - btrfs /dev/vda3 rw
41 22 259:1048575 / /x\134y rw - xfs /dev/nvme0n1p1 rw
broken
42 22 0:x / /z rw - tmpfs tmpfs rw
43 22 0:36 / /efi rw,relatime shared:16 - autofs systemd-1 rw
44 22 0:37 / /q rw,relatime -
`

func TestParse(t *testing.T) {
	got := parse(list)
	want := []mount{
		{22, 20, "/", "composefs"},
		{31, 252<<20 | 2, "/boot", "ext4"},
		{33, 252<<20 | 1, "/boot/efi", "vfat"},
		{40, 35, "/var/home/a b", "btrfs"},
		{41, 259<<20 | 1048575, `/x\y`, "xfs"},
		{43, 36, "/efi", "autofs"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d mounts: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %+v, want %+v", got[i], want[i])
		}
	}
	if udevFile(want[4].device) != "/run/udev/data/b259:1048575" {
		t.Error(udevFile(want[4].device))
	}
}

func TestNumber(t *testing.T) {
	raw, err := os.ReadFile(Mounts)
	if err != nil {
		t.Skip(err)
	}
	mounts := parse(string(raw))
	dir := t.TempDir()
	p, ok := number(dir, mounts)
	var s unix.Stat_t
	if err := unix.Stat(dir, &s); err != nil {
		t.Fatal(err)
	}
	if !ok || p.Inode != s.Ino {
		t.Errorf("%+v, %v for the inode %d", p, ok, s.Ino)
	}
	if err := os.Symlink(dir, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	for _, no := range []string{dir + "/link", dir + "/nothing", "/proc/self/exe"} {
		if _, ok := number(no, mounts); ok {
			t.Errorf("%s is taken for a folder", no)
		}
	}
}
