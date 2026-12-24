#!/usr/bin/env python3
"""Boots the kernel of an image tree and tries everything on the list, inside and outside of the
assistant's group, watching and refusing.

    rules.py TREE BUILD [WORD|WORD...]

TREE is only read. BUILD holds hale-guard and attempts, and gets the disk images and the log.
"""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from initramfs import Pack
from machine import Machine

SETUP = r"""
C=/sys/fs/cgroup
mount -t cgroup2 cgroup2 $C; mount -t securityfs securityfs /sys/kernel/security
echo 0 >/proc/sys/kernel/yama/ptrace_scope
G=$C/user.slice/user-1000.slice/user@1000.service/app.slice/memo.service
mkdir -p $G $C/out /boot/efi; for f in $C/out $C $C/out/* $C/cgroup.procs; do chown 1000 $f; done
mount -t ext4 /dev/vda /boot
attempts prepare
mkdir -p /stacked /below; mount -t overlay root -o lowerdir=/usr/share/hale:/below /stacked
attempts serve & attempts -as 1000 idle busy & echo $! >/run/other.pid
only=WORD
inside() { ( echo $BASHPID >$G/cgroup.procs; exec attempts "$@" -only "$only" ) }
outside() { ( exec attempts "$@" -only "$only" ) }
guard() { rm -f /run/hale/guard.json; hale-guard >>/guard.log 2>&1 & G1=$!; for i in {1..900}; do [ -e /run/hale/guard.json ] && break; sleep .3; done; }
state() { cat /run/hale/guard.json | head -c 90; echo; }
memory() { grep -E 'VmHWM|VmRSS|RssAnon' /proc/$G1/status; }
"""

TEST = r"""
echo "active: $(cat /sys/kernel/security/lsm)"
echo "== without a guard"; inside; inside -as 1000
echo "== watching"; guard; state; memory
while sleep 1.5; do echo 2 >/proc/sys/vm/drop_caches; done &
outside; outside -as 1000; inside; inside -as 1000
echo "== refusing"; echo '{"mode":"enforce"}' >/etc/hale/guard.json; sleep 3; state
outside; outside -as 1000; inside -refused; inside -as 1000 -refused
memory
echo "== killed"; kill -9 $G1; T=$SECONDS
# the kernel takes its programs down one after the other
while ! inside >/dev/null && ((SECONDS - T < 60)); do sleep .5; done; echo "nothing is refused $((SECONDS - T)) s later"
inside; inside -as 1000
echo "== log"; cat /guard.log
"""


def disk(path):
    """An empty ext4 file system."""
    with open(path, "wb") as f:
        f.truncate(16 << 20)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(path)], check=True)
    return "-drive", f"file={path},format=raw,if=virtio"


def pack(tree, build):
    p = Pack(tree)
    p.base(udev=False)
    p.add("usr/bin/chown", "etc/shadow", "etc/gshadow", "etc/sudoers", "etc/motd" if (p.tree / "etc/motd").exists() else "etc/passwd")
    p.outside(build / "hale-guard", "usr/bin/hale-guard")
    p.outside(build / "attempts", "usr/bin/attempts")
    p.text("usr/share/hale/guard.json", '{"mode": "watch"}\n')
    p.module("ext4", "virtio_blk", "overlay", "uinput", "evdev", "virtio_pci")
    return p


def boot(p, work, disks, tries=3):
    """Runs the machine to the end and returns what it said. One processor: without KVM, QEMU sometimes
    stumbles over a kernel that changes its own code while another processor runs it."""
    while True:
        with Machine(p.vmlinuz, work / "initrd", work, memory=1500, cpus=1, extra=disks) as m:
            try:
                m.wait_for("vm: over", 540)
            except TimeoutError:
                tries -= 1
                if tries and "vm: ready" not in m.serial():
                    print("the machine did not come up, once more")
                    continue
                print(m.serial())
                raise
            return m.serial()


def main():
    tree, build = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
    word = sys.argv[3] if len(sys.argv) > 3 else ""
    work = build / "vm"
    work.mkdir(parents=True, exist_ok=True)
    p = pack(tree, build)
    p.write(work / "initrd", SETUP.replace("WORD", repr(word)) + TEST)
    disks = disk(work / "boot.img") + disk(work / "other.img")
    out = boot(p, work, disks)
    print(out)
    ran = out.count(" tried, ")
    wrong = [line for line in out.splitlines() if line.startswith("WRONG")]
    print(f"{ran} rounds, {len(wrong)} things that were not as they should be")
    return 1 if wrong or ran < 12 else 0


if __name__ == "__main__":
    sys.exit(main())
