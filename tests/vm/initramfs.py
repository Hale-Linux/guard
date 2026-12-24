#!/usr/bin/env python3
"""Packs programs from an image tree into an initramfs that boots straight into a test.

Only what is asked for goes in, with the shared libraries it needs, so that a machine without KVM boots
in seconds. The tree is only read.
"""

import os
import re
import stat
import subprocess
from pathlib import Path

LIBRARIES = ("usr/lib64", "usr/lib64/systemd", "usr/lib")

INIT = """#!/usr/bin/bash
export PATH=/usr/bin:/usr/sbin HOME=/root LANG=C.UTF-8
mount -t devtmpfs dev /dev; mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs run /run
mkdir -p /dev/pts /run/hale /run/user; mount -t devpts pts /dev/pts
exec </dev/ttyS0 >/dev/ttyS0 2>&1
while read -r m; do insmod "$m" || echo "module $m failed"; done </modules
if [ -d /etc/selinux/targeted ]; then
    # The first root of a kernel cannot carry labels, so everything moves to a second one. The rules are in
    # force once every file has its label; systemd reads the real settings and sees to that.
    mount -t selinuxfs selinuxfs /sys/fs/selinux
    mkdir /sysroot; mount -t tmpfs -o mode=755 root /sysroot
    for f in /*; do case $f in /dev|/proc|/sys|/run|/sysroot) mkdir -p "/sysroot$f";; *) cp -a "$f" /sysroot/;; esac; done
    printf 'SELINUX=permissive\nSELINUXTYPE=targeted\n' >/etc/selinux/config
    load_policy -i
    setfiles -F -r /sysroot /etc/selinux/targeted/contexts/files/file_contexts /sysroot
    setfiles -F /etc/selinux/targeted/contexts/files/file_contexts /dev /run
    exec switch_root /sysroot /usr/lib/systemd/systemd
fi
[ -x /usr/lib/systemd/systemd ] && exec /usr/lib/systemd/systemd
[ -c /dev/ttyS1 ] && setsid bash --norc /shell.sh </dev/ttyS1 >/dev/ttyS1 2>&1 &
if [ -x /usr/lib/systemd/systemd-udevd ]; then
    mkdir -p /run/udev
    /usr/lib/systemd/systemd-udevd --daemon
    udevadm trigger --type=all --action=add; udevadm settle --timeout=20
fi
echo "vm: ready"
. /test.sh
echo "vm: over"
sync; echo o >/proc/sysrq-trigger; sleep 5
"""

# The whole tree as the root of a system: read over 9p, with everything written kept in memory.
WHOLE = """#!/usr/bin/bash
export PATH=/usr/bin
mount -t devtmpfs dev /dev; mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs run /run
exec </dev/ttyS0 >/dev/ttyS0 2>&1
while read -r m; do insmod "$m" || echo "module $m failed"; done </modules
mkdir -p /tree /over /sysroot
mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=1048576,cache=loose tree /tree
mount -t tmpfs over /over; mkdir /over/up /over/work
mount -t overlay -o lowerdir=/tree,upperdir=/over/up,workdir=/over/work root /sysroot
cp -a /extra/. /sysroot/
chown -R 1000:1000 /sysroot/var/home/*
umount /run
exec switch_root /sysroot /usr/lib/systemd/systemd
"""

# Runs what the second serial line sends, see Machine.run.
SHELL = """stty raw -echo; export PATH=/usr/bin:/usr/sbin:/usr/libexec/hale HOME=/root LANG=C.UTF-8 SYSTEMD_PAGER=
echo; echo "shell: ready"
while IFS= read -r line; do eval "$line" </dev/null 2>&1; echo "shell: $?"; done
"""

# The service manager with journal, udev, logind and message bus: what other services expect to find.
SYSTEM = {
    "sysinit.target": "systemd-journald.service systemd-udevd.service systemd-udev-trigger.service "
                      "systemd-tmpfiles-setup-dev.service systemd-tmpfiles-setup.service",
    "sockets.target": "systemd-journald.socket systemd-journald-dev-log.socket systemd-udevd-control.socket "
                      "systemd-udevd-kernel.socket dbus.socket",
    "multi-user.target": "systemd-logind.service shell.service",
}
UNITS = """basic.target local-fs.target local-fs-pre.target network-pre.target network.target paths.target remote-fs.target
    rescue.target shutdown.target slices.target swap.target timers.target umount.target final.target time-set.target
    cryptsetup.target veritysetup.target integritysetup.target nss-user-lookup.target user.slice -.slice
    systemd-journald@.socket emergency.target sysinit.target sockets.target multi-user.target getty.target
    dbus-broker.service"""
SHELL_UNIT = """[Unit]
DefaultDependencies=no
After=basic.target
[Service]
ExecStart=/usr/bin/bash --norc /shell.sh
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS1
IgnoreSIGPIPE=no
Restart=always
"""


class Pack:
    """Collects files and writes them as a cpio archive, which is all the kernel needs."""

    def __init__(self, tree, kernel=None):
        self.tree = Path(tree)
        self.files = {}
        versions = sorted(p.name for p in (self.tree / "usr/lib/modules").iterdir())
        self.kernel = kernel or versions[-1]
        self.modules = []
        self.init = INIT
        for name in ("dev", "proc", "sys", "run", "tmp", "root", "etc", "var"):
            self.files[name] = (stat.S_IFDIR | 0o755, b"")
        for name, to in (("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")):
            self.link(name, to)

    @property
    def vmlinuz(self):
        return self.tree / "usr/lib/modules" / self.kernel / "vmlinuz"

    def link(self, name, to):
        self._folders(name)
        self.files[name] = (stat.S_IFLNK | 0o777, os.fsencode(to))

    def text(self, name, text, mode=0o644):
        self._folders(name)
        self.files[name] = (stat.S_IFREG | mode, text.encode())

    def _folders(self, name):
        for parent in Path(name).parents:
            if str(parent) != ".":
                self.files.setdefault(str(parent), (stat.S_IFDIR | 0o755, b""))

    def outside(self, source, name, mode=0o755):
        """A file from outside of the tree, with the libraries it needs from the tree."""
        self._folders(name)
        data = Path(source).read_bytes()
        self.files[name] = (stat.S_IFREG | mode, data)
        if data[:4] == b"\x7fELF":
            self._libraries(source)

    def add(self, *names):
        """Files or folders from the tree, by their path in it. Links are followed and kept."""
        for name in names:
            name = self._real(name.strip("/"))
            if name in self.files and not stat.S_ISDIR(self.files[name][0]):
                continue
            path = self.tree / name
            self._folders(name)
            if path.is_symlink():
                to = os.readlink(path)
                self.files[name] = (stat.S_IFLNK | 0o777, os.fsencode(to))
                target = to.lstrip("/") if to.startswith("/") else os.path.normpath(Path(name).parent / to)
                if to != "/dev/null":  # a unit that is switched off
                    self.add(str(target))
            elif path.is_dir():
                self.files[name] = (stat.S_IFDIR | 0o755, b"")
                self.add(*(f"{name}/{child}" for child in sorted(os.listdir(path))))
            elif path.exists():
                data = path.read_bytes()
                self.files[name] = (stat.S_IFREG | stat.S_IMODE(path.stat().st_mode), data)
                if data[:4] == b"\x7fELF":
                    self._libraries(path)
            else:
                raise FileNotFoundError(f"{name} is not in {self.tree}")

    def _real(self, name):
        for short, full in (("bin/", "usr/bin/"), ("sbin/", "usr/bin/"), ("usr/sbin/", "usr/bin/"), ("lib64/", "usr/lib64/"), ("lib/", "usr/lib/")):
            if name.startswith(short):
                return full + name[len(short):]
        return name

    def _libraries(self, path):
        out = subprocess.run(["readelf", "-dl", path], capture_output=True, text=True).stdout
        wanted = re.findall(r"\(NEEDED\).*\[(.+)\]", out) + re.findall(r"interpreter: .*/([^/\]]+)\]", out)
        for library in wanted:
            for folder in LIBRARIES:
                if (self.tree / folder / library).exists():
                    self.add(f"{folder}/{library}")
                    break
            else:
                raise FileNotFoundError(f"{path} needs {library}, which the tree does not have")

    def module(self, *names):
        """Kernel modules by name, after those they depend on."""
        base = self.tree / "usr/lib/modules" / self.kernel
        known = {}
        for line in (base / "modules.dep").read_text().splitlines():
            path, _, needs = line.partition(":")
            known[Path(path).name.split(".")[0].replace("-", "_")] = (path, needs.split())
        for name in names:
            if name.replace("-", "_") not in known:
                continue  # built into the kernel
            path, needs = known[name.replace("-", "_")]
            for item in [*reversed(needs), path]:
                if item not in self.modules:
                    self.modules.append(item)
                    self._module(base / item, item)

    def _module(self, source, item):
        data = subprocess.run(["xz", "-dc", source], capture_output=True, check=True).stdout if source.suffix == ".xz" else source.read_bytes()
        name = "modules.d/" + Path(item).name.removesuffix(".xz")
        self._folders(name)
        self.files[name] = (stat.S_IFREG | 0o644, data)

    def base(self, udev=True):
        """What every test machine needs: a shell, a few tools, keyboard layouts and, if wanted, udev."""
        tools = """bash mount insmod sleep cat ls mkdir sync chvt fgconsole ps kill grep head tail stat ln rm env setsid id
            stty pidof mkfifo sort wc tr cut readlink openvt sed base64 rmdir"""
        self.add(*(f"usr/bin/{t}" for t in tools.split() if (self.tree / "usr/bin" / t).exists()))
        self.link("usr/bin/sh", "bash")
        self.add("usr/share/X11/xkb", "etc/passwd", "etc/group", "etc/nsswitch.conf", "etc/ld.so.cache")
        for name in ("compose.dir", "locale.alias", "locale.dir", "tr_TR.UTF-8/Compose", "en_US.UTF-8/Compose"):
            if (self.tree / "usr/share/X11/locale" / name).exists():
                self.add(f"usr/share/X11/locale/{name}")
        self.add("usr/lib/locale/C.utf8")
        if udev:
            self.add("usr/bin/udevadm", "usr/lib/systemd/systemd-udevd", "usr/share/libinput")
            for rule in ("50-udev-default", "60-input-id", "60-evdev", "70-touchpad"):
                self.add(f"usr/lib/udev/rules.d/{rule}.rules")
            if (self.tree / "etc/udev/hwdb.bin").exists():
                self.add("etc/udev/hwdb.bin")
            elif (self.tree / "usr/lib/udev/hwdb.bin").exists():
                self.add("usr/lib/udev/hwdb.bin")

    def systemd(self):
        """The real service manager with its closest helpers, in place of the test script. What a test wants
        to start goes into the archive as a unit, or is started through Machine.run."""
        here = "usr/lib/systemd/system"
        for folder in ("usr/lib/systemd", "usr/lib64/systemd"):
            for path in sorted((self.tree / folder).iterdir()):
                if path.is_file() or path.is_symlink():
                    self.add(f"{folder}/{path.name}")
        self.add("usr/bin/systemctl", "usr/bin/journalctl", "usr/bin/busctl", "usr/bin/systemd-tmpfiles", "usr/bin/systemd-run",
                 "usr/bin/dbus-broker", "usr/bin/dbus-broker-launch", "usr/lib/os-release", "etc/os-release",
                 "usr/share/dbus-1/system.conf", "usr/share/dbus-1/system.d/org.freedesktop.login1.conf",
                 "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf", "etc/dbus-1", "usr/lib/tmpfiles.d/static-nodes-permissions.conf",
                 "usr/share/dbus-1/system-services/org.freedesktop.login1.service")
        self.add(*(f"{here}/{u}" for u in UNITS.split() if (self.tree / here / u).exists()))
        for target, units in SYSTEM.items():
            for unit in units.split():
                if unit != "shell.service":
                    self.add(f"{here}/{unit}")
                self.link(f"{here}/{target}.wants/{unit}", f"../{unit}")
        self.link(f"{here}/default.target", "multi-user.target")
        self.link(f"{here}/dbus.service", "dbus-broker.service")
        self.text(f"{here}/shell.service", SHELL_UNIT)
        self.text("etc/machine-id", "0123456789abcdef0123456789abcdef\n")
        self.text("etc/fstab", "")
        self.files["var/log"] = self.files["var/lib"] = self.files["var/tmp"] = (stat.S_IFDIR | 0o755, b"")
        self.link("var/run", "/run")

    def selinux(self):
        """The rules of the tree, in force as its settings say, with the right label on every file."""
        self.add("etc/selinux/config", "etc/selinux/targeted/policy", "etc/selinux/targeted/contexts", "etc/selinux/targeted/seusers",
                 "etc/selinux/targeted/setrans.conf", "usr/bin/load_policy", "usr/bin/setfiles", "usr/bin/getenforce",
                 "usr/bin/switch_root", "usr/bin/cp")

    def whole(self):
        """Boots the tree itself instead of a selection from it. What is packed under `extra/` is laid over
        it. The machine needs the tree as well, see `share`."""
        self.add("usr/bin/switch_root", "usr/bin/cp", "usr/bin/chown", "usr/bin/umount")
        self.module("9p", "9pnet_virtio", "overlay")
        self.init = WHOLE
        self.text("extra/shell.sh", SHELL)
        self.text("extra/etc/systemd/system/shell.service", SHELL_UNIT)

    def share(self):
        """What QEMU has to be told for `whole`."""
        return ("-virtfs", f"local,path={self.tree},mount_tag=tree,security_model=none,readonly=on,multidevs=remap")

    def folder(self, source, name=""):
        """Everything in a folder outside of the tree, such as the DESTDIR of a make install."""
        for path in sorted(Path(source).rglob("*")):
            to = str(Path(name) / path.relative_to(source))
            if path.is_symlink():
                self.link(to, os.readlink(path))
            elif path.is_file():
                self.outside(path, to, stat.S_IMODE(path.stat().st_mode))

    def write(self, target, test=""):
        """Writes the archive. `test` is the shell script that runs once the devices are there."""
        self.text("init", self.init, 0o755)
        self.text("shell.sh", SHELL)
        self.text("test.sh", test)
        self.text("modules", "".join(f"/modules.d/{Path(m).name.removesuffix('.xz')}\n" for m in self.modules))
        with open(target, "wb") as out:
            for number, name in enumerate(sorted(self.files), 1):
                mode, data = self.files[name]
                self._entry(out, number, name, mode, data)
            self._entry(out, 0, "TRAILER!!!", 0, b"")
        return target

    @staticmethod
    def _entry(out, number, name, mode, data):
        raw = os.fsencode(name) + b"\0"
        fields = (number, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
        head = b"070701" + b"".join(b"%08X" % f for f in fields) + raw
        out.write(head + b"\0" * (-len(head) % 4))
        out.write(data + b"\0" * (-len(data) % 4))
