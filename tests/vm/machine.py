"""A virtual machine that is watched and typed at like a real one, through QEMU's control socket."""

import base64
import json
import os
import socket
import subprocess
import time
import zlib
from pathlib import Path

GPUS = {
    # The virtual GPU of most hypervisors, with a real driver.
    "virtio": (["-vga", "none", "-device", "virtio-gpu-pci,xres={w},yres={h}"], "", ["virtio_gpu"]),
    # Only the picture the firmware left behind: simpledrm, as before any driver is loaded.
    "firmware": (["-vga", "std"], "vga={vbe}", []),
    # QEMU's plain card with its driver.
    "bochs": (["-vga", "none", "-device", "bochs-display,xres={w},yres={h}"], "", ["bochs"]),
}
VBE = {(1024, 768): 0x344, (1280, 1024): 0x345, (1920, 1080): 0x392}

US = {
    **{c: c for c in "abcdefghijklmnopqrstuvwxyz0123456789"},
    " ": "spc", "-": "minus", "=": "equal", ",": "comma", ".": "dot", "/": "slash", ";": "semicolon", "'": "apostrophe",
    "[": "bracket_left", "]": "bracket_right", "\\": "backslash", "\n": "ret", "\t": "tab",
}


def blank(png):
    """Whether a picture has one colour only, like a monitor on which nobody has drawn yet."""
    data, at = b"", 8
    while at < len(png):
        size = int.from_bytes(png[at:at + 4], "big")
        if png[at + 4:at + 8] == b"IDAT":
            data += png[at + 8:at + 8 + size]
        at += size + 12
    return len(set(zlib.decompress(data))) < 6


class Machine:
    def __init__(self, kernel, initrd, work, gpu="virtio", size=(1920, 1080), append="", memory=1024, cpus=2, extra=(), accel="tcg,thread=multi"):
        self.work = Path(work)
        self.work.mkdir(parents=True, exist_ok=True)
        self.log = self.work / "serial.log"
        self.log.write_text("")
        control, shell = self.work / "qmp.sock", self.work / "shell.sock"
        control.unlink(missing_ok=True)
        shell.unlink(missing_ok=True)
        options, line, _ = GPUS[gpu]
        fill = {"w": size[0], "h": size[1], "vbe": VBE.get(size, 0)}
        command = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", "max", "-smp", str(cpus),
            "-m", str(memory), "-display", "none", "-no-reboot", "-nic", "none",
            "-serial", f"file:{self.log}", "-serial", f"unix:{shell},server=on,wait=off", "-qmp", f"unix:{control},server=on,wait=off",
            "-kernel", str(kernel), "-initrd", str(initrd),
            "-append", f"console=tty0 console=ttyS0 panic=1 quiet loglevel=4 {line.format(**fill)} {append}",
            *(o.format(**fill) for o in options), *extra,
        ]
        self.process = subprocess.Popen(command, stdout=open(self.work / "qemu.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(200):
            if control.exists() and shell.exists():
                break
            time.sleep(0.05)
        self.shell = socket.socket(socket.AF_UNIX)
        self.shell.connect(str(shell))
        self.said = b""
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(control))
        self.lines = self.socket.makefile("r")
        self.lines.readline()
        self.ask("qmp_capabilities")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def ask(self, command, **arguments):
        self.socket.sendall(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
        while True:
            answer = json.loads(self.lines.readline() or '{"error": "qemu is gone"}')
            if "return" in answer:
                return answer["return"]
            if "error" in answer:
                raise RuntimeError(f"{command}: {answer['error']}")

    def serial(self):
        return self.log.read_text(errors="replace")

    def wait_for(self, text, seconds=60, after=0):
        """Waits until `text` shows up in the serial log behind position `after`; returns its end."""
        end = time.time() + seconds
        while time.time() < end:
            at = self.serial().find(text, after)
            if at >= 0:
                return at + len(text)
            if self.process.poll() is not None and self.serial().find(text, after) < 0:
                break
            time.sleep(0.1)
        raise TimeoutError(f"{text!r} did not appear; the log ends with\n{self.serial()[-3000:]}")

    def _hear(self, until, seconds):
        """What the shell says up to the first line that starts with `until`, and the rest of that line."""
        end = time.time() + seconds
        while True:
            at = (b"\n" + self.said).find(b"\n" + until)
            stop = self.said.find(b"\n", max(at, 0))
            if at >= 0 and stop >= 0:
                text, rest = self.said[:at], self.said[at + len(until):stop]
                self.said = self.said[stop + 1:]
                return text.decode(errors="replace"), rest.decode(errors="replace")
            self.shell.settimeout(max(end - time.time(), 0.01))
            try:
                more = self.shell.recv(65536)
            except TimeoutError:
                raise TimeoutError(f"the shell only said {self.said[-2000:]!r}\n{self.serial()[-3000:]}") from None
            if not more:
                raise RuntimeError(f"the machine is gone\n{self.serial()[-3000:]}")
            self.said += more.replace(b"\r", b"")

    def shell_ready(self, seconds=180):
        self._hear(b"shell: ready", seconds)

    def run(self, command, seconds=120, check=True):
        """Runs one line in the machine's shell and returns what it printed."""
        # The end is only found at the beginning of a line, and not everything that prints ends one.
        self.shell.sendall(command.replace("\n", " ").encode() + b"; (c=$?; echo; exit $c)\n")
        text, code = self._hear(b"shell: ", seconds)
        if check and code.strip() != "0":
            raise RuntimeError(f"{command}: ended with {code}\n{text}")
        return text.strip()

    def fetch(self, name, to):
        """Copies a file out of the machine."""
        to = Path(to)
        to.parent.mkdir(parents=True, exist_ok=True)
        to.write_bytes(base64.b64decode(self.run(f"base64 {name}", 120)))
        return to

    def events(self, *events):
        self.ask("input-send-event", events=list(events))

    @staticmethod
    def _key(name, down):
        return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": name}}}

    def down(self, *names):
        for name in names:
            self.events(self._key(name, True))

    def up(self, *names):
        for name in reversed(names):
            self.events(self._key(name, False))

    def press(self, *names, pause=0.08):
        """Presses keys together, like ctrl, alt and delete."""
        self.down(*names)
        time.sleep(pause)
        self.up(*names)
        time.sleep(pause)

    def write(self, text):
        """Types with the keys of an American keyboard; the layout in the machine decides what comes out."""
        for c in text:
            keys = ["shift", US[c.lower()]] if c.isupper() else [US[c]]
            self.press(*keys, pause=0.04)

    def move(self, dx, dy, steps=8):
        for _ in range(steps):
            self.events(*({"type": "rel", "data": {"axis": a, "value": round(v / steps)}} for a, v in (("x", dx), ("y", dy))))
            time.sleep(0.03)

    def click(self):
        for down in (True, False):
            self.events({"type": "btn", "data": {"down": down, "button": "left"}})
            time.sleep(0.1)

    def shot(self, path, settle=0.0, unlike=None, seconds=40):
        """Takes a picture. With `settle`, waits until something is drawn and two pictures so many seconds
        apart are the same, which also have to differ from the picture `unlike`."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        unlike = Path(unlike).read_bytes() if unlike else None
        before, end = None, time.time() + seconds
        while True:
            self.ask("screendump", filename=str(path), format="png")
            now = path.read_bytes()
            if not settle or time.time() > end or (now == before != unlike and not blank(now)):
                return path
            before = now
            time.sleep(settle)

    def close(self):
        if self.process.poll() is None:
            try:
                self.ask("quit")
                self.process.wait(10)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                os.kill(self.process.pid, 9)
        self.socket.close()
        self.shell.close()
