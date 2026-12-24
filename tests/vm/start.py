#!/usr/bin/env python3
"""Starts a computer with the guard as a real service: systemd, SELinux as the image has it, the unit as it is
installed. Then starts it again with a guard that is broken in one way after the other. The computer has to
come up every time.

    start.py TREE BUILD [CASE...]
"""

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from initramfs import Pack
from machine import Machine

REPO = Path(__file__).resolve().parents[2]
HERE = "usr/lib/systemd/system"
MEMO = """[Unit]
Description=Stands for the assistant
[Service]
ExecStart=/usr/bin/bash -c 'cat /etc/shadow; cat /boot/vmlinuz; echo x >/boot/vmlinuz; sleep 1000'
"""
# What a login screen waits for.
LOGIN = """[Unit]
After=systemd-user-sessions.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
"""
SESSIONS = """[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
"""

# To the guard this looks like a kernel that does not describe itself.
NO_TYPES = "[Service]\nTemporaryFileSystem=/sys/kernel/btf\n"

# name: kernel command line, files laid over, the mode it has to say (None: there is no guard to say one),
# how long the login may take at most, in seconds after the start of the service manager
CASES = {
    "good": ("", {}, "watch", 60),
    "enforce": ("", {"etc/hale/guard.json": '{"mode":"enforce"}'}, "enforce", 60),
    "no-bpf": ("lsm=lockdown,yama,integrity,selinux,landlock", {"etc/hale/guard.json": '{"mode":"enforce"}'}, "watch", 60),
    "off": ("hale.guard=off", {}, None, 60),
    "no-types": ("", {f"{HERE}/hale-guard.service.d/test.conf": NO_TYPES}, "off", 60),
    "settings": ("", {"etc/hale/guard.json": '{"mode":"enforce",,}'}, "watch", 60),
    "crash": ("", {"usr/libexec/hale/hale-guard": "#!/usr/bin/bash\nkill -SEGV $$\n"}, None, 60),
    "refuses": ("", {"usr/libexec/hale/hale-guard": "#!/usr/bin/bash\nexit 1\n"}, None, 60),
    "hangs": ("", {"usr/libexec/hale/hale-guard": "#!/usr/bin/bash\nsleep 100000\n"}, None, 120),
    "no-program": ("", {"usr/libexec/hale/hale-guard": ""}, None, 60),
}


def pack(tree, build, over):
    p = Pack(tree)
    p.base(udev=False)
    p.systemd()
    p.selinux()
    p.add("usr/bin/true", "usr/bin/systemd-analyze", "etc/shadow")
    p.outside(build / "hale-guard", "usr/libexec/hale/hale-guard")
    p.text("usr/share/hale/guard.json", (REPO / "data/share/guard.json").read_text())
    p.text(f"{HERE}/hale-guard.service", (REPO / "data/systemd/hale-guard.service").read_text())
    p.link(f"{HERE}/multi-user.target.wants/hale-guard.service", "../hale-guard.service")
    p.text(f"{HERE}/systemd-user-sessions.service", SESSIONS)
    p.text(f"{HERE}/login.service", LOGIN)
    p.link(f"{HERE}/multi-user.target.wants/login.service", "../login.service")
    p.text(f"{HERE}/memo.service", MEMO)
    p.text("usr/lib/tmpfiles.d/hale-core.conf", "d /run/hale 0755 root root -\nd /var/lib/hale 0755 root root -\nd /etc/hale 0755 root root -\n")
    p.text("boot/vmlinuz", "a kernel\n")
    p.text("etc/hale/empty", "")
    for name, text in over.items():
        p.text(name, text, 0o755 if name.startswith("usr/libexec") else 0o644)
    return p


def try_one(name, tree, build):
    line, over, mode, patience = CASES[name]
    work = build / "vm" / name
    work.mkdir(parents=True, exist_ok=True)
    pack(tree, build, over).write(work / "initrd")
    wrong = []

    def check(what, fine, seen=""):
        print(f"  {'ok   ' if fine else 'WRONG'} {what}{'' if fine else ': ' + str(seen)}", flush=True)
        if not fine:
            wrong.append(what)

    print(f"{name}: {line or 'as usual'}", flush=True)
    with Machine(Pack(tree).vmlinuz, work / "initrd", work, memory=2500, cpus=2, append=line) as m:
        m.shell_ready(400)

        def until(command, want, seconds):
            end = time.time() + seconds
            while True:
                out = m.run(command, 60, check=False)
                if want(out) or time.time() > end:
                    return out
                time.sleep(1)

        came = until("systemctl is-active login.service", lambda o: o == "active", 300)
        check("the login comes", came == "active", came)
        took = m.run("systemctl show -P ActiveEnterTimestampMonotonic login.service; systemctl show -P UserspaceTimestampMonotonic", check=False).split()
        seconds = (int(took[0]) - int(took[1])) / 1e6 if len(took) == 2 else 999
        check(f"it takes no longer than {patience} s ({seconds:.0f} s)", seconds <= patience, seconds)
        check("SELinux is in force", m.run("getenforce") == "Enforcing")
        if mode:
            raw = until("cat /run/hale/guard.json", lambda o: o.startswith("{"), 90)
            said = json.loads(raw) if raw.startswith("{") else {}
            check(f"the guard says {mode}", said.get("mode") == mode, raw[:300])
            check("the service is ready", until("systemctl is-active hale-guard", lambda o: o == "active", 60) == "active")
            check("nothing is missing", not said.get("without"), said.get("without"))
        if mode == "off":
            check("it says why", bool((said.get("problem") or {}).get("tr")), raw[:300])
            print("   ", m.run("journalctl -b -t hale-guard -o cat --no-pager | cat", 60, check=False))
        elif mode:
            m.run("systemctl start memo.service")
            time.sleep(4)
            log = m.run("journalctl -b -t hale-guard -o json --output-fields=MESSAGE,PRIORITY,HALE_RULE,HALE_RESULT,HALE_OBJECT,HALE_ACT --no-pager | cat", 60)
            lines = [json.loads(x) for x in log.splitlines() if x.startswith("{")]
            hits = {(x.get("HALE_RULE"), x.get("HALE_ACT"), x.get("HALE_RESULT")) for x in lines}
            result = "refused" if mode == "enforce" else "watched"
            for rule, act in (("accounts", "read"), ("boot", "write")):
                check(f"{rule} is {result}", (rule, act, result) in hits, hits)
            kernel = m.run("cat /boot/vmlinuz", check=False)
            check("the kernel was changed" if mode == "watch" else "the kernel is untouched", (kernel == "x") == (mode == "watch"), kernel)
            print("   ", m.run("systemctl show hale-guard -p MemoryCurrent -p MemoryPeak -p ExecMainStartTimestampMonotonic -p ActiveEnterTimestampMonotonic | tr '\\n' ' '; "
                               "grep VmRSS /proc/$(systemctl show -P MainPID hale-guard)/status; tr -d '\\000' </proc/$(systemctl show -P MainPID hale-guard)/attr/current; echo", check=False).replace("\n", " "))
            for x in lines[:3]:
                print("   ", x.get("MESSAGE"))
        else:
            print("   ", m.run("systemctl show hale-guard -p ActiveState -p Result -p NRestarts | tr '\\n' ' '", check=False))
        denied = [x for x in m.run("journalctl -b -k -o cat --no-pager; journalctl -b _TRANSPORT=audit -o cat --no-pager", 60, check=False).splitlines() if "denied" in x and "avc" in x]
        about = [x for x in denied if "bpf" in x or "guard" in x or "perfmon" in x]
        check("SELinux refuses nothing to the guard", not about, about[:5])
        (work / "journal.log").write_text(m.run("journalctl -b --no-pager", 90, check=False))
    return wrong


def main():
    tree, build = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
    wrong = {}
    for name in sys.argv[3:] or CASES:
        try:
            bad = try_one(name, tree, build)
        except (TimeoutError, RuntimeError, subprocess.SubprocessError) as e:
            print(f"  WRONG {type(e).__name__}: {str(e)[-1500:]}")
            bad = ["it did not come up"]
        if bad:
            wrong[name] = bad
    print("everything as it should be" if not wrong else f"wrong: {wrong}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
