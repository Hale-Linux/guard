#!/usr/bin/env python3
"""What the guard costs, in instructions: QEMU counts them and lets the clock of the machine follow the count.

    cost.py TREE BUILD
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from machine import Machine
from rules import SETUP, disk, pack

TEST = r"""
outside cost "nobody without"; inside cost "assistant without"
guard; sleep 2
outside cost "nobody watched"; inside cost "assistant watched"
echo '{"mode":"enforce"}' >/etc/hale/guard.json; sleep 3
outside cost "nobody refusing"; inside cost "assistant refusing"
kill $G1; sleep 1
outside cost "nobody after"
"""


def main():
    tree, build = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
    work = build / "vm-cost"
    work.mkdir(parents=True, exist_ok=True)
    p = pack(tree, build)
    p.add("usr/bin/true")
    p.write(work / "initrd", SETUP.replace("WORD", "''") + TEST)
    disks = disk(work / "boot.img") + disk(work / "other.img")
    with Machine(p.vmlinuz, work / "initrd", work, memory=1500, cpus=1, extra=(*disks, "-icount", "shift=0,sleep=off"), accel="tcg,thread=single") as m:
        try:
            m.wait_for("vm: over", 540)
        finally:
            out = m.serial()
    table, columns = {}, []
    for line in out.splitlines():
        if line.startswith("cost|"):
            _, label, name, n = line.split("|")
            table.setdefault(name, {})[label] = int(n)
            if label not in columns:
                columns.append(label)
    print("instructions for".ljust(18) + "".join(c.rjust(21) for c in columns))
    for name, row in table.items():
        print(name.ljust(18) + "".join(str(row.get(c, "")).rjust(21) for c in columns))
    return 0 if len(columns) == 7 else 1


if __name__ == "__main__":
    sys.exit(main())
