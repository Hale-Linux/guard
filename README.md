# hale-guard

The part of Hale that stands behind the assistant's back: small programs inside the kernel (eBPF) that see
what the assistant does and keep it away from a short list of things, whatever the permissions say.

It is the second line. The first one is that the assistant runs as the person, without any way to gain more
rights, and that `haled` asks before it changes the system. The guard is for the day on which one of these
fails, and for the question "what did it do last night?".

## Who is watched

Everything in the control group of `memo.service` or `memo.slice`, for every person, and everything that is
started from there. The mark is on the program, not on the group: whoever is moved to another group
(`systemd-run --scope`, containers, a write to `cgroup.procs`) keeps it. For everybody else each check ends
after one look at an empty pointer.

Not watched is what somebody else does at the assistant's request, see "What it does not stop".

## The list

| Rule | What | In enforce mode |
|---|---|---|
| `disks` | block devices, `/dev/mem`, SCSI and NVMe control devices, mounting a disk | refused |
| `boot` | `/boot`, the EFI partition, EFI variables | changes refused, reading allowed |
| `accounts` | `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`; changes in `/etc/passwd`, `/etc/group`, `/etc/pam.d`, `/etc/polkit-1`, `/etc/security` and their like | refused |
| `hale` | `/var/lib/hale`; changes in `/etc/hale` and `/run/hale`; `/run/hale/approve.sock` | refused |
| `keys` | files in `.ssh`, except `*.pub`, `config`, `known_hosts` and their like; private keys of GPG and of the computer | refused, exceptions possible |
| `passwords` | saved passwords and sessions of browsers, KWallet, GNOME keyring | refused, exceptions possible |
| `kernel` | modules, another kernel, settings of the running kernel | refused |
| `programs` | reaching into programs that are not its own (`ptrace`, `/proc/PID/mem`, `perf_event_open`), stopping programs of root | refused |
| `keyboard` | `/dev/input`, `/dev/uinput`, `/dev/hidraw*`, text consoles, reading in the terminals of other programs | refused |
| `bpf` | the system call `bpf` | refused |
| `root` | rights that nobody gave it | refused, and the program is ended |

Names count in the file system itself. So it makes no difference to come through a link, another mount, a
namespace, an overlay, `/proc/PID/root`, a descriptor of a folder or `io_uring`, and a file that another
program has opened and hands over is looked at as well.

## What it does not stop

* **What other programs do for the assistant.** The person's service manager (`systemd-run --user`), D-Bus,
  cron and a line in `~/.bashrc` start programs that are not the assistant's, with the rights of the person.
  Such a program cannot touch what belongs to root: disks, `/boot`, `/etc/shadow`, Hale's state and the
  approval screen stay closed, by their permissions alone. But it can read the person's own files and tell the
  assistant what is in them. So against intent `keys` and `passwords` are no wall as long as `memo.service`
  may talk to the person's service manager; they stop mistakes, and commands that somebody slipped to it.
* **What programs give out on their own.** An open wallet answers whoever asks over D-Bus, `ssh-agent` signs,
  `gpg-agent` too. The guard sees files, not conversations.
* **Copies under other names**, such as a key outside of `.ssh`, and everything that is not on the list. All
  files of the person are open to the assistant, that is what it is for.
* **Applications that the assistant opens itself** belong to it. In enforce mode a browser that is started like
  that does not get at its own passwords. It should be started through the person's service manager.
* **The time without a guard.** A mark lives as long as the guard. What has left the assistant's group before a
  restart of the guard is not recognised again.

## Watching and refusing

`/usr/share/hale/guard.json` is what Hale ships, `/etc/hale/guard.json` is laid over it and is read again as
soon as it changes:

```json
{ "mode": "enforce", "allow": [{ "rule": "keys", "uid": 1000, "until": "2026-12-24T18:00:00+03:00" }] }
```

`mode` is `watch` (the default: everything is written down, nothing is refused) or `enforce`. `allow` makes an
exception from `keys` or `passwords` for one person, for a day at most. Both files have to belong to root.
A damaged file never stops the guard: at the start the shipped settings hold, later the ones before.
`hale-guard check` says whether the settings can be used.

`hale.guard=off` on the kernel command line switches the guard off for one start.

## What it writes down

Into the journal of the system, and nowhere else: `journalctl -t hale-guard`. A line has a sentence and these
fields:

| Field | Values |
|---|---|
| `HALE_GUARD` | `start` a program was started, `change` something that does not belong to the person, `connect` a connection, `rights` a program such as `sudo`, `driver` the kernel had to look for a driver, `list` something on the list |
| `HALE_RESULT` | `seen`, `watched` (on the list, but only watching), `refused`, `excepted` |
| `HALE_RULE`, `HALE_ACT` | the rule, and what was tried: `read`, `write`, `create`, `remove`, `move`, `mode`, `connect`, `attach`, `stop`, … |
| `HALE_PROGRAM`, `HALE_COMM`, `HALE_PID`, `HALE_UID` | who |
| `HALE_OBJECT` | the path or the name of the program |
| `HALE_ADDRESS`, `HALE_PORT`, `HALE_PROTOCOL` | of a connection |
| `HALE_COUNT`, `HALE_LOST` | how often, and how many were too many to be written down |

Never written down: arguments of programs, contents of files, what goes over a connection. What the
permissions of a file refuse is missing as well, the kernel asks the guard only after them. The path is
bounded: 64 events a second for each kind in the kernel, then the same thing is one line in ten minutes, and
at most 120 lines a minute.

`/run/hale/guard.json` tells other programs how the guard stands: the mode in force, a problem in words, and
for each rule how often it was touched.

## When something is wrong

Nothing needs the guard. Only the first login waits for it, 8 seconds at most, or 15 for a guard that says
nothing at all. If the kernel does not take its programs it says so in
`/run/hale/guard.json` and in the journal, and goes. When it ends, for whatever reason, the kernel removes
everything that belonged to it. A kernel whose security module `bpf` is not active (`/sys/kernel/security/lsm`)
can only watch; Fedora has it switched on.

## Building

    make build      # Go and clang; no kernel headers, one build for every kernel
    make check
    make install DESTDIR=… PREFIX=/usr
    make vm TREE=/path/to/an/unpacked/image     # tries everything on the list in QEMU

The programs in `internal/kernel/bpf` are loaded under the GPL: the kernel gives the functions they need to
no others.

## Licence

GPL-3.0-or-later, see `LICENSE`.
