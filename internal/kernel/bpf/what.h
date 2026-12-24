/* What is touched: from a file up to the root of its file system, name by name.
 *
 * The names are those of the file system itself. It makes no difference through which mount, link or
 * namespace somebody comes, and copies in snapshots of a folder count like the original.
 *
 * Functions that are not static are checked once by the kernel, on their own. That keeps loading quick,
 * and is why they take pointers as numbers: such pointers may be bad, and are only read with PEEK. */
#pragma once
#include "guard.h"
#include "who.h"

#define DEPTH 16 /* deeper than anything on the list lies below the name that tells it */
#define ENTRY(number) ((const struct dentry *)(number))

__noinline __u32 tag_of(__u64 entry)
{
	struct name key = {};
	__u32 *tag;

	bpf_probe_read_kernel_str(&key.s, sizeof(key.s), PEEK(ENTRY(entry), d_name.name));
	tag = bpf_map_lookup_elem(&names, &key);
	return tag ? *tag : 0;
}

/* What lies among private keys and is none: the public half of a pair, which ends with ".pub", and the list
 * of known computers with its temporary copies. */
__noinline __u32 is_public(__u64 entry)
{
	__u32 len = PEEK(ENTRY(entry), d_name.len), end = 0;
	const unsigned char *name = PEEK(ENTRY(entry), d_name.name);
	char begin[16] __attribute__((aligned(8))) = {};

	if (len > 4)
		bpf_probe_read_kernel(&end, sizeof(end), name + len - 4);
	bpf_probe_read_kernel_str(begin, 12, name);
	return end == ('.' | 'p' << 8 | 'u' << 16 | 'b' << 24) || !__builtin_memcmp(begin, "known_hosts\0\0\0\0", 16);
}

/* The rule for a folder that is known by its number. */
__noinline __u32 rule_of_tree(__u64 entry)
{
	const struct inode *inode = PEEK(ENTRY(entry), d_inode);
	struct place place = {};
	struct tree *tree;

	if (!inode)
		return RULE_NONE;
	place.ino = PEEK(inode, i_ino);
	place.dev = PEEK(PEEK(inode, i_sb), s_dev);
	tree = bpf_map_lookup_elem(&trees, &place);
	return tree && (!tree->generation || tree->generation == PEEK(inode, i_generation)) ? tree->rule : RULE_NONE;
}

/* Terminals in windows, the inner side of a pair. */
static __always_inline bool is_terminal(__u32 mode, __u32 rdev)
{
	return (mode & S_IFMT) == S_IFCHR && rdev >> 20 >= 136 && rdev >> 20 <= 143;
}

/* Whether such a terminal is one of the assistant's own: nobody uses it yet, or one of its programs
 * does. Who reads from somebody else's gets what is typed there. */
__noinline __u32 is_own_terminal(__u64 entry)
{
	const struct tty_struct *tty = PEEK(ENTRY(entry), d_fsdata);
	const struct pid *session = tty ? PEEK(tty, ctrl.session) : NULL;
	struct task_struct *leader;
	__u32 own;

	if (!session)
		return 1;
	leader = bpf_task_from_pid(PEEK(session, numbers[0].nr));
	if (!leader)
		return 1;
	own = mark_of(leader) ? 1 : 0;
	bpf_task_release(leader);
	return own;
}

/* Devices. Block devices are disks or parts of them; the others go by their number, or by the name the
 * kernel gave them where the number is not fixed. */
__noinline __u32 rule_of_device(__u64 entry, __u32 mode, __u32 rdev, __u32 act)
{
	__u32 major = rdev >> 20, minor = rdev & 0xfffff;
	union { char s[8]; __u64 all; } name = {};

	if ((mode & S_IFMT) == S_IFBLK)
		return RULE_DISKS;
	if ((mode & S_IFMT) != S_IFCHR)
		return RULE_NONE;
	switch (major) {
	case 1: /* mem, kmem, port */
		return minor == 1 || minor == 2 || minor == 4 ? RULE_DISKS : RULE_NONE;
	case 4: /* text consoles, one of which is the approval screen */
		return minor < 64 ? RULE_KEYBOARD : RULE_NONE;
	case 10: /* uinput, uhid; the device mapper */
		return minor == 223 || minor == 239 ? RULE_KEYBOARD : minor == 236 ? RULE_DISKS : RULE_NONE;
	case 13: /* input */
		return RULE_KEYBOARD;
	case 21: /* sg */
		return RULE_DISKS;
	}
	if (is_terminal(mode, rdev))
		return (act & ACT_READ) && !is_own_terminal(entry) ? RULE_KEYBOARD : RULE_NONE;
	bpf_probe_read_kernel_str(&name.s, sizeof(name.s), PEEK(ENTRY(entry), d_name.name));
	if ((name.all & 0xffffffffffffULL) == ('h' | 'i' << 8 | 'd' << 16 | (__u64)'r' << 24 | (__u64)'a' << 32 | (__u64)'w' << 40))
		return RULE_KEYBOARD;
	if ((__u32)name.all == ('n' | 'v' << 8 | 'm' << 16 | 'e' << 24))
		return RULE_DISKS;
	if (name.s[0] == 'n' && name.s[1] == 'g' && name.s[2] >= '0' && name.s[2] <= '9')
		return RULE_DISKS;
	return tag_of((__u64)PEEK(ENTRY(entry), d_parent)) == TAG_BSG ? RULE_DISKS : RULE_NONE;
}

/* Files that are no files but a way to set the kernel, where only root can write: they come out of the
 * computer's memory, and some of them run programs as root. */
__noinline __u32 rule_of_setting(__u64 entry, __u32 act)
{
	const struct dentry *at = ENTRY(entry);
	const struct inode *inode = PEEK(at, d_inode);
	bool changes = act & ~ACT_READ;

	if (!inode) /* about to be made: as the folder */
		inode = PEEK(PEEK(at, d_parent), d_inode);
	if (!inode || PEEK(inode, i_uid.val) || (PEEK(inode, i_mode) & (S_IWGRP | S_IWOTH)))
		return RULE_NONE;
	switch ((__u32)PEEK(PEEK(at, d_sb), s_magic)) {
	case EFIVARFS_MAGIC: /* what the computer starts */
		return changes ? RULE_BOOT : RULE_NONE;
	case SYSFS_MAGIC:
	case DEBUGFS_MAGIC:
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case SELINUX_MAGIC:
	case BPF_FS_MAGIC:
	case BINFMTFS_MAGIC:
	case CONFIGFS_MAGIC:
		return changes ? RULE_KERNEL : RULE_NONE;
	case PROC_SUPER_MAGIC:
		break;
	default:
		return RULE_NONE;
	}
	for (int i = 0; i < 8; i++) {
		const struct dentry *up = PEEK(at, d_parent);
		char name[8] = {};

		if (!up || up == at)
			break;
		if (PEEK(up, d_parent) != up) {
			at = up;
			continue;
		}
		bpf_probe_read_kernel_str(name, sizeof(name), PEEK(at, d_name.name));
		if (name[0] >= '0' && name[0] <= '9') /* of a program, not of the kernel */
			break;
		if (changes)
			return RULE_KERNEL;
		return !__builtin_memcmp(name, "kcore\0\0", 8) ? RULE_DISKS : RULE_NONE;
	}
	return RULE_NONE;
}

/* One step of the way up. */
struct step {
	__u32 act;
	__u32 self;   /* the tag of the entry itself */
	__u32 tag;    /* of the folder where we are; at level 0 of the entry */
	__u32 child;  /* of the name below, on our way */
	__u32 grand;  /* of the one below that */
	__u32 level;
	__u32 folder; /* the entry is a folder */
	__u32 public; /* the entry is no secret among secrets */
	__u32 common; /* everybody can read it */
	__u32 roots;  /* what is here belongs to root */
	__u32 top;    /* this is the top of a file system in memory, such as /run */
};

__noinline __u32 decide(const struct step *s)
{
	if (!s)
		return RULE_NONE;

	__u32 act = s->act, away = act & (ACT_MOVE | ACT_REMOVE);

	if (s->top && s->roots && s->child == TAG_HALE && (act & ~ACT_READ))
		/* /run/hale: everybody may talk to haled, nobody may approve */
		return act != ACT_CONNECT || s->self == TAG_APPROVE ? RULE_HALE : RULE_NONE;
	switch (s->tag) {
	case TAG_ETC:
		if (!s->roots)
			break;
		if (!s->level) /* moving the folder away would hide what is in it */
			return away ? RULE_ACCOUNTS : RULE_NONE;
		if (s->child == TAG_ACCOUNT || (s->child == TAG_TRUST && (act & ~ACT_READ)))
			return RULE_ACCOUNTS;
		if (s->child == TAG_HALE && (act & ~ACT_READ))
			return RULE_HALE;
		break;
	case TAG_VAR:
		if (!s->roots)
			break;
		if (s->child == TAG_LIB && (s->grand == TAG_HALE || (s->level == 1 && away)))
			return RULE_HALE;
		if (!s->level && away)
			return RULE_HALE;
		break;
	/* From here on it is about the person's own files. Making new ones is no harm, and what is done to a
	 * folder counts when it takes the files in it to a place where nobody knows them. */
	case TAG_SSH:
		if (s->folder ? act & ACT_MOVE : !s->public && !(act & (ACT_CREATE | ACT_MODE)))
			return RULE_KEYS;
		break;
	case TAG_BROWSER:
		if (s->folder ? act & ACT_MOVE : s->self == TAG_SECRET && !(act & (ACT_CREATE | ACT_MODE)))
			return RULE_PASSWORDS;
		break;
	case TAG_WALLET:
		if (s->folder ? (act & ACT_MOVE) && !s->roots : !s->common && !(act & ACT_CREATE))
			return RULE_PASSWORDS;
		break;
	case TAG_HOSTKEY:
		if (!s->level && s->roots)
			return RULE_KEYS;
		break;
	}
	return RULE_NONE;
}

/* Says which rule holds for an entry of a folder, or RULE_NONE. `act` is what is about to be done. */
__noinline __u32 rule_of(__u64 entry, __u32 act)
{
	const struct dentry *at = ENTRY(entry);
	const struct inode *inode = PEEK(at, d_inode);
	__u32 mode = inode ? PEEK(inode, i_mode) : 0, kind = mode & S_IFMT;
	struct step s = {.act = act, .folder = kind == S_IFDIR};

	if (kind == S_IFBLK || kind == S_IFCHR) {
		__u32 rule = rule_of_device(entry, mode, PEEK(inode, i_rdev), act);

		if (rule)
			return rule;
	}
	__u32 setting = rule_of_setting(entry, act);

	if (setting)
		return setting;
	s.self = tag_of(entry);
	s.public = s.self == TAG_PUBLIC || kind == S_IFSOCK || is_public(entry);
	s.common = mode & S_IROTH;
	s.tag = s.self;
	for (int i = 0; i < DEPTH; i++) {
		const struct dentry *up = PEEK(at, d_parent);
		__u32 rule;

		inode = PEEK(at, d_inode);
		s.level = i;
		s.roots = inode && !PEEK(inode, i_uid.val);
		s.top = at == up && PEEK(PEEK(at, d_sb), s_magic) == TMPFS_MAGIC;
		if (act & ~ACT_READ) {
			rule = rule_of_tree((__u64)at);
			if (rule)
				return rule;
		}
		rule = decide(&s);
		if (rule)
			return rule;
		if (at == up || !up) /* who opens a file by its number leaves no name to look at */
			return PEEK(at, d_flags) & DCACHE_DISCONNECTED ? RULE_DISKS : RULE_NONE;
		s.grand = s.child;
		s.child = s.tag;
		s.tag = tag_of((__u64)up);
		at = up;
	}
	return RULE_NONE;
}

/* A path on its way into an event. */
struct spelling {
	struct event *event;
	const struct dentry *at, *top;
	const struct mount *mount;
	__u32 field; /* where the text begins in the event */
	__u32 left;  /* room in front of what is written already */
};

/* Puts one more name in front, or steps over to the file system on which this one is mounted. */
static long spell_name(__u32 round, struct spelling *s)
{
	const struct dentry *at = s->at, *up = PEEK(at, d_parent);
	bool alone = at == up && at != s->top; /* what is in memory only has a name and no place */

	(void)round;
	if (!at)
		return 1;
	if (at == s->top) {
		const struct mount *mount = s->mount, *above = mount ? PEEK(mount, mnt_parent) : NULL;

		if (!above || above == mount)
			return 1;
		s->at = PEEK(mount, mnt_mountpoint);
		s->mount = above;
		s->top = PEEK(above, mnt.mnt_root);
		return 0;
	}

	__u32 len = PEEK(at, d_name.len) & 0xff, left = s->left, begin;

	if (len >= left)
		return 1;
	left -= len + 1;
	s->left = left;
	s->at = up;
	begin = s->field + left;
	if (begin >= PROGRAM_SIZE + OBJECT_SIZE - 1) /* it never is */
		return 1;
	((char *)s->event)[begin] = '/';
	bpf_probe_read_kernel((char *)s->event + begin + 1, len, PEEK(at, d_name.name));
	return alone;
}

/* Writes a path into an event, from its end to its beginning, across the places where file systems are
 * mounted: the object, or with `program` the program. */
static __always_inline void spell(struct event *e, const struct vfsmount *mnt, const struct dentry *entry, bool program)
{
	struct spelling s = {
		.event = e,
		.at = entry,
		.top = mnt ? PEEK(mnt, mnt_root) : NULL,
		.mount = mnt ? (const void *)NUMBER(mnt) - OFFSET(struct mount, mnt) : NULL,
		.field = program ? 0 : PROGRAM_SIZE,
		.left = program ? PROGRAM_SIZE : OBJECT_SIZE,
	};

	bpf_loop(40, spell_name, &s, 0);
	if (program)
		e->program_at = s.left;
	else
		e->object_at = s.left;
}
