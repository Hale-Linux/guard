/* What the programs in the kernel and the service share. The numbers are repeated in ../event.go and
 * internal/rules; a test compares them. */
#pragma once
#include "kernel.h"

/* What happened. */
enum kind {
	KIND_START = 1, /* a program was started */
	KIND_CHANGE,	/* something outside of the person's own data was about to be changed */
	KIND_CONNECT,	/* a network connection */
	KIND_RIGHTS,	/* a program was started that gives its user more rights */
	KIND_DRIVER,	/* the kernel was made to look for a driver */
	KIND_LIST,	/* something on the list was touched, `rule` says what */
	KINDS,
};

/* The list: what the assistant never touches, whatever the permissions say. */
enum rule {
	RULE_NONE,
	RULE_DISKS,	/* disks and memory as raw devices */
	RULE_BOOT,	/* what starts the computer */
	RULE_ACCOUNTS,	/* passwords of accounts, and who may become root */
	RULE_HALE,	/* what Hale has decided and written down, and the way to approve something */
	RULE_KEYS,	/* private keys */
	RULE_PASSWORDS, /* passwords and sessions that browsers and wallets keep */
	RULE_KERNEL,	/* loading code into the kernel */
	RULE_PROGRAMS,	/* reaching into other programs, and stopping those of the system */
	RULE_KEYBOARD,	/* listening to the keyboard, or typing */
	RULE_BPF,	/* the system call this guard is made of */
	RULE_ROOT,	/* rights that nobody gave it */
	RULES,
};

/* What was done to it. */
enum act {
	ACT_READ = 1 << 0,
	ACT_WRITE = 1 << 1,   /* the contents of something that is there */
	ACT_CREATE = 1 << 2,
	ACT_REMOVE = 1 << 3,
	ACT_MOVE = 1 << 4,    /* another name or place, or one more */
	ACT_MODE = 1 << 5,    /* owner or permissions */
	ACT_CONNECT = 1 << 6,
	ACT_MOUNT = 1 << 7,
	ACT_LOAD = 1 << 8,
	ACT_ATTACH = 1 << 9,
	ACT_CALL = 1 << 10,
	ACT_BECOME = 1 << 11,
	ACT_STOP = 1 << 12,
};

enum verdict {
	SEEN,	 /* only written down */
	REFUSED,
	EXCEPTED, /* on the list, but the person allowed it for a while */
};

/* What a name means. The table of names comes from internal/rules. */
enum tag {
	TAG_ETC = 1,
	TAG_VAR,
	TAG_LIB,
	TAG_HALE,
	TAG_ACCOUNT,	 /* shadow, sudoers and their kind, in etc */
	TAG_APPROVE,	 /* the socket of the approval screen, in /run/hale */
	TAG_SSH,	 /* a folder in which every file is a private key ... */
	TAG_PUBLIC,	 /* ... but these */
	TAG_BROWSER,	 /* the folder of a browser, in which ... */
	TAG_SECRET,	 /* ... these files hold passwords or sessions */
	TAG_WALLET,	 /* a folder in which every file that not everybody can read holds passwords */
	TAG_BSG,	 /* /dev/bsg: disks as raw devices, once more */
	TAG_TRUST,	 /* who is who and who may do what, in etc: open to read, not to change */
	TAG_HOSTKEY,	 /* the private keys of the computer itself */
};

#define PROGRAM_SIZE 256 /* powers of two */
#define OBJECT_SIZE 512

/* One line for the service. The texts are written from the end of their field towards its beginning:
 * a path is read from the file up to the root. */
struct event {
	char program[PROGRAM_SIZE];
	char object[OBJECT_SIZE];
	/* The fields below also take what the checker of the kernel believes could be written past the
	 * end of a text. It never is. */
	__u64 time; /* ns since the start of the computer, asleep or not */
	__u32 pid;
	__u32 uid; /* of the person the assistant works for */
	__u32 act;
	__u32 number; /* of a device, a system call, a module kind; the protocol of a connection */
	__u16 program_at;
	__u16 object_at;
	__u8 kind;
	__u8 rule;
	__u8 verdict;
	__u8 family;
	__u16 port;
	__u16 unused;
	__u8 address[16];
	char comm[16];
	char slack[OBJECT_SIZE / 2 - 68];
};

/* The assistant, as far as a thread belongs to it. */
struct mark {
	__u64 caps; /* the rights it had when it was recognised; they can only shrink */
	__u32 uid;
	__u32 root; /* it was root then */
};

struct name { char s[32]; };
struct place { __u64 ino; __u32 dev; __u32 unused; };
struct tree { __u32 rule; __u32 generation; }; /* generation 0: any */
struct leave { __u32 rule; __u32 uid; };
struct settings { __u32 enforce; };
struct budget { __u64 second; __u64 used; };

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct mark);
} marks SEC(".maps");

/* Whether a control group is the assistant's: 1 yes, 2 no. Names of groups never change. */
struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} groups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct settings);
} settings SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct name);
	__type(value, __u32);
} names SEC(".maps");

/* Folders by their number, with everything below them: /boot and the EFI partition. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct place);
	__type(value, struct tree);
} trees SEC(".maps");

/* Exceptions the person made, and until when. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct leave);
	__type(value, __u64);
} leaves SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* How much of each kind goes to the service in one second, and what did not. One kind cannot take the
 * place of another: kinds first, then rules. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KINDS + RULES);
	__type(key, __u32);
	__type(value, struct budget);
} budgets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KINDS + RULES);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");
