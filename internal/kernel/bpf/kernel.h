/* The few pieces of the kernel that the guard looks at.
 *
 * Only the names of the fields count here. Where they lie in memory is filled in when the programs are
 * loaded, from the description every kernel brings along (/sys/kernel/btf/vmlinux). So one build works
 * with every kernel, and needs neither its headers nor libbpf. */
#pragma once

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef _Bool bool;
#define true 1
#define false 0
#define NULL ((void *)0)

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
#define unlikely(x) __builtin_expect(!!(x), 0)

/* How maps are described to the loader. */
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
enum {
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_RINGBUF = 27,
	BPF_MAP_TYPE_TASK_STORAGE = 29,
	BPF_MAP_TYPE_CGRP_STORAGE = 32,
};
#define BPF_F_NO_PREALLOC 1
#define BPF_LOCAL_STORAGE_GET_F_CREATE 1

/* Types and enums are not looked up by offset, so their values may be used directly: they are part of
 * the interface to programs (errno, open modes, file modes) or checked in the tests. */
#define EPERM 1
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define S_IFDIR 0040000
#define S_IFSOCK 0140000
#define S_IFCHR 0020000
#define S_ISUID 0004000
#define S_ISGID 0002000
#define S_IWGRP 00020
#define S_IWOTH 00002
#define S_IROTH 00004
#define S_ISVTX 0001000
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_CREATED 0x100000
#define PTRACE_MODE_ATTACH 0x02
#define PTRACE_MODE_REALCREDS 0x10
#define AF_INET 2
#define AF_INET6 10
#define PROC_SUPER_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define CGROUP2_SUPER_MAGIC 0x63677270
#define SELINUX_MAGIC 0xf97cff8c
#define TMPFS_MAGIC 0x01021994
#define EFIVARFS_MAGIC 0xde5e81e4
#define DEBUGFS_MAGIC 0x64626720
#define TRACEFS_MAGIC 0x74726163
#define SECURITYFS_MAGIC 0x73636673
#define BPF_FS_MAGIC 0xcafe4a11
#define BINFMTFS_MAGIC 0x42494e4d
#define CONFIGFS_MAGIC 0x62656570
#define DCACHE_DISCONNECTED 32
#define SB_NOUSER (1U << 31)

struct task_struct;
struct cgroup;

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static long (*bpf_send_signal)(__u32 sig) = (void *)109;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *from) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *from) = (void *)115;
static __u64 (*bpf_ktime_get_boot_ns)(void) = (void *)125;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void *(*bpf_task_storage_get)(void *map, struct task_struct *task, void *value, __u64 flags) = (void *)156;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)158;
static long (*bpf_loop)(__u32 times, void *step, void *context, __u64 flags) = (void *)181;
static void *(*bpf_cgrp_storage_get)(void *map, struct cgroup *cgroup, void *value, __u64 flags) = (void *)210;

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

typedef struct { __u32 val; } kuid_t;
typedef struct { __u64 val; } kernel_cap_t;

struct qstr { __u32 len; const unsigned char *name; };

struct super_block {
	__u32 s_dev;
	unsigned long s_flags, s_magic;
	struct dentry *s_root;
	struct block_device *s_bdev;
	char s_id[32];
};

struct inode {
	__u16 i_mode;
	kuid_t i_uid;
	struct super_block *i_sb;
	__u64 i_ino;
	__u32 i_rdev;
	__u32 i_generation;
};

struct dentry {
	__u32 d_flags;
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
	struct super_block *d_sb;
	void *d_fsdata; /* of a terminal in /dev/pts: its tty_struct */
};

struct vfsmount { struct dentry *mnt_root; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { struct path f_path; struct inode *f_inode; __u32 f_mode; };

struct user_namespace { int level; };
struct cred { kuid_t uid, euid; kernel_cap_t cap_effective; struct user_namespace *user_ns; };

struct kernfs_node { const char *name; };
struct cgroup_subsys_state { struct cgroup_subsys_state *parent; };
struct cgroup { struct cgroup_subsys_state self; struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };

struct mm_struct { struct file *exe_file; };
struct task_struct {
	int pid, tgid;
	struct mm_struct *mm;
	const struct cred *real_cred, *cred; /* what it has, and what it uses at this moment */
	struct css_set *cgroups;
	char comm[16];
};

struct upid { int nr; };
struct pid { struct upid numbers[1]; };
struct tty_struct { struct { struct pid *session; } ctrl; };

struct linux_binprm { struct file *file; struct cred *cred; const char *filename; };
struct sock { __u16 sk_protocol; };
struct socket { struct sock *sk; };
struct bpf_iter__task { struct bpf_iter_meta *meta; struct task_struct *task; };

#pragma clang attribute pop

extern struct task_struct *bpf_task_from_pid(int pid) SEC(".ksyms");
extern void bpf_task_release(struct task_struct *task) SEC(".ksyms");

/* Reads one field through a pointer the kernel does not vouch for. A bad pointer gives zeros. */
#define PEEK(from, field)                                                                          \
	({                                                                                         \
		typeof(({ (from)->field; })) __v; /* without a const */                            \
		bpf_probe_read_kernel(&__v, sizeof(__v), &(from)->field);                          \
		__v;                                                                               \
	})

/* A pointer as a mere number, for a function that is checked on its own. */
#define NUMBER(pointer)                                                                            \
	({                                                                                         \
		const void *__p = (pointer);                                                       \
		__u64 __n;                                                                         \
		bpf_probe_read_kernel(&__n, sizeof(__n), &__p);                                    \
		__n;                                                                               \
	})

/* The place of a field, counted from the beginning of the structure. */
#define OFFSET(type, field) __builtin_preserve_field_info(((type *)0)->field, 0)
