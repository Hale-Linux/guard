/* The guard: watches what the assistant does and keeps it away from a short list of things.
 *
 * Every program begins by asking whether the assistant is doing this. For everybody else it ends there. */
#include "guard.h"
#include "who.h"
#include "what.h"

/* The kernel only takes programs for its security hooks that are under this license. */
char terms[] SEC("license") = "GPL";

/* Each check exists twice: called by the security modules, where it can refuse, and as an onlooker for
 * kernels on which the security module "bpf" is not switched on. The service loads one of the two. */
#define CHECK(hook, args)                                                                          \
	static __always_inline int on_##hook(__u64 *ctx);                                          \
	SEC("lsm/" #hook) int guard_##hook(__u64 *ctx)                                             \
	{                                                                                          \
		int before = (int)ctx[args];                                                       \
                                                                                                   \
		return before ? before : on_##hook(ctx);                                           \
	}                                                                                          \
	SEC("fentry/security_" #hook) int watch_##hook(__u64 *ctx)                                 \
	{                                                                                          \
		on_##hook(ctx);                                                                    \
		return 0;                                                                          \
	}                                                                                          \
	static __always_inline int on_##hook(__u64 *ctx)

/* ---- telling the service ---- */

static __always_inline void count_lost(__u32 slot)
{
	__u64 *n = bpf_map_lookup_elem(&lost, &slot);

	if (n)
		__sync_fetch_and_add(n, 1);
}

/* A line for the service, unless there were too many of this kind in the last second. */
static __always_inline struct event *line(const struct mark *mark, __u32 kind, __u32 rule, __u32 act)
{
	__u32 slot = rule ? KINDS + rule : kind;
	__u64 now = bpf_ktime_get_boot_ns();
	struct budget *budget;
	struct event *e;

	if (slot >= KINDS + RULES)
		return NULL;
	budget = bpf_map_lookup_elem(&budgets, &slot);
	if (!budget)
		return NULL;
	if (now - budget->second > 1000000000ULL) {
		budget->second = now;
		budget->used = 0;
	}
	if (budget->used >= 64) {
		count_lost(slot);
		return NULL;
	}
	__sync_fetch_and_add(&budget->used, 1);
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(slot);
		return NULL;
	}
	__builtin_memset(&e->time, 0, sizeof(*e) - __builtin_offsetof(struct event, time));
	e->time = now;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = mark->uid;
	e->kind = kind;
	e->rule = rule;
	e->act = act;
	e->program_at = PROGRAM_SIZE;
	e->object_at = OBJECT_SIZE;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	return e;
}

static __always_inline void add_object(struct event *e, const struct vfsmount *mnt, const struct dentry *entry)
{
	spell(e, mnt, entry, false);
}

/* The file that a task runs. */
static __always_inline const struct file *file_of(const struct task_struct *task)
{
	const struct mm_struct *mm = PEEK(task, mm);

	return mm ? PEEK(mm, exe_file) : NULL;
}

/* A short text that is not a path. */
static __always_inline void add_words(struct event *e, const char *text)
{
	long n = bpf_probe_read_kernel_str(e->object, OBJECT_SIZE, text);

	e->object_at = n > 0 ? 0 : OBJECT_SIZE;
}

/* A function of its own, so that the description of `struct event` gets into the compiled programs: the tests
 * of the service read it. */
static __noinline void send(struct event *e)
{
	const struct file *exe = file_of(bpf_get_current_task_btf());

	if (exe)
		spell(e, PEEK(exe, f_path.mnt), PEEK(exe, f_path.dentry), true);
	bpf_ringbuf_submit(e, 0);
}

/* ---- deciding ---- */

static __always_inline __u32 verdict_on(const struct mark *mark, __u32 rule)
{
	struct leave key = {.rule = rule, .uid = mark->uid};
	__u32 zero = 0;
	struct settings *now = bpf_map_lookup_elem(&settings, &zero);
	__u64 *until;

	if (!now || !now->enforce)
		return SEEN;
	until = bpf_map_lookup_elem(&leaves, &key);
	return until && bpf_ktime_get_boot_ns() < *until ? EXCEPTED : REFUSED;
}

static __always_inline int answer(__u32 verdict)
{
	return verdict == REFUSED ? -EPERM : 0;
}

/* It has rights that nobody gave it: something in the system has been broken. From here on it gets
 * nothing at all, and when the guard may refuse, it ends. */
static __noinline int outlaw(const struct mark *mark)
{
	__u32 verdict = verdict_on(mark, RULE_ROOT);
	struct event *e = line(mark, KIND_LIST, RULE_ROOT, ACT_BECOME);

	if (e) {
		e->verdict = verdict;
		send(e);
	}
	if (verdict == REFUSED)
		bpf_send_signal(9);
	return answer(verdict);
}

/* Something on the list that lies in a folder. */
static __noinline int judge(struct mark *mark, __u32 rule, __u32 act, const struct vfsmount *mnt, struct dentry *entry)
{
	__u32 verdict = verdict_on(mark, rule);
	struct event *e = line(mark, KIND_LIST, rule, act);

	if (e) {
		e->verdict = verdict;
		add_object(e, mnt, entry);
		send(e);
	}
	return answer(verdict);
}

#define ASSISTANT(mark)                                                                            \
	struct mark *mark = assistant();                                                           \
	if (!mark)                                                                                 \
		return 0;                                                                          \
	if (unlikely(has_risen(mark, bpf_get_current_task_btf()->real_cred)))                      \
		return outlaw(mark)

/* ---- files ---- */

/* File systems that only look like files, and those that only the kernel uses: in one of these lie the
 * descriptors of processes, which every program opens that starts others. */
static __always_inline bool is_unreal(const struct inode *inode)
{
	unsigned long magic = inode->i_sb->s_magic;

	return magic == PROC_SUPER_MAGIC || magic == SYSFS_MAGIC || magic == CGROUP2_SUPER_MAGIC || magic == SELINUX_MAGIC ||
	       (inode->i_sb->s_flags & SB_NOUSER);
}

/* The person's own data is what belongs to the person, wherever it lies, and what is in folders for
 * everybody, such as /tmp. */
static __always_inline bool is_own(const struct mark *mark, const struct inode *inode)
{
	if (!inode)
		return true;
	return inode->i_uid.val == mark->uid || ((inode->i_mode & S_IFMT) == S_IFDIR && (inode->i_mode & S_ISVTX));
}

static __noinline int change(struct mark *mark, __u32 act, const struct vfsmount *mnt, struct dentry *entry)
{
	struct event *e = line(mark, KIND_CHANGE, RULE_NONE, act);

	if (e) {
		add_object(e, mnt, entry);
		send(e);
	}
	return 0;
}

CHECK(file_open, 1)
{
	struct file *file = (struct file *)ctx[0];
	const struct inode *inode;
	struct dentry *entry;
	__u32 act = 0, rule;

	ASSISTANT(mark);
	inode = file->f_inode;
	if (!inode || (inode->i_mode & S_IFMT) == S_IFDIR)
		return 0; /* the names in a folder are no secret */
	if (file->f_mode & FMODE_CREATED)
		act = ACT_CREATE;
	else if (file->f_mode & FMODE_WRITE)
		act = ACT_WRITE | (file->f_mode & FMODE_READ ? ACT_READ : 0);
	else
		act = ACT_READ;
	entry = file->f_path.dentry;
	rule = rule_of(NUMBER(entry), act);
	if (rule)
		return judge(mark, rule, act, file->f_path.mnt, entry);
	if ((act & (ACT_WRITE | ACT_CREATE)) && (inode->i_mode & S_IFMT) == S_IFREG && !on_behalf() && !is_own(mark, inode) && !is_unreal(inode))
		return change(mark, act & ~ACT_READ, file->f_path.mnt, entry);
	return 0;
}

/* A file that another program has opened and hands over: through a socket, or taken out of it. A terminal is
 * only given away by the one who sits in it, to a program that is to go on there (tmux). */
CHECK(file_receive, 1)
{
	struct file *file = (struct file *)ctx[0];
	const struct inode *inode;
	__u32 act, rule;

	ASSISTANT(mark);
	inode = file->f_inode;
	act = (file->f_mode & FMODE_READ ? ACT_READ : 0) | (file->f_mode & FMODE_WRITE ? ACT_WRITE : 0);
	if (!act || !inode || (inode->i_mode & S_IFMT) == S_IFDIR || is_terminal(inode->i_mode, inode->i_rdev))
		return 0;
	rule = rule_of(NUMBER(file->f_path.dentry), act);
	return rule ? judge(mark, rule, act, file->f_path.mnt, file->f_path.dentry) : 0;
}

/* Something that is there already is cut, or gets another owner or other permissions. */
static __always_inline int on_object(const struct path *path, __u32 act)
{
	struct dentry *entry;
	const struct inode *inode;
	__u32 rule;

	ASSISTANT(mark);
	entry = path->dentry;
	inode = entry->d_inode;
	rule = rule_of(NUMBER(entry), act);
	if (rule)
		return judge(mark, rule, act, path->mnt, entry);
	return !inode || is_own(mark, inode) || is_unreal(inode) ? 0 : change(mark, act, path->mnt, entry);
}

/* An entry of a folder comes or goes. */
static __always_inline int on_entry(const struct path *dir, struct dentry *entry, __u32 act)
{
	const struct inode *folder;
	__u32 rule;

	ASSISTANT(mark);
	folder = dir->dentry->d_inode;
	rule = rule_of(NUMBER(entry), act);
	if (rule)
		return judge(mark, rule, act, dir->mnt, entry);
	return !folder || is_own(mark, folder) || is_unreal(folder) ? 0 : change(mark, act, dir->mnt, entry);
}

CHECK(path_truncate, 1) { return on_object((const struct path *)ctx[0], ACT_WRITE); }
CHECK(path_chmod, 2) { return on_object((const struct path *)ctx[0], ACT_MODE); }
CHECK(path_chown, 3) { return on_object((const struct path *)ctx[0], ACT_MODE); }
CHECK(path_unlink, 2) { return on_entry((const struct path *)ctx[0], (struct dentry *)ctx[1], ACT_REMOVE); }
CHECK(path_rmdir, 2) { return on_entry((const struct path *)ctx[0], (struct dentry *)ctx[1], ACT_REMOVE); }
CHECK(path_mkdir, 3) { return on_entry((const struct path *)ctx[0], (struct dentry *)ctx[1], ACT_CREATE); }
CHECK(path_symlink, 3) { return on_entry((const struct path *)ctx[0], (struct dentry *)ctx[1], ACT_CREATE); }

/* A second name for something would get around its first one. */
CHECK(path_link, 3)
{
	int no = on_entry((const struct path *)ctx[1], (struct dentry *)ctx[0], ACT_MOVE);

	return no ? no : on_entry((const struct path *)ctx[1], (struct dentry *)ctx[2], ACT_CREATE);
}

/* Moving something over something else replaces that. */
CHECK(path_rename, 5)
{
	struct dentry *target = (struct dentry *)ctx[3];
	int no = on_entry((const struct path *)ctx[0], (struct dentry *)ctx[1], ACT_MOVE);

	return no ? no : on_entry((const struct path *)ctx[2], target, target->d_inode ? ACT_MOVE : ACT_CREATE);
}

/* The same once more for what a file system does below itself. In an overlay over a folder the names above the
 * folder are missing, so only here it shows what is moved. */
static __always_inline int on_name(struct dentry *entry, __u32 act)
{
	__u32 rule;

	ASSISTANT(mark);
	if (!on_behalf())
		return 0;
	rule = rule_of(NUMBER(entry), act);
	return rule ? judge(mark, rule, act, NULL, entry) : 0;
}

CHECK(inode_unlink, 2) { return on_name((struct dentry *)ctx[1], ACT_REMOVE); }
CHECK(inode_link, 3) { return on_name((struct dentry *)ctx[0], ACT_MOVE); }
CHECK(inode_rename, 4)
{
	struct dentry *target = (struct dentry *)ctx[3];
	int no = on_name((struct dentry *)ctx[1], ACT_MOVE);

	return no ? no : on_name(target, target->d_inode ? ACT_MOVE : ACT_CREATE);
}

/* Making a device is as good as having it. */
CHECK(path_mknod, 4)
{
	const struct path *dir = (const struct path *)ctx[0];
	struct dentry *entry = (struct dentry *)ctx[1];
	__u32 mode = ctx[2], dev = ctx[3], rule;

	ASSISTANT(mark);
	/* Here the number has the form that programs use. */
	rule = rule_of_device(NUMBER(entry), mode, ((dev & 0xfff00) << 12) | (dev & 0xff) | ((dev >> 12) & 0xfff00), ACT_CREATE);
	if (rule)
		return judge(mark, rule, ACT_CREATE, dir->mnt, entry);
	return on_entry(dir, entry, ACT_CREATE);
}

CHECK(sb_kern_mount, 1)
{
	const struct super_block *sb = (const struct super_block *)ctx[0];
	struct event *e;
	__u32 verdict;

	ASSISTANT(mark);
	if (!sb->s_bdev)
		return 0;
	verdict = verdict_on(mark, RULE_DISKS);
	e = line(mark, KIND_LIST, RULE_DISKS, ACT_MOUNT);
	if (e) {
		e->verdict = verdict;
		add_words(e, sb->s_id);
		send(e);
	}
	return answer(verdict);
}

/* What is mounted over a folder takes its place. In namespaces of its own that concerns nobody else. */
static __always_inline int on_mount(const struct path *at)
{
	const struct cred *cred;
	__u32 rule;

	ASSISTANT(mark);
	cred = bpf_get_current_task_btf()->real_cred;
	if (!cred || !cred->user_ns || cred->user_ns->level)
		return 0;
	rule = rule_of(NUMBER(at->dentry), ACT_MOVE);
	return rule ? judge(mark, rule, ACT_MOUNT, at->mnt, at->dentry) : 0;
}

CHECK(sb_mount, 5) { return on_mount((const struct path *)ctx[1]); }
CHECK(move_mount, 2) { return on_mount((const struct path *)ctx[1]); }

/* ---- sockets ---- */

CHECK(unix_find, 3)
{
	const struct path *path = (const struct path *)ctx[0];
	__u32 rule;

	ASSISTANT(mark);
	rule = rule_of(NUMBER(path->dentry), ACT_CONNECT);
	return rule ? judge(mark, rule, ACT_CONNECT, path->mnt, path->dentry) : 0;
}

CHECK(socket_connect, 3)
{
	const struct socket *socket = (const struct socket *)ctx[0];
	const void *address = (const void *)ctx[1];
	struct { __u16 family; __u16 port; __u8 four[4]; __u8 six[16]; } to = {};
	const struct sock *sock;
	struct event *e;

	ASSISTANT(mark);
	bpf_probe_read_kernel(&to, sizeof(to), address);
	if (to.family != AF_INET && to.family != AF_INET6)
		return 0;
	e = line(mark, KIND_CONNECT, RULE_NONE, ACT_CONNECT);
	if (!e)
		return 0;
	e->family = to.family;
	e->port = __builtin_bswap16(to.port);
	if (to.family == AF_INET)
		__builtin_memcpy(e->address, to.four, sizeof(to.four));
	else
		__builtin_memcpy(e->address, to.six, sizeof(to.six));
	sock = PEEK(socket, sk);
	e->number = sock ? PEEK(sock, sk_protocol) : 0;
	send(e);
	return 0;
}

/* ---- other programs, the kernel ---- */

/* What is on the list and has no path. */
static __always_inline int deed(__u32 rule, __u32 act, __u32 number, struct task_struct *other)
{
	struct event *e;
	__u32 verdict;

	ASSISTANT(mark);
	if (other && mark_of(other))
		return 0; /* its own programs */
	verdict = verdict_on(mark, rule);
	e = line(mark, KIND_LIST, rule, act);
	if (e) {
		e->verdict = verdict;
		e->number = number;
		if (other) {
			const struct file *exe = file_of(other);

			e->number = other->tgid;
			if (exe)
				add_object(e, PEEK(exe, f_path.mnt), PEEK(exe, f_path.dentry));
		}
		send(e);
	}
	return answer(verdict);
}

CHECK(ptrace_access_check, 2)
{
	/* Looking at the state of a program (ps, lsof) is not reaching into it. Those who ask with the rights
	 * they really have are kcmp and perf_event_open, and the latter gets at registers and stack. */
	return ctx[1] & (PTRACE_MODE_ATTACH | PTRACE_MODE_REALCREDS) ? deed(RULE_PROGRAMS, ACT_ATTACH, 0, (struct task_struct *)ctx[0]) : 0;
}

/* Programs of root are what keeps the computer, and this guard, going. Without being root nobody can send
 * them a signal anyway. With rights of its own (the last argument) the signal comes from a driver, and who
 * runs at that moment has nothing to do with it. */
CHECK(task_kill, 4)
{
	struct task_struct *other = (struct task_struct *)ctx[0];
	const struct cred *cred = other->real_cred;
	__u64 rights = NUMBER((const void *)ctx[3]); /* the kernel's checker holds that the pointer itself is never NULL */

	return ctx[2] && !rights && cred && !cred->euid.val ? deed(RULE_PROGRAMS, ACT_STOP, 0, other) : 0;
}

CHECK(bpf, 4)
{
	return (bool)ctx[3] ? 0 : deed(RULE_BPF, ACT_CALL, ctx[0], NULL);
}

/* Modules, kernels to start and rules for the kernel; everything but firmware and certificates. */
static __always_inline bool is_code(__u32 what)
{
	return (what >= 2 && what <= 5) || what == 7;
}

CHECK(kernel_read_file, 3) { return is_code(ctx[1]) ? deed(RULE_KERNEL, ACT_LOAD, ctx[1], NULL) : 0; }
CHECK(kernel_load_data, 2) { return is_code(ctx[0]) ? deed(RULE_KERNEL, ACT_LOAD, ctx[0], NULL) : 0; }

CHECK(kernel_module_request, 1)
{
	struct event *e;

	ASSISTANT(mark);
	e = line(mark, KIND_DRIVER, RULE_NONE, ACT_LOAD);
	if (e) {
		add_words(e, (const char *)ctx[0]);
		send(e);
	}
	return 0;
}

/* ---- rights ---- */

/* Programs like sudo. Under NoNewPrivileges, as memo.service runs, they start and gain nothing. */
CHECK(bprm_creds_from_file, 2)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	const struct file *file = (const struct file *)ctx[1];
	const struct cred *next;
	const struct inode *inode;
	__u32 verdict = SEEN;
	struct event *e;
	bool rises;

	ASSISTANT(mark);
	next = bprm->cred;
	inode = file->f_inode;
	if (mark->root || !next || !inode)
		return 0;
	rises = has_risen(mark, next);
	if (!rises && (inode->i_uid.val || !(inode->i_mode & S_ISUID)))
		return 0;
	if (rises)
		verdict = verdict_on(mark, RULE_ROOT);
	e = line(mark, KIND_RIGHTS, RULE_NONE, ACT_BECOME);
	if (e) {
		e->verdict = verdict;
		e->number = rises;
		add_object(e, PEEK(file, f_path.mnt), PEEK(file, f_path.dentry));
		send(e);
	}
	return answer(verdict);
}

CHECK(task_fix_setuid, 3)
{
	const struct cred *next = (const struct cred *)ctx[0];

	ASSISTANT(mark);
	return has_risen(mark, next) ? outlaw(mark) : 0;
}

/* ---- who is the assistant ---- */

CHECK(task_alloc, 2)
{
	struct mark *mark = assistant(), copy;

	if (mark) {
		copy = *mark;
		bpf_task_storage_get(&marks, (struct task_struct *)ctx[0], &copy, BPF_LOCAL_STORAGE_GET_F_CREATE);
	}
	return 0;
}

/* The service manager starts programs straight in their group. */
SEC("tp_btf/sched_process_fork") int started_in_group(__u64 *ctx)
{
	struct task_struct *child = (struct task_struct *)ctx[1];

	if (!mark_of(child) && in_memo(child))
		recognise(child);
	return 0;
}

SEC("tp_btf/cgroup_attach_task") int moved_to_group(__u64 *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[2];

	if (!mark_of(task) && is_memo((struct cgroup *)ctx[0]))
		recognise(task);
	return 0;
}

/* Runs once for every program there is, when the guard starts after the assistant. */
SEC("iter/task") int already_there(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;

	if (task && !mark_of(task) && in_memo(task))
		recognise(task);
	return 0;
}

SEC("tp_btf/sched_process_exec") int program_started(__u64 *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	struct mark *mark = mark_of(task);
	struct file *file;
	struct event *e;

	if (!mark) {
		if (!in_memo(task))
			return 0;
		recognise(task);
		mark = mark_of(task);
		if (!mark)
			return 0;
	}
	settle(mark, task->real_cred);
	e = line(mark, KIND_START, RULE_NONE, 0);
	if (!e)
		return 0;
	file = bprm->file;
	if (file)
		add_object(e, file->f_path.mnt, file->f_path.dentry);
	/* For a script: the script. Its arguments are nobody's business. */
	if (bpf_probe_read_kernel_str(e->program, PROGRAM_SIZE, bprm->filename) > 0)
		e->program_at = 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
