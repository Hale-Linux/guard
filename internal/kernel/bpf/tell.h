/* What comes of it: a line for the service, and whether it is refused. */
#pragma once
#include "guard.h"
#include "who.h"
#include "what.h"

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
