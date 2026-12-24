/* Who is the assistant: everything in the control group of memo.service or memo.slice, of any person.
 *
 * It is written on the thread as soon as it enters the group and handed on to everything it starts. So it
 * stays with a program that is moved to another group later (a container, systemd-run --scope, a write to
 * cgroup.procs), and everybody else costs one look at an empty pointer. */
#pragma once
#include "guard.h"

static __always_inline struct mark *mark_of(struct task_struct *task)
{
	return bpf_task_storage_get(&marks, task, NULL, 0);
}

static __always_inline struct mark *assistant(void)
{
	return mark_of(bpf_get_current_task_btf());
}

/* Whether a file system does something for it on another file system, with the rights of whoever mounted it.
 * Under the whole system of Hale lies such a file system (composefs, which is an overlay), so this happens
 * whenever a program is started. The rights that a task has are in real_cred all the time. */
static __always_inline bool on_behalf(void)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return task->cred != task->real_cred;
}

/* Looks at the names of a group and of those above it. A group begins with its own cgroup_subsys_state,
 * whose parent is that of the group above. */
__noinline __u32 named_memo(__u64 number)
{
	const struct cgroup *group = (const struct cgroup *)number;

	for (int i = 0; i < 12 && group; i++) {
		char name[16] __attribute__((aligned(8))) = {};

		bpf_probe_read_kernel_str(name, sizeof(name), PEEK(PEEK(group, kn), name));
		if (!__builtin_memcmp(name, "memo.service\0\0\0", 16) || !__builtin_memcmp(name, "memo.slice\0\0\0\0\0", 16))
			return 1;
		group = (const struct cgroup *)PEEK(&group->self, parent);
	}
	return 0;
}

static __noinline bool is_memo(struct cgroup *group)
{
	__u32 *known;

	if (!group)
		return false;
	known = bpf_cgrp_storage_get(&groups, group, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (known && *known)
		return *known == 1;
	bool memo = named_memo(NUMBER(group));

	if (known)
		*known = memo ? 1 : 2;
	return memo;
}

static __always_inline bool in_memo(struct task_struct *task)
{
	struct css_set *set = task->cgroups;

	return set && is_memo(set->dfl_cgrp);
}

/* Capabilities that count for the whole computer, not only in a namespace of its own. */
static __always_inline __u64 caps_of(const struct cred *cred)
{
	struct user_namespace *ns = cred->user_ns;

	return ns && ns->level == 0 ? cred->cap_effective.val : 0;
}

static __always_inline void recognise(struct task_struct *task)
{
	const struct cred *cred = task->real_cred;
	struct mark mark = {};

	if (!cred)
		return;
	mark.uid = cred->uid.val;
	mark.root = cred->euid.val == 0;
	mark.caps = caps_of(cred);
	bpf_task_storage_get(&marks, task, &mark, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/* The service manager is root until the last moment before it becomes the person. */
static __always_inline void settle(struct mark *mark, const struct cred *cred)
{
	if (!cred || !cred->euid.val)
		return;
	if (mark->root) {
		mark->root = 0;
		mark->uid = cred->uid.val;
	}
	mark->caps &= caps_of(cred);
}

/* Whether it has rights now that it did not have when it was recognised. */
static __always_inline bool has_risen(const struct mark *mark, const struct cred *cred)
{
	if (mark->root || !cred)
		return false;
	return !cred->euid.val || (caps_of(cred) & ~mark->caps);
}
