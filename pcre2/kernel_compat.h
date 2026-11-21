/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef KPCRE_KERNEL_COMPAT_H
#define KPCRE_KERNEL_COMPAT_H
#include <linux/ctype.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task_stack.h>
#else
#include <linux/sched.h>
#endif
#include "libc.h"

/* On an IRQ stack the task's stack boundary does not apply. Bound the
 * distance from the outer frame as well as the remaining task stack. */
static inline bool kpcre_stack_low(const void *outer)
{
	unsigned long sp = (unsigned long)&sp;
	unsigned long start = (unsigned long)outer;
	unsigned long end = (unsigned long)end_of_stack(current);

	if (object_is_on_stack((void *)sp) &&
	    (sp > end ? sp - end : end - sp) < THREAD_SIZE / 4)
		return true;
	return (sp > start ? sp - start : start - sp) > THREAD_SIZE / 4;
}

#undef UINT32_MAX
#define UINT32_MAX __UINT32_MAX__
#define INT64_MAX __INT64_MAX__
#define PCRE2_FALLTHROUGH __attribute__((__fallthrough__));

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define KPCRE_KERNEL_EXEC 1
void kpcre_jit_exec_init(void);
#endif
#endif
