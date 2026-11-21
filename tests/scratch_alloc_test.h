/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef KPCRE_SCRATCH_ALLOC_TEST_H
#define KPCRE_SCRATCH_ALLOC_TEST_H

#include <assert.h>
#include <stdbool.h>
extern unsigned int scratch_fpu_depth, scratch_fpu_entries;
extern bool scratch_fpu_usable;
#define irq_fpu_usable() scratch_fpu_usable
#define kernel_fpu_begin() do { assert(scratch_fpu_depth++ == 0); scratch_fpu_entries++; } while (0)
#define kernel_fpu_end() do { assert(--scratch_fpu_depth == 0); } while (0)

#endif
