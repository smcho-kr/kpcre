/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdlib.h>
#include <stdio.h>
#include "pcre2.h"
#include "scratch_alloc_test.h"

unsigned int scratch_fpu_depth, scratch_fpu_entries;
bool scratch_fpu_usable = true;
static int attempts, fail_at, live, callout_error;

static void *allocate(size_t size, void *unused)
{
	void *ptr;

	assert(!scratch_fpu_depth);
	if (++attempts == fail_at)
		return NULL;
	ptr = malloc(size);
	assert(ptr);
	live++;
	return ptr;
}

static void release(void *ptr, void *unused)
{
	assert(!scratch_fpu_depth);
	if (ptr)
		live--;
	free(ptr);
}

static int callout(pcre2_callout_block *block, void *unused)
{
	assert(scratch_fpu_depth == 1);
	return callout_error;
}

int main(void)
{
	pcre2_general_context *gc = pcre2_general_context_create(allocate, release, NULL);
	pcre2_compile_context *cc = pcre2_compile_context_create(gc);
	pcre2_match_context *mc = pcre2_match_context_create(gc);
	pcre2_match_data *md = pcre2_match_data_create(4, gc);
	pcre2_jit_stack *stack = pcre2_jit_stack_create(32768, 32768, gc);
	PCRE2_SPTR pattern = (PCRE2_SPTR)"^(?<letter>a)+(?C)$";
	PCRE2_SPTR subject = (PCRE2_SPTR)"aaa";
	PCRE2_SIZE offset;
	pcre2_code *code;
	int error, workspace[1000];
	int baseline = live;

	assert(gc && cc && mc && md && stack);
	for (int i = 1; ; i++) {
		attempts = 0;
		fail_at = i;
		code = pcre2_compile(pattern, PCRE2_ZERO_TERMINATED, 0, &error, &offset, cc);
		if (code)
			break;
		assert(error == PCRE2_ERROR_HEAP_FAILED && live == baseline);
	}
	fail_at = 0;
	assert(!pcre2_compile((PCRE2_SPTR)"(", 1, 0, &error, &offset, cc));
	assert(pcre2_jit_compile(code, PCRE2_JIT_COMPLETE) == 0);
	assert(pcre2_set_callout(mc, callout, NULL) == 0);

	fail_at = attempts + 1;
	assert(pcre2_jit_match(code, subject, 3, 0, 0, md, mc) == PCRE2_ERROR_NOMEMORY);
	assert(!scratch_fpu_entries);
	fail_at = 0;
	for (int supplied = 0; supplied <= 1; supplied++) {
		unsigned int entries = scratch_fpu_entries;
		baseline = live;
		pcre2_jit_stack_assign(mc, NULL, supplied ? stack : NULL);
		scratch_fpu_usable = false;
		assert(pcre2_jit_match(code, subject, 3, 0, 0, md, mc) == PCRE2_ERROR_JIT_BADOPTION);
		assert(scratch_fpu_entries == entries && !scratch_fpu_depth && live == baseline);
		scratch_fpu_usable = true;
		callout_error = 0;
		assert(pcre2_jit_match(code, subject, 3, 0, 0, md, mc) == 2);
		assert(pcre2_jit_match(code, (PCRE2_SPTR)"b", 1, 0, 0, md, mc) == PCRE2_ERROR_NOMATCH);
		callout_error = PCRE2_ERROR_CALLOUT;
		assert(pcre2_match(code, subject, 3, 0, 0, md, mc) == PCRE2_ERROR_CALLOUT);
		assert(scratch_fpu_entries == entries + 3 && !scratch_fpu_depth && live == baseline);
	}
	scratch_fpu_usable = false;
	assert(pcre2_match(code, subject, 3, 0, 0, md, NULL) == 2);
	scratch_fpu_usable = true;
	pcre2_code_free(code);

	code = pcre2_compile((PCRE2_SPTR)"^(?=a)a$", PCRE2_ZERO_TERMINATED, 0, &error, &offset, cc);
	assert(code);
	baseline = live;
	fail_at = attempts + 1;
	assert(pcre2_dfa_match(code, subject, 1, 0, 0, md, NULL, workspace, 1000) == PCRE2_ERROR_NOMEMORY);
	fail_at = 0;
	assert(pcre2_dfa_match(code, subject, 1, 0, 0, md, NULL, workspace, 1000) == 1);
	assert(live == baseline);
	pcre2_code_free(code);
	pcre2_jit_stack_free(stack);
	pcre2_match_data_free(md);
	pcre2_match_context_free(mc);
	pcre2_compile_context_free(cc);
	pcre2_general_context_free(gc);
	assert(!live);
	puts("PASS: compile/DFA scratch ownership and JIT FPU entry/exit on both stacks");
	return 0;
}
