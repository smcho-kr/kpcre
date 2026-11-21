/*
 * main.c		PCRE kernel module
 *
 * Copyright (C) 2016 Seongmyun Cho <highsky@gmail.com>
 * 
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; version 2 of the License.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 *   
 */


#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "pcre2_internal.h"
#include "pcre2.h"

MODULE_LICENSE("Dual BSD/GPL");
MODULE_AUTHOR("Seongmyun Cho <highsky@gmail.com>");
MODULE_DESCRIPTION("PCRE2 library");

static int __init pcre2_init(void)
{
#if defined(SUPPORT_JIT) && defined(KPCRE_KERNEL_EXEC)
	kpcre_jit_exec_init();
#endif
	return 0;
}

static void __exit pcre2_exit(void) {}

module_init(pcre2_init);
module_exit(pcre2_exit);

EXPORT_SYMBOL(pcre2_callout_enumerate);
EXPORT_SYMBOL(pcre2_code_copy);
EXPORT_SYMBOL(pcre2_code_copy_with_tables);
EXPORT_SYMBOL(pcre2_code_free);
EXPORT_SYMBOL(pcre2_compile);
EXPORT_SYMBOL(pcre2_compile_context_copy);
EXPORT_SYMBOL(pcre2_compile_context_create);
EXPORT_SYMBOL(pcre2_compile_context_free);
EXPORT_SYMBOL(pcre2_config);
EXPORT_SYMBOL(pcre2_convert_context_copy);
EXPORT_SYMBOL(pcre2_convert_context_create);
EXPORT_SYMBOL(pcre2_convert_context_free);
EXPORT_SYMBOL(pcre2_converted_pattern_free);
EXPORT_SYMBOL(pcre2_dfa_match);
EXPORT_SYMBOL(pcre2_general_context_copy);
EXPORT_SYMBOL(pcre2_general_context_create);
EXPORT_SYMBOL(pcre2_general_context_free);
EXPORT_SYMBOL(pcre2_get_bsr);
EXPORT_SYMBOL(pcre2_get_depth_limit);
EXPORT_SYMBOL(pcre2_get_error_message);
EXPORT_SYMBOL(pcre2_get_heap_limit);
EXPORT_SYMBOL(pcre2_get_mark);
EXPORT_SYMBOL(pcre2_get_match_data_heapframes_size);
EXPORT_SYMBOL(pcre2_get_match_data_size);
EXPORT_SYMBOL(pcre2_get_match_limit);
EXPORT_SYMBOL(pcre2_get_max_pattern_length);
EXPORT_SYMBOL(pcre2_get_newline);
EXPORT_SYMBOL(pcre2_get_offset_limit);
EXPORT_SYMBOL(pcre2_get_ovector_count);
EXPORT_SYMBOL(pcre2_get_ovector_pointer);
EXPORT_SYMBOL(pcre2_get_parens_nest_limit);
EXPORT_SYMBOL(pcre2_get_startchar);
EXPORT_SYMBOL(pcre2_get_subject);
EXPORT_SYMBOL(pcre2_jit_compile);
EXPORT_SYMBOL(pcre2_jit_free_unused_memory);
EXPORT_SYMBOL(pcre2_jit_match);
EXPORT_SYMBOL(pcre2_jit_stack_assign);
EXPORT_SYMBOL(pcre2_jit_stack_create);
EXPORT_SYMBOL(pcre2_jit_stack_free);
EXPORT_SYMBOL(pcre2_maketables);
EXPORT_SYMBOL(pcre2_maketables_free);
EXPORT_SYMBOL(pcre2_match);
EXPORT_SYMBOL(pcre2_match_context_copy);
EXPORT_SYMBOL(pcre2_match_context_create);
EXPORT_SYMBOL(pcre2_match_context_free);
EXPORT_SYMBOL(pcre2_match_data_create);
EXPORT_SYMBOL(pcre2_match_data_create_from_pattern);
EXPORT_SYMBOL(pcre2_match_data_free);
EXPORT_SYMBOL(pcre2_next_match);
EXPORT_SYMBOL(pcre2_pattern_convert);
EXPORT_SYMBOL(pcre2_pattern_info);
EXPORT_SYMBOL(pcre2_serialize_decode);
EXPORT_SYMBOL(pcre2_serialize_encode);
EXPORT_SYMBOL(pcre2_serialize_free);
EXPORT_SYMBOL(pcre2_serialize_get_number_of_codes);
EXPORT_SYMBOL(pcre2_set_bsr);
EXPORT_SYMBOL(pcre2_set_callout);
EXPORT_SYMBOL(pcre2_set_character_tables);
EXPORT_SYMBOL(pcre2_set_compile_extra_options);
EXPORT_SYMBOL(pcre2_set_compile_recursion_guard);
EXPORT_SYMBOL(pcre2_set_depth_limit);
EXPORT_SYMBOL(pcre2_set_glob_escape);
EXPORT_SYMBOL(pcre2_set_glob_separator);
EXPORT_SYMBOL(pcre2_set_heap_limit);
EXPORT_SYMBOL(pcre2_set_match_limit);
EXPORT_SYMBOL(pcre2_set_max_pattern_compiled_length);
EXPORT_SYMBOL(pcre2_set_max_pattern_length);
EXPORT_SYMBOL(pcre2_set_max_varlookbehind);
EXPORT_SYMBOL(pcre2_set_newline);
EXPORT_SYMBOL(pcre2_set_offset_limit);
EXPORT_SYMBOL(pcre2_set_optimize);
EXPORT_SYMBOL(pcre2_set_parens_nest_limit);
EXPORT_SYMBOL(pcre2_set_recursion_limit);
EXPORT_SYMBOL(pcre2_set_recursion_memory_management);
EXPORT_SYMBOL(pcre2_set_substitute_callout);
EXPORT_SYMBOL(pcre2_set_substitute_case_callout);
EXPORT_SYMBOL(pcre2_substitute);
EXPORT_SYMBOL(pcre2_substring_copy_byname);
EXPORT_SYMBOL(pcre2_substring_copy_bynumber);
EXPORT_SYMBOL(pcre2_substring_free);
EXPORT_SYMBOL(pcre2_substring_get_byname);
EXPORT_SYMBOL(pcre2_substring_get_bynumber);
EXPORT_SYMBOL(pcre2_substring_length_byname);
EXPORT_SYMBOL(pcre2_substring_length_bynumber);
EXPORT_SYMBOL(pcre2_substring_list_free);
EXPORT_SYMBOL(pcre2_substring_list_get);
EXPORT_SYMBOL(pcre2_substring_nametable_scan);
EXPORT_SYMBOL(pcre2_substring_number_from_name);
#if PCRE2_CODE_UNIT_WIDTH == 8
#include "pcre2posix.h"
EXPORT_SYMBOL(pcre2_regcomp);
EXPORT_SYMBOL(pcre2_regexec);
EXPORT_SYMBOL(pcre2_regerror);
EXPORT_SYMBOL(pcre2_regfree);
#endif
