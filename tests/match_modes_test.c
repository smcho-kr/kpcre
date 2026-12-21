#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "pcre2.h"
static void w(PCRE2_UCHAR *out,const char *in) {
  do { *out++=(unsigned char)*in; } while (*in++);
}
int main(void) {
  PCRE2_UCHAR pattern[64], subject[64], version[64];
  int err; PCRE2_SIZE where;
  w(pattern,"\\Aab[0-9]+c\\z");
  assert(pcre2_config(PCRE2_CONFIG_VERSION,version)>0);
  for (size_t i=0;version[i];i++) putchar(version[i]);
  pcre2_code *re=pcre2_compile(pattern,PCRE2_ZERO_TERMINATED,0,&err,&where,NULL);
  assert(re);
  pcre2_match_data *a=pcre2_match_data_create_from_pattern(re,NULL);
  pcre2_match_data *b=pcre2_match_data_create_from_pattern(re,NULL);
  assert(a&&b);
  assert(pcre2_jit_compile(re,PCRE2_JIT_COMPLETE)==0);
  size_t jitsize=0;
  assert(pcre2_pattern_info(re,PCRE2_INFO_JITSIZE,&jitsize)==0 && jitsize>0);
  const char *cases[]={"ab123c","ab0c","abxc","xab12c","ab12cx","abc"};
  for (size_t i=0;i<sizeof(cases)/sizeof(*cases);i++) {
    size_t n=strlen(cases[i]); w(subject,cases[i]);
    int r=pcre2_match(re,subject,n,0,PCRE2_NO_JIT,a,NULL);
    int j=pcre2_jit_match(re,subject,n,0,0,b,NULL);
    assert(r==j && r==(i<2?1:PCRE2_ERROR_NOMATCH));
    if (i<2) {
      PCRE2_SIZE *u=pcre2_get_ovector_pointer(a),*v=pcre2_get_ovector_pointer(b);
      assert(u[0]==0&&v[0]==0&&u[1]==n&&v[1]==n);
    }
  }
  pcre2_match_data_free(a);pcre2_match_data_free(b);pcre2_code_free(re);
  printf(" width=%d PASS 6 cases / modes and offsets\n",PCRE2_CODE_UNIT_WIDTH);
}
