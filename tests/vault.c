#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
struct account { uint32_t id; uint32_t flags; char name[32]; uint64_t balance; struct account *next; };
static struct account *head;
static const unsigned char enc[] = {0x24,0x2e,0x23,0x25,0x39,0x3a,0x72,0x30,0x1d,0x2f,0x71,0x3f};
__attribute__((noinline)) static struct account *new_account(uint32_t id,const char*name,uint64_t bal){
  struct account*a=calloc(1,sizeof *a); if(!a) return 0; a->id=id; a->flags=1; strncpy(a->name,name,31); a->balance=bal; a->next=head; head=a; return a;}
__attribute__((noinline)) static uint64_t total(struct account*a){uint64_t s=0; while(a){ if(a->flags&1) s+=a->balance; a=a->next;} return s;}
__attribute__((noinline)) static int check_password(const char*in){ size_t n=strlen(in); if(n!=sizeof enc) return 0; for(size_t i=0;i<n;i++) if((in[i]^0x42)!=enc[i]) return 0; return 1;}
__attribute__((noinline)) static void read_note(void){ char buf[64]; printf("note: "); if(scanf("%s",buf)==1) printf(buf); puts(""); }
__attribute__((noinline)) static void run_cmd(const char*x){ char cmd[128]; snprintf(cmd,sizeof cmd,"echo %s",x); system(cmd);}
int main(int argc,char**argv){ char line[64]; new_account(1,"alice",100); new_account(2,"bob",250);
 printf("password: "); if(!fgets(line,sizeof line,stdin)) return 1; line[strcspn(line,"\n")]=0;
 if(!check_password(line)){ puts("Wrong password"); return 1;} printf("Correct! total=%lu\n",(unsigned long)total(head)); read_note(); if(argc>1) run_cmd(argv[1]); return 0;}
