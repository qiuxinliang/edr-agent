#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "cJSON.h"
#include "../src/command/listener_summary_linux.h"
static int count_port(int port, const char *protocol) {
  char *json = listener_summary_collect(); assert(json);
  cJSON *root = cJSON_Parse(json), *row; assert(root);
  int found = 0;
  cJSON_ArrayForEach(row,cJSON_GetObjectItemCaseSensitive(root,"listeners")) {
    assert(cJSON_GetArraySize(row) == 3);
    const char *p = cJSON_GetObjectItemCaseSensitive(row,"protocol")->valuestring;
    const char *scope = cJSON_GetObjectItemCaseSensitive(row,"scope")->valuestring;
    assert(!strcmp(p,"tcp") || !strcmp(p,"tcp6"));
    assert(!strcmp(scope,"loopback") || !strcmp(scope,"interface") || !strcmp(scope,"all_interfaces"));
    if (cJSON_GetObjectItemCaseSensitive(row,"port")->valueint == port && !strcmp(p,protocol)) {
      assert(!strcmp(scope,"loopback")); found++;
    }
  }
  cJSON_Delete(root); free(json); return found;
}
static void lifecycle4(const char *ip) {
  int fd = socket(AF_INET,SOCK_STREAM,0); assert(fd >= 0);
  struct sockaddr_in addr = {0}; addr.sin_family=AF_INET;
  assert(inet_pton(AF_INET,ip,&addr.sin_addr)==1);
  assert(bind(fd,(struct sockaddr *)&addr,sizeof(addr))==0);
  socklen_t size=sizeof(addr); assert(getsockname(fd,(struct sockaddr *)&addr,&size)==0);
  assert(listen(fd,1)==0); int port=ntohs(addr.sin_port);
  assert(count_port(port,"tcp")==1);
  cJSON *rows=cJSON_CreateArray(); int truncated=0;
  assert(!listener_summary_rows(rows,"/proc/net/tcp",0,&truncated));
  int before=cJSON_GetArraySize(rows);
  assert(!listener_summary_rows(rows,"/proc/net/tcp",0,&truncated));
  assert(cJSON_GetArraySize(rows)==before); cJSON_Delete(rows);
  close(fd); assert(count_port(port,"tcp")==0);
}
int main(void) {
  assert(!listener_summary_authorized(NULL,"endpoint"));
  assert(!listener_summary_authorized("wrong","endpoint"));
  assert(!listener_summary_authorized("endpoint",""));
  assert(!listener_summary_authorized("auto","auto"));
  assert(listener_summary_authorized("endpoint","endpoint"));
  char fixture[]="/tmp/edr-listener-fixture-XXXXXX";
  int fixture_fd=mkstemp(fixture); assert(fixture_fd>=0);
  FILE *fixture_file=fdopen(fixture_fd,"w"); assert(fixture_file);
  fputs("header\n",fixture_file);
  for(int n=1;n<=129;n++) {
    fprintf(fixture_file," 0: 0100007F:%04X 00000000:0000 0A\n",n);
    fprintf(fixture_file," 0: 0200007F:%04X 00000000:0000 0A\n",n);
  }
  assert(!fclose(fixture_file));
  cJSON *limited=cJSON_CreateArray(); int truncated=0;
  assert(!listener_summary_rows(limited,fixture,0,&truncated));
  assert(cJSON_GetArraySize(limited)==128 && truncated);
  cJSON_Delete(limited); unlink(fixture);
  lifecycle4("127.0.0.1"); lifecycle4("127.0.0.2");
  int fd=socket(AF_INET6,SOCK_STREAM,0);
  if(fd>=0) {
    struct sockaddr_in6 addr={0}; addr.sin6_family=AF_INET6; addr.sin6_addr=in6addr_loopback;
    if(bind(fd,(struct sockaddr *)&addr,sizeof(addr))==0) {
      socklen_t size=sizeof(addr); assert(!getsockname(fd,(struct sockaddr *)&addr,&size));
      assert(!listen(fd,1)); int port=ntohs(addr.sin6_port);
      assert(count_port(port,"tcp6")==1); close(fd); fd=-1;
      assert(count_port(port,"tcp6")==0);
    } else puts("SKIP: IPv6 loopback unavailable");
    if(fd>=0)close(fd);
  } else puts("SKIP: IPv6 sockets unavailable");
  puts("PASS: real listener lifecycle, privacy, deduplication and endpoint binding");
  return 0;
}
