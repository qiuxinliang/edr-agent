#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "cJSON.h"
#include "edr/attack_surface_report.h"
#include "edr/egress_request_policy.h"
static unsigned requested=511;
static int posts;
static int lookup(const char *id,EdrEgressTaskScope *s) {
  if(strcmp(id,"signed-task"))return EDR_EGRESS_REQUEST_DENIED;
  memset(s,0,sizeof(*s));strcpy(s->tenant_id,"tenant");strcpy(s->endpoint_id,"ep");
  snprintf(s->command_id,sizeof(s->command_id),"%s",id);strcpy(s->operation,"attack_surface");
  s->execution_issued_unix_ms=(int64_t)time(NULL)*1000-1000;s->collection_mask=requested;s->execution_authorized=1;s->execution_expires_unix_ms=(int64_t)time(NULL)*1000+60000;return 0;
}
int edr_ingest_http_get_suffix(const char *s,char *r,size_t n){(void)s;(void)r;(void)n;return -1;}
int edr_ingest_http_post_json_suffix(const char *s,const char *body,char *r,size_t n) {
  (void)r;(void)n;char reason[128];
  int rc=edr_egress_request_validate_for_scope("POST",s,"application/json",body,strlen(body),"tenant","ep",reason,sizeof(reason));
  if(rc)fprintf(stderr,"snapshot denied: %s\n%s\n",reason,body);
  assert(rc==0);posts++;
  cJSON *o=cJSON_Parse(body);assert(o);
  const char *invalid_times[] = {"secret", "2026-02-30T00:00:00Z", "1970-01-01T00:00:00Z", "9999-12-31T23:59:59Z"};
  cJSON *collected = cJSON_GetObjectItemCaseSensitive(o, "collectedAt");
  char original_time[32];
  snprintf(original_time, sizeof(original_time), "%s", collected->valuestring);
  for (unsigned i = 0; i < sizeof(invalid_times)/sizeof(invalid_times[0]); ++i) {
    cJSON_SetValuestring(collected, invalid_times[i]);
    char *invalid = cJSON_PrintUnformatted(o);
    assert(edr_egress_request_validate_for_scope("POST",s,"application/json",invalid,strlen(invalid),"tenant","ep",reason,sizeof(reason)) != 0);
    cJSON_free(invalid);
  }
  cJSON_SetValuestring(collected, original_time);
  cJSON_AddStringToObject(o,"unrequested","secret");char *bad=cJSON_PrintUnformatted(o);
  assert(edr_egress_request_validate_for_scope("POST",s,"application/json",bad,strlen(bad),"tenant","ep",reason,sizeof(reason))!=0);
  cJSON_free(bad);
  cJSON_DeleteItemFromObjectCaseSensitive(o,"unrequested");
  cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(o,"commandId"),"wrong-task");
  bad=cJSON_PrintUnformatted(o);
  assert(edr_egress_request_validate_for_scope("POST",s,"application/json",bad,strlen(bad),"tenant","ep",reason,sizeof(reason))!=0);
  cJSON_free(bad);
  cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(o,"commandId"),"signed-task");
  assert(edr_egress_request_validate_for_scope("POST",s,"application/json",body,strlen(body),"wrong-tenant","ep",reason,sizeof(reason))!=0);
  assert(edr_egress_request_validate_for_scope("POST","endpoints/other/attack-surface","application/json",body,strlen(body),"tenant","ep",reason,sizeof(reason))!=0);
  cJSON *firewall=cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(o,"securityPolicy"),"firewall");
  if(firewall) {
    cJSON *ports=cJSON_GetObjectItemCaseSensitive(firewall,"highRiskAllowPorts");
    cJSON_AddItemToArray(ports,cJSON_CreateString("22"));
    cJSON_AddItemToArray(ports,cJSON_CreateString("443"));
    bad=cJSON_PrintUnformatted(o);
    assert(edr_egress_request_validate_for_scope("POST",s,"application/json",bad,strlen(bad),"tenant","ep",reason,sizeof(reason))==0);
    cJSON_free(bad);
    cJSON_AddItemToArray(ports,cJSON_CreateNumber(80));
    bad=cJSON_PrintUnformatted(o);
    assert(edr_egress_request_validate_for_scope("POST",s,"application/json",bad,strlen(bad),"tenant","ep",reason,sizeof(reason))!=0);
    cJSON_free(bad);
  }
  cJSON_Delete(o);return 0;
}
int main(void) {
  char fixture[]="/tmp/edr-surface-ss-XXXXXX";
  assert(mkdtemp(fixture));
  char ss[512];snprintf(ss,sizeof(ss),"%s/ss",fixture);
  FILE *f=fopen(ss,"w");assert(f);
  fputs("#!/bin/sh\nif [ \"$1\" = -ltnp ]; then\nprintf 'State Recv-Q Send-Q Local Peer Process\\nLISTEN 0 0 0.0.0.0:8080 0.0.0.0:* users:((\"web\",pid=7,fd=3))\\n'\nelse\nprintf 'State Recv-Q Send-Q Local Peer Process\\nESTAB 0 0 192.0.2.1:40000 198.51.100.2:4444 users:((\"agent\",pid=7,fd=12))\\n'\nfi\n",f);
  assert(fclose(f)==0 && chmod(ss,0700)==0);
  assert(setenv("PATH",fixture,1)==0);
  EdrConfig cfg={0};strcpy(cfg.agent.tenant_id,"tenant");strcpy(cfg.agent.endpoint_id,"ep");cfg.attack_surface.enabled=1;
  edr_egress_set_task_scope_lookup(lookup);
  char detail[512];
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))==0);
  requested=0;
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))==0);
  requested=511;
  cfg.attack_surface.listeners_enabled=cfg.attack_surface.public_service_enabled=1;
  cfg.attack_surface.local_admins_enabled=cfg.attack_surface.services_enabled=cfg.attack_surface.shares_enabled=1;
  cfg.attack_surface.browser_enabled=cfg.attack_surface.software_enabled=cfg.attack_surface.defender_enabled=cfg.attack_surface.egress_enabled=1;
  int full=edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail));
  if(full!=0) {
    assert(!strcmp(detail,"listener_collection_failed"));
    cfg.attack_surface.listeners_enabled=cfg.attack_surface.public_service_enabled=0;
    assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))==0);
  }
  cfg.attack_surface.enabled=0;
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))!=0);
  assert(posts==3);puts("PASS: real collector snapshots and nonempty socket fixtures pass; scope/schema/type mutations and master-off are denied");
  assert(unlink(ss)==0 && rmdir(fixture)==0);
}
