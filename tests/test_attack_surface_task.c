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
static int network_failure;
static int64_t task_issued_ms;
static int lookup(const char *id,EdrEgressTaskScope *s) {
  if(strcmp(id,"signed-task"))return EDR_EGRESS_REQUEST_DENIED;
  memset(s,0,sizeof(*s));strcpy(s->tenant_id,"tenant");strcpy(s->endpoint_id,"ep");
  snprintf(s->command_id,sizeof(s->command_id),"%s",id);strcpy(s->operation,"attack_surface");
  s->execution_issued_unix_ms=task_issued_ms;s->collection_mask=requested;s->execution_authorized=1;s->execution_expires_unix_ms=task_issued_ms+120000;return 0;
}
int edr_ingest_http_get_suffix(const char *s,char *r,size_t n){(void)s;(void)r;(void)n;return -1;}
int edr_ingest_http_post_json_suffix(const char *s,const char *body,char *r,size_t n) {
  (void)r;(void)n;char reason[128];
  int rc=edr_egress_request_validate_for_scope("POST",s,"application/json",body,strlen(body),"tenant","ep",reason,sizeof(reason));
  if(rc)fprintf(stderr,"snapshot denied: %s\n",reason);
  assert(rc==0);posts++;
  cJSON *o=cJSON_Parse(body);assert(o);
  const cJSON *mask = cJSON_GetObjectItemCaseSensitive(o, "collectionMask");
#ifdef __linux__
  if (mask->valueint == 511) {
    const cJSON *statuses = cJSON_GetObjectItemCaseSensitive(o, "collectionStatus");
    const cJSON *listeners = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(o, "listeners"), "items");
    const cJSON *software = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(o, "installedSoftware"), "items");
    assert(cJSON_GetArraySize(software) == 1 && cJSON_GetArraySize(listeners) == (network_failure ? 0 : 2));
    const char *expected = network_failure ? "unknown" : "collected";
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(statuses, "listeners")), expected));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(statuses, "egress")), expected));
    if (!network_failure) {
      const cJSON *udp = cJSON_GetArrayItem(listeners, 1);
      const cJSON *egress = cJSON_GetObjectItemCaseSensitive(o, "egressTop");
      assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(udp, "protocol")), "udp"));
      assert(cJSON_GetArraySize(egress) == 2);
    }
  }
#endif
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
  if (posts == 3 && mask && mask->valueint == 511) {
    const cJSON *hp = cJSON_GetObjectItemCaseSensitive(o, "hostProfile");
    const cJSON *ce = cJSON_GetObjectItemCaseSensitive(o, "credentialExposure");
    assert(cJSON_IsObject(hp) && cJSON_IsObject(ce));
  }
  cJSON_Delete(o);return 0;
}
int main(void) {
  char fixture[]="/tmp/edr-surface-ss-XXXXXX";
  assert(mkdtemp(fixture));
  char ss[512];snprintf(ss,sizeof(ss),"%s/ss",fixture);
  FILE *f=fopen(ss,"w");assert(f);
  fputs("#!/bin/sh\n"
        "printf '%s\\n' 'Netid State Recv-Q Send-Q Local Peer Process' "
        "'tcp LISTEN 0 0 0.0.0.0:8080 0.0.0.0:* users:((\"web\",pid=7,fd=3))' "
        "'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"dns\",pid=9,fd=3))' "
        "'tcp ESTAB 0 0 192.0.2.1:40000 198.51.100.2:4444 users:((\"agent\",pid=7,fd=12))' "
        "'udp ESTAB 0 0 192.0.2.1:40001 198.51.100.2:4444 users:((\"agent\",pid=7,fd=13))'\n", f);
  assert(fclose(f)==0 && chmod(ss,0700)==0);
  char rpm[512], dpkg[512];
  snprintf(rpm,sizeof(rpm),"%s/rpm",fixture);
  snprintf(dpkg,sizeof(dpkg),"%s/dpkg-query",fixture);
  f=fopen(rpm,"w");assert(f);
  fputs("#!/bin/sh\nprintf 'fixture.x86_64\\t1.0-1\\n'\n",f);
  assert(fclose(f)==0 && chmod(rpm,0700)==0);
  f=fopen(dpkg,"w");assert(f);
  fputs("#!/bin/sh\nprintf 'ii \\tfixture\\t1.0-1\\n'\n",f);
  assert(fclose(f)==0 && chmod(dpkg,0700)==0);
  assert(setenv("PATH",fixture,1)==0);
  task_issued_ms = (int64_t)time(NULL) * 1000 - 1000;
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
  cfg.attack_surface.host_profile_enabled=1;cfg.attack_surface.credential_exposure_enabled=1;
  cfg.attack_surface.outbound_top_n = cfg.attack_surface.egress_top_n = 20;
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))==0);
  assert(unlink(ss)==0);
  network_failure = 1;
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))==0);
  cfg.attack_surface.enabled=0;
  assert(edr_attack_surface_execute("signed-task",NULL,0,&cfg,detail,sizeof(detail))!=0);
  assert(posts==4);
  puts("PASS: signed snapshots retain inventory when socket tools fail and never exceed the authorized mask");
  assert(unlink(rpm)==0 && unlink(dpkg)==0 && rmdir(fixture)==0);
}
