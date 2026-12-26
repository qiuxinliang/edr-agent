/* The durable command owner owns both request-derived purposes and projection.
 * This file is compiled only as part of command_state.c. */
#include "edr/shell_session.h"
#include "alert_window_scope.h"
#include "baseline_alert_scope.h"
#include "edr/rtq_contract.h"
#include "edr/evidence_recall_manifest.h"
static const char *result_text(const cJSON *o, const char *key) {
  const cJSON *v=cJSON_GetObjectItemCaseSensitive(o,key);
  return cJSON_IsString(v) && v->valuestring ? v->valuestring : "";
}
static int result_integer(const cJSON *o,const char *key,double min,double max,double *out) {
  const cJSON *v=cJSON_GetObjectItemCaseSensitive(o,key);
  if(!cJSON_IsNumber(v) || v->valuedouble<min || v->valuedouble>max ||
      v->valuedouble!=(double)(int64_t)v->valuedouble)return 0;
  if(out)*out=v->valuedouble;return 1;
}
static int result_member(const char *name,const char *list) {
  if(!name || !*name)return 0;
  size_t n=strlen(name);
  for(const char *p=list;*p;) {
    const char *end=strchr(p,'|');size_t len=end?(size_t)(end-p):strlen(p);
    if(len==n && !memcmp(p,name,n))return 1;
    if(!end)break;p=end+1;
  }
  return 0;
}
static int result_contains(const char *value,const char *needle) {
  if(!needle[0])return 1;
  for(const char *p=value;*p;p++) {
    size_t i=0;while(needle[i] && p[i] && tolower((unsigned char)needle[i])==tolower((unsigned char)p[i]))i++;
    if(!needle[i])return 1;
  }
  return 0;
}
static int result_equal_icase(const char *a,const char *b) {
  return strlen(a)==strlen(b) && result_contains(a,b);
}
static int result_registry_key(const char *key,const char *root,int subtree) {
  size_t n=strlen(root);
  if(!n || strlen(key)<n)return 0;
  for(size_t i=0;i<n;i++)if(tolower((unsigned char)key[i])!=tolower((unsigned char)root[i]))return 0;
  return key[n]==0 || (subtree && (root[n-1]=='\\'||key[n]=='\\'));
}
static int result_filter_text(const cJSON *request,const char *key,const cJSON *row,const char *field,int exact) {
  const char *want=result_text(request,key);if(!*want)return 1;
  const char *actual=result_text(row,field);
  return exact ? !strcmp(want,actual) : result_contains(actual,want);
}
static int result_filter_number(const cJSON *request,const char *key,const cJSON *row,const char *field,int compare) {
  const cJSON *want=cJSON_GetObjectItemCaseSensitive(request,key);if(!want)return 1;
  const cJSON *actual=cJSON_GetObjectItemCaseSensitive(row,field);
  return cJSON_IsNumber(want) && cJSON_IsNumber(actual) &&
      (compare<0 ? actual->valuedouble>=want->valuedouble : compare>0 ? actual->valuedouble<=want->valuedouble : actual->valuedouble==want->valuedouble);
}
static int result_filter_generation(const cJSON *q,const char *key,const cJSON *row) {
  const cJSON *want=cJSON_GetObjectItemCaseSensitive(q,key);
  if(!want)return 1;
  char numeric[32];const char *expected=NULL;
  if(cJSON_IsString(want))expected=want->valuestring;
  else if(cJSON_IsNumber(want)&&want->valuedouble>=0&&want->valuedouble<=9007199254740991.0&&want->valuedouble==(double)(uint64_t)want->valuedouble) {
    snprintf(numeric,sizeof(numeric),"%.0f",want->valuedouble);expected=numeric;
  }
  if(!expected||!*expected||strlen(expected)>20||strspn(expected,"0123456789")!=strlen(expected))return 0;
  while(expected[0]=='0'&&expected[1])expected++;
  if(!strcmp(expected,"0"))return 1; /* existing cache: zero means no generation predicate */
  return !strcmp(expected,result_text(row,key));
}
/* Scalars have a type and byte bound; arbitrary nested objects cannot smuggle
 * new data through a field whose name alone appears to be permitted. */
static int result_copy_fields(cJSON *dst,const cJSON *src,const char *strings,
                              const char *numbers,const char *booleans) {
  for(const cJSON *v=src?src->child:NULL;v;v=v->next) {
    if(!v->string)return 0;
    int take=result_member(v->string,strings)||result_member(v->string,numbers)||result_member(v->string,booleans);
    if(!take)continue;
    if(cJSON_HasObjectItem(dst,v->string))return 0;
    if(result_member(v->string,strings) && (!cJSON_IsString(v)||!v->valuestring||strlen(v->valuestring)>8192u))return 0;
    if(result_member(v->string,numbers) && (!cJSON_IsNumber(v)||v->valuedouble<(!strcmp(v->string,"exit_code")?INT_MIN:0)||v->valuedouble>9007199254740991.0||v->valuedouble!=(double)(int64_t)v->valuedouble))return 0;
    if(result_member(v->string,booleans) && !cJSON_IsBool(v))return 0;
    if(!cJSON_AddItemToObject(dst,v->string,cJSON_Duplicate(v,1)))return 0;
  }
  return 1;
}

static int result_cached_type(const cJSON *request,uint32_t *out) {
  const char *s=result_text(request,"event_type");if(!*s)s=result_text(request,"type");
  if(!*s)return 0;
  static const struct {const char *names;uint32_t type;} names[]={
    {"process|process_create",EDR_EVENT_PROCESS_CREATE},{"network|net|connect",EDR_EVENT_NET_CONNECT},
    {"dns",EDR_EVENT_NET_DNS_QUERY},{"tls",EDR_EVENT_NET_TLS_HANDSHAKE},{"file|file_write",EDR_EVENT_FILE_WRITE},
    {"registry|reg",EDR_EVENT_REG_SET_VALUE},{"script|powershell",EDR_EVENT_SCRIPT_POWERSHELL},
    {"webshell",EDR_EVENT_WEBSHELL_DETECTED},{"shellcode",EDR_EVENT_PROTOCOL_SHELLCODE},{"pmfe",EDR_EVENT_PMFE_SCAN_RESULT}
  };
  for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++)if(result_member(s,names[i].names)){*out=names[i].type;return 1;}
  char *end=NULL;errno=0;unsigned long value=strtoul(s,&end,10);
  if(!errno && end!=s && !*end && value<=UINT32_MAX){*out=(uint32_t)value;return 1;}
  return -1;
}

/* Both scopes require an independently signed finite task. A scheduled
 * envelope cannot reuse a manual contract or an internal periodic request. */
static int result_attack_surface_request(const cJSON *r, const char *id, uint32_t *mask) {
  double n;
  if (!cJSON_IsObject(r) || cJSON_GetArraySize(r)!=4 || !id) return 0;
  const char *reason = "manual attack surface refresh", *scope = "attack_surface_full_v1";
  if (!strncmp(id, "cmd_asched_", sizeof("cmd_asched_") - 1)) {
#ifndef __linux__
    return 0;
#else
    reason = "scheduled Linux inventory";
    scope = "linux_surface_schedule_v1";
#endif
  }
  if (strcmp(result_text(r,"reason"), reason) || strcmp(result_text(r,"scope"), scope) ||
      !result_integer(r,"schema_version",1,1,NULL) ||
      !result_integer(r,"collection_mask",0,511,&n)) return 0;
  if(mask)*mask=(uint32_t)n;
  return 1;
}

static int file_metadata_request_valid(const cJSON *request);

int edr_command_result_bind_contract(EdrCommandResultAuthorization *a,const uint8_t *payload,
                                      size_t len,int64_t issued_ms) {
  if(!a||!a->command_id[0]||!a->command_type[0]||issued_ms<=0)return -1;
  /* A malformed/over-budget request can still receive a finite rejection;
   * it never receives query or raw-output authority. */
  snprintf(a->content_contract,sizeof(a->content_contract),"{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"status\",\"max_bytes\":1024}");
  if (edr_is_private_window_command(a->command_type) &&
      (!payload || !len || len>4096u || !window_wire_valid(payload,len))) return -1;
  cJSON *request=payload && len ? edr_egress_parse_purpose_object(payload,len) : cJSON_CreateObject();
  if(!cJSON_IsObject(request)){cJSON_Delete(request);return -1;}
  if (!strcmp(a->command_type,"REFRESH_ATTACK_SURFACE") && !result_attack_surface_request(request,a->command_id,NULL)) { cJSON_Delete(request); return -1; }
  int file_metadata = !strcmp(a->command_type, "alert_file_metadata_v1");
  if (file_metadata && (len > 2048 || !file_metadata_request_valid(request))) {
    cJSON_Delete(request);
    return -1;
  }
  /* A batch registry receipt uses the existing RTQ field projection. Never
   * authorize registry files or arbitrary reg_query details. */
  int registry = !strcmp(a->command_type, "reg_query") &&
                 !strncmp(a->command_id, "cmd_registry_query_", sizeof("cmd_registry_query_")-1);
  if (registry) {
    const char *key = result_text(request, "key");
    double recursive;
    cJSON *filter = cJSON_CreateObject();
    int valid = cJSON_GetArraySize(request) == 2 && *key && strlen(key) <= 519 &&
                !strpbrk(key, "\r\n") && result_integer(request, "recursive", 0, 1, &recursive) &&
                filter && cJSON_AddStringToObject(filter, "registry_path", key) &&
                cJSON_AddStringToObject(filter, "registry_mode", recursive ? "subtree" : "exact");
    cJSON_Delete(request);
    if (!valid) { cJSON_Delete(filter); return -1; }
    request = filter;
  }
  const char *kind=registry ? "batch_registry" : file_metadata ? "alert_file_metadata_v1" : !strcmp(a->command_type,"REFRESH_ATTACK_SURFACE")?"attack_surface":
      !strcmp(a->command_type,"rtq_execute")?"rtq":
      !strcmp(a->command_type,"eventlog_view") && !strncmp(a->command_id,"cmd_eventlog_query_",sizeof("cmd_eventlog_query_")-1)?"status":
      edr_is_private_window_command(a->command_type)?a->command_type:
      result_member(a->command_type,"rtq_query|rtr_list_connections")?"cached_rtq":
      !strcmp(a->command_type,"rtr_process_tree") && !strcmp(result_text(request,"view"),"parent_context")?"parent_context":
      !strcmp(a->command_type,"shell_open")?"shell_stream":
      !strcmp(a->command_type,"rtr_shell")?"shell_output":
      result_member(a->command_type,"get_listener_summary_v1|list_modules|host_process_tree|rtr_file_stat|kill_process|kill_process_tree|isolate_host|restore_host|isolate_status|pull_local_baseline|pull_alert_baseline|pull_evidence_cache_profile|pmfe_scan|yara_scan|collect_forensic|forensic|deep_forensic|targeted_forensic|memory_dump|velo_query")?"typed":
      /* The scoped artifact route owns file bytes and location. Only the
       * terminal status is needed for this signed batch receipt. */
      result_member(a->command_type,"noop|echo|telemetry_profile_update|rtr_get_file|put_file|forensic_cancel|rtr_rm_file|quarantine_file|unquarantine_file|shell_open|shell_input|shell_close|update_server_address|result_delivery_renewal|collect_case_original_v1|agent_update|agent_restart_service|agent_offboard|agent_uninstall")?"status":"unsupported";
  if(!strcmp(kind,"parent_context") && !result_integer(request,"max_bytes",512,EDR_COMMAND_STATE_DETAIL_CAP-1u,NULL)) {
    cJSON_Delete(request);return -1; /* Keep the finite status-only rejection grant above. */
  }
  cJSON *contract=cJSON_CreateObject();int ok=contract!=NULL;
  unsigned rows=500,window=600;uint32_t event_type=0;int has_type=0;
  if (!strcmp(kind, ALERT_WINDOW_COMMAND)) {
    EdrAlertWindowQuery scope = {0};
    if (!window_scope(request,&scope) ||
        strcmp(scope.tenant_id,a->tenant_id) || strcmp(scope.endpoint_id,a->endpoint_id)) {
      cJSON_Delete(request); cJSON_Delete(contract); return -1;
    }
    rows=scope.limit;
  } else if (!strcmp(kind, EDR_ORDINARY_HISTORY_COMMAND)) {
    EdrOrdinaryHistoryPageQuery page;
    if (!ordinary_page_scope(request,&page) || page.expires_unix_ms <= issued_ms ||
        strcmp(page.scope.tenant_id,a->tenant_id) || strcmp(page.scope.endpoint_id,a->endpoint_id) ||
        !strcmp(page.previous_task_id,a->command_id)) {
      cJSON_Delete(request); cJSON_Delete(contract); return -1;
    }
    rows=page.scope.limit;
    if (a->expires_unix_ms > page.expires_unix_ms) a->expires_unix_ms = page.expires_unix_ms;
  }
  if(!strcmp(kind,"cached_rtq")) {
    static const char *aliases[][2]={{"process_name","process_name_contains"},{"process_cmdline","cmdline_contains"},{"file_path","file_path_contains"},{"file_sha256","sha256"},{"event_type","type"}};
    for(size_t i=0;i<sizeof(aliases)/sizeof(aliases[0]);i++) {
      const cJSON *v=cJSON_GetObjectItemCaseSensitive(request,aliases[i][0]),*old=cJSON_GetObjectItemCaseSensitive(request,aliases[i][1]);
      if((v && !cJSON_IsString(v)) || (old && !cJSON_IsString(old)) || (v && old && strcmp(v->valuestring,old->valuestring))) {
        cJSON_Delete(contract);cJSON_Delete(request);return -1;
      }
      if(!v && old && !cJSON_AddStringToObject(request,aliases[i][0],old->valuestring)){cJSON_Delete(contract);cJSON_Delete(request);return -1;}
      cJSON_DeleteItemFromObjectCaseSensitive(request,aliases[i][1]);
    }
    if(!strcmp(a->command_type,"rtr_list_connections") && !*result_text(request,"event_type")) {
      if(!cJSON_AddStringToObject(request,"event_type","network")){cJSON_Delete(contract);cJSON_Delete(request);return -1;}
    }
    double n;rows=50;has_type=result_cached_type(request,&event_type);
    if(!strcmp(a->command_type,"rtr_list_connections") && (has_type!=1 || event_type!=EDR_EVENT_NET_CONNECT)) {
      cJSON_Delete(contract);cJSON_Delete(request);return -1;
    }
    if(has_type<0){cJSON_Delete(contract);cJSON_Delete(request);return -1;}
    if(cJSON_HasObjectItem(request,"limit")) {
      if(!result_integer(request,"limit",1,1000,&n)){cJSON_Delete(contract);cJSON_Delete(request);return -1;}rows=(unsigned)n;
    }
    if(cJSON_HasObjectItem(request,"time_window_s")) {
      if(!result_integer(request,"time_window_s",1,604800,&n)){cJSON_Delete(contract);cJSON_Delete(request);return -1;}window=(unsigned)n;
    }
  }
  if(ok)ok=cJSON_AddStringToObject(contract,"schema","edr.command.result-purpose.v1") &&
      cJSON_AddStringToObject(contract,"kind",kind) &&
      cJSON_AddNumberToObject(contract,"max_bytes",file_metadata || !strcmp(kind,"status")?1024:
          (!strcmp(kind,"parent_context") || edr_is_private_window_command(kind))?cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(request,"max_bytes")):16383) &&
      cJSON_AddNumberToObject(contract,"max_rows",rows) &&
      cJSON_AddNumberToObject(contract,"max_chunks",63) &&
      cJSON_AddNumberToObject(contract,"window_s",window) &&
      cJSON_AddNumberToObject(contract,"issued_unix_ms",(double)issued_ms);
  if(ok && has_type)ok=cJSON_AddNumberToObject(contract,"event_type",event_type)!=NULL;
  if(ok && !strcmp(kind,"typed")) {
    cJSON *scope=cJSON_CreateObject();
    ok=scope && result_copy_fields(scope,request,
        "scope|path|process_creation_filetime_100ns|region_base|target_path|target_type|artifact|preset|mode|source",
        "schema_version|pid|max_nodes|max_modules|max_procs|region_size|max_files|max_depth|max_file_mb", "run_yara|extract_region");
    if (ok && !strcmp(a->command_type, "pull_alert_baseline")) {
      const char *ref = baseline_alert_ref(request);
      ok = ref && cJSON_AddStringToObject(scope, "alert_ref", ref);
    }
    if(ok){cJSON_Delete(request);request=scope;}else cJSON_Delete(scope);
  }
  if(ok && strcmp(kind,"status") && strcmp(kind,"unsupported")) {
    ok=cJSON_AddItemToObject(contract,"request",request);if(ok)request=NULL;
  }
  if(ok)ok=cJSON_PrintPreallocated(contract,a->content_contract,sizeof(a->content_contract),0);
  cJSON_Delete(contract);cJSON_Delete(request);
  if(!ok)a->content_contract[0]=0;
  return ok?0:-1;
}

int edr_command_result_bind_local_ransom(EdrSoarCommandMeta *meta,
    const char *id, const char *type, const uint8_t *payload, size_t len,
    const char *tenant, const char *endpoint) {
  if(meta)memset(&meta->result_authorization,0,sizeof(meta->result_authorization));
  if(!meta || !id || !type || !tenant || !endpoint ||
      !*tenant || strlen(tenant)>=128u || !*endpoint || strlen(endpoint)>=128u ||
      strncmp(id,"auto-ransom-",12u) || strlen(id)>=128u ||
      strcmp(meta->initiated_by,"agent_auto") || strcmp(meta->playbook_run_id,"ransom-auto") ||
      strcmp(meta->idempotency_key,id) || meta->issued_at_unix_ms<=0 ||
      meta->issued_at_unix_ms>INT64_MAX-86400000LL)return -1;
  const char *step=(!strcmp(type,"kill_process")||!strcmp(type,"kill_process_tree"))?"terminate":!strcmp(type,"isolate_host")?"isolate":NULL;
  if(!step || strcmp(meta->playbook_step_id,step))return -1;
  const char *event=meta->soar_correlation_id;
  if(strncmp(event,"e-",2u) || strlen(event)>48u)return -1;
  event+=2;
  for(unsigned i=0;i<3;i++) {
    size_t n=strspn(event,"0123456789abcdefABCDEF");
    if(!n || n>16u || (i<2 ? event[n]!='-' : event[n]!=0))return -1;
    event+=n+(i<2);
  }
  char *end=NULL;errno=0;
  unsigned long pid=strtoul(id+12,&end,10);
  if(errno || end==id+12 || *end!='-' || pid>2147483647UL)return -1;
  const char *generation=end+1;errno=0;
  unsigned long long identity=strtoull(generation,&end,10);
  if(errno || end==generation || !identity || *end!='-' || strcmp(end+1,step))return -1;
  char canonical[128];
  snprintf(canonical,sizeof(canonical),"auto-ransom-%lu-%llu-%s",pid,identity,step);
  if(strcmp(canonical,id))return -1;
  cJSON *request=payload && len ? edr_egress_parse_purpose_object(payload,len) : NULL;
  if(!cJSON_IsObject(request)){cJSON_Delete(request);return -1;}
  int valid=!strcmp(type,"isolate_host") ? request->child==NULL : 0;
  if(!strcmp(type,"kill_process")||!strcmp(type,"kill_process_tree")) {
    double requested_pid;char expected[32];snprintf(expected,sizeof(expected),"%llu",identity);
    const char *birth=result_text(request,"process_creation_filetime_100ns");
    /* Missing identity can authorize a bounded rejection, never a kill. */
    valid=cJSON_GetArraySize(request)==2 && result_integer(request,"pid",0,2147483647,&requested_pid) &&
        requested_pid==(double)pid && (!strcmp(birth,expected) || !strcmp(birth,"0"));
  }
  cJSON_Delete(request);
  if(!valid)return -1;
  EdrCommandResultAuthorization grant={0};
  snprintf(grant.command_id,sizeof(grant.command_id),"%s",id);
  snprintf(grant.command_type,sizeof(grant.command_type),"%s",type);
  snprintf(grant.tenant_id,sizeof(grant.tenant_id),"%s",tenant);
  snprintf(grant.endpoint_id,sizeof(grant.endpoint_id),"%s",endpoint);
  grant.expires_unix_ms=meta->issued_at_unix_ms+86400000LL;
  if(edr_command_result_bind_contract(&grant,payload,len,meta->issued_at_unix_ms))return -1;
  meta->result_authorization=grant;
  return 0;
}

static int result_parent_decimal(const cJSON *o,const char *key,uint64_t maximum,uint64_t *out) {
  const char *s=result_text(o,key);
  if(!*s || *s=='0' || strlen(s)>20u || strspn(s,"0123456789")!=strlen(s))return 0;
  errno=0;unsigned long long n=strtoull(s,NULL,10);
  if(errno || !n || n>maximum)return 0;
  if(out)*out=(uint64_t)n;return 1;
}
static int result_parent_field(const cJSON *request,const char *key) {
  const cJSON *fields=cJSON_GetObjectItemCaseSensitive(request,"fields");
  if(!cJSON_IsArray(fields))return 0;
  for(const cJSON *f=fields->child;f;f=f->next)if(cJSON_IsString(f) && !strcmp(f->valuestring,key))return 1;
  return 0;
}
static cJSON *result_parent_context(const cJSON *body,const cJSON *contract,const EdrCommandResultAuthorization *a) {
  const cJSON *q=cJSON_GetObjectItemCaseSensitive(contract,"request"),
      *child=cJSON_GetObjectItemCaseSensitive(body,"child"),*parent=cJSON_GetObjectItemCaseSensitive(body,"parent");
  uint64_t from,until,event_time;
  double pid,ppid,state,bytes;
  const char *reason=result_text(body,"availability_reason");
  int available=!strcmp(reason,"available"),absent=!strcmp(reason,"unavailable_or_expired");
  if(!cJSON_IsObject(q) || strcmp(result_text(q,"view"),"parent_context") ||
      strcmp(result_text(q,"endpoint_id"),a->endpoint_id) || !*result_text(q,"source_event_id") ||
      strcmp(result_text(body,"schema"),"edr.parent-context.v1") ||
      strcmp(result_text(body,"source_event_id"),result_text(q,"source_event_id")) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(body,"absence_is_evidence")) ||
      !result_member(reason,"available|unavailable_or_expired|parent_unresolved|parent_conflict") ||
      !result_integer(contract,"max_bytes",512,EDR_COMMAND_STATE_DETAIL_CAP-1u,&bytes) ||
      !result_parent_decimal(q,"from_ns",INT64_MAX,&from) || !result_parent_decimal(q,"until_ns",INT64_MAX,&until) || until<from || until-from>600000000000ULL ||
      !result_parent_decimal(q,"process_start_key",UINT64_MAX,NULL) ||
      !result_parent_decimal(q,"process_creation_filetime_100ns",UINT64_MAX,NULL) ||
      !result_integer(q,"pid",1,UINT32_MAX,&pid) || !cJSON_IsObject(child) ||
      !result_filter_number(q,"pid",child,"pid",0) ||
      strcmp(result_text(child,"process_start_key"),result_text(q,"process_start_key")) ||
      strcmp(result_text(child,"process_creation_filetime_100ns"),result_text(q,"process_creation_filetime_100ns")) ||
      !result_integer(body,"parent_pid",0,UINT32_MAX,&ppid) || !result_integer(body,"parent_pid_state",0,4,&state) ||
      !result_parent_field(q,"name"))return NULL;
  if(absent) { if(strcmp(result_text(body,"event_time_ns"),"0") || !cJSON_IsNull(parent) || ppid!=0 || state!=0)return NULL; }
  else if(!result_parent_decimal(body,"event_time_ns",INT64_MAX,&event_time) || event_time<from || event_time>until)return NULL;
  if(!available && !cJSON_IsNull(parent))return NULL;
  cJSON *out=cJSON_CreateObject(),*actor=cJSON_CreateObject(),*p=available?cJSON_CreateObject():cJSON_CreateNull();
  if(!out||!actor||!p){cJSON_Delete(out);cJSON_Delete(actor);cJSON_Delete(p);return NULL;}
  cJSON_AddItemToObject(out,"child",actor);cJSON_AddItemToObject(out,"parent",p);
  int ok=result_copy_fields(out,body,"schema|availability_reason|source_event_id|event_time_ns","parent_pid|parent_pid_state","absence_is_evidence") &&
      result_copy_fields(actor,child,"process_start_key|process_creation_filetime_100ns","pid","");
  if(available) {
    double parent_pid;
    ok=ok && cJSON_IsObject(parent) && state==1 &&
        result_integer(parent,"pid",1,UINT32_MAX,&parent_pid) && parent_pid==ppid &&
        result_integer(parent,"parent_pid_state",1,1,NULL) &&
        result_parent_decimal(parent,"process_start_key",UINT64_MAX,NULL) &&
        result_parent_decimal(parent,"process_creation_filetime_100ns",UINT64_MAX,NULL) &&
        result_copy_fields(p,parent,"process_start_key|process_creation_filetime_100ns","pid|parent_pid_state","");
    const char *keys[]={"name","path","cmdline"};
    for(size_t i=0;ok && i<3;i++)if(result_parent_field(q,keys[i])) {
      const cJSON *v=cJSON_GetObjectItemCaseSensitive(parent,keys[i]);
      ok=cJSON_IsString(v) && v->valuestring && strlen(v->valuestring)<EDR_COMMAND_STATE_DETAIL_CAP &&
          cJSON_AddItemToObject(p,keys[i],cJSON_Duplicate(v,1));
      if(ok && i>0) {
        const char *quality=i==1?"path_quality":"cmdline_quality";
        ok=result_member(result_text(parent,quality),"complete|truncated|missing|unknown") &&
            cJSON_AddStringToObject(p,quality,result_text(parent,quality));
      }
    }
  }
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}

static cJSON *result_status(int status,int code) {
  cJSON *o=cJSON_CreateObject();if(!o)return NULL;
  if(!cJSON_AddStringToObject(o,"schema","edr.command.status.v1")||
     !cJSON_AddNumberToObject(o,"status",status)||!cJSON_AddNumberToObject(o,"exit_code",code)||
     !cJSON_AddStringToObject(o,"diagnostic",status==1?"command_completed":status==2?"command_rejected":"command_failed")) {
    cJSON_Delete(o);return NULL;
  }
  return o;
}
static int result_query_category(const cJSON *q,const char *type) {
  const char *keys=!strcmp(type,"process")?"process_name|process_path|process_cmdline|process_user|process_pid_min|process_pid_max|script_content|script_engine":
      !strcmp(type,"network")?"network_remote_ip|network_remote_port|network_state|network_proto":
      !strcmp(type,"file")?"file_path|file_sha256|file_ext":
      !strcmp(type,"registry")?"registry_path|registry_value":
      !strcmp(type,"eventlog")?"eventlog_channel|eventlog_query":
      !strcmp(type,"persistence")?"persist_name|persist_path|persist_type":
      !strcmp(type,"kernel_driver")||!strcmp(type,"driver")?"driver_name|driver_path|driver_sha256":
      !strcmp(type,"artifact")?"artifact_source|artifact_value":
      !strcmp(type,"memory_region")?"memory_process|memory_protect|memory_pid":"";
  for(const cJSON *v=q?q->child:NULL;v;v=v->next)
    if(result_member(v->string,keys) &&
       ((cJSON_IsString(v)&&v->valuestring&&v->valuestring[0])||(cJSON_IsNumber(v)&&v->valuedouble>0)))return 1;
  return 0;
}
static int result_rtq_optional_number(const cJSON *q,const char *key,const cJSON *row,const char *field,int compare) {
  const cJSON *value=cJSON_GetObjectItemCaseSensitive(q,key);
  if(cJSON_IsNumber(value) && value->valuedouble==0)return 1;
  return result_filter_number(q,key,row,field,compare);
}
static int result_rtq_network_state(const cJSON *q,const cJSON *row) {
  const char *wanted=result_text(q,"network_state");if(!*wanted)return 1;
  char expected[32],actual[32];
  return edr_rtq_network_state_normalize(wanted,expected,sizeof(expected)) &&
         edr_rtq_network_state_normalize(result_text(row,"state"),actual,sizeof(actual)) && !strcmp(expected,actual);
}
static int result_rtq_eventlog_batch(const cJSON *q,const cJSON *batch) {
  const char *channel=result_text(q,"eventlog_channel"),*query=result_text(q,"eventlog_query");
  return cJSON_IsObject(batch) && result_query_category(q,"eventlog") &&
      !strcmp(result_text(batch,"schema"),EDR_RTQ_EVENTLOG_BATCH_SCHEMA) &&
      !strcmp(result_text(batch,"channel"),*channel?channel:"System") &&
      !strcmp(result_text(batch,"query"),*query?query:"*");
}
/* Process continuation is derived only from an ascending, fully enumerated
 * bounded batch in the signed PID scope. Rows keep their normal filter checks. */
static int result_rtq_process_batch(const cJSON *q,const cJSON *root,const cJSON *batch,const cJSON *rows) {
  if(!cJSON_IsObject(batch) || !result_query_category(q,"process") ||
      result_query_category(q,"network") || result_query_category(q,"file") ||
      result_query_category(q,"registry") || result_query_category(q,"eventlog") ||
      result_query_category(q,"persistence") || result_query_category(q,"kernel_driver") ||
      result_query_category(q,"artifact") || result_query_category(q,"memory_region") ||
      strcmp(result_text(batch,"schema"),EDR_RTQ_PROCESS_BATCH_SCHEMA) ||
      strcmp(result_text(batch,"order"),"pid_asc"))return 0;
  double minimum=1,maximum=INT_MAX,n;
  if(cJSON_HasObjectItem(q,"process_pid_min")) {
    if(!result_integer(q,"process_pid_min",0,INT_MAX,&n))return 0;
    if(n>0)minimum=n;
  }
  if(cJSON_HasObjectItem(q,"process_pid_max")) {
    if(!result_integer(q,"process_pid_max",0,INT_MAX,&n))return 0;
    if(n>0)maximum=n;
  }
  double batch_min,batch_max,snapshot_max,count,last,next,total;
  const cJSON *scan=cJSON_GetObjectItemCaseSensitive(batch,"scan_complete"),
      *more=cJSON_GetObjectItemCaseSensitive(batch,"has_more"),
      *truncated=cJSON_GetObjectItemCaseSensitive(root,"truncated");
  if(minimum>maximum || !cJSON_IsBool(scan) || !cJSON_IsBool(more) || !cJSON_IsBool(truncated) ||
      !result_integer(batch,"pid_min",1,INT_MAX,&batch_min) || batch_min!=minimum ||
      !result_integer(batch,"pid_max",1,INT_MAX,&batch_max) || batch_max!=maximum ||
      !result_integer(batch,"snapshot_pid_max",0,INT_MAX,&snapshot_max) ||
      (snapshot_max && (snapshot_max<minimum || snapshot_max>maximum)) ||
      !result_integer(batch,"returned_count",0,500,&count) || count!=cJSON_GetArraySize(rows) ||
      !result_integer(root,"total",0,500,&total) || total!=count ||
      !result_integer(batch,"last_pid",0,INT_MAX,&last) ||
      !result_integer(batch,"next_pid_min",0,INT_MAX,&next) ||
      cJSON_IsTrue(more)!=cJSON_IsTrue(truncated))return 0;
  double previous=0;
  for(const cJSON *row=rows->child;row;row=row->next) {
    if(strcmp(result_text(row,"type"),"process") || !result_integer(row,"pid",minimum,maximum,&n) ||
        n<=previous || n>snapshot_max)return 0;
    previous=n;
  }
  if(last!=previous || (cJSON_IsTrue(more) && snapshot_max<=last))return 0;
  double expected=cJSON_IsTrue(scan) && cJSON_IsTrue(more) && last>0 && last<snapshot_max?last+1:0;
  if(next!=expected)return 0;
  int scan_failure=0,capacity_failure=0;
  const cJSON *errors=cJSON_GetObjectItemCaseSensitive(root,"errors");
  for(const cJSON *error=errors?errors->child:NULL;error;error=error->next) {
    if(!strcmp(result_text(error,"source"),"process") &&
        result_member(result_text(error,"code"),"snapshot_failed|enumeration_failed|scan_limit|oom|collector_failed"))scan_failure=1;
    if(!strcmp(result_text(error,"source"),"command_result_transport") &&
        !strcmp(result_text(error,"code"),"result_truncated"))capacity_failure=1;
  }
  return cJSON_IsTrue(scan)!=scan_failure && cJSON_IsTrue(more)==capacity_failure;
}
static cJSON *result_live_row(const cJSON *q,const cJSON *row,const cJSON *eventlog_batch) {
  const char *type=result_text(row,"type");
  if(!cJSON_IsObject(row)||!result_query_category(q,type))return NULL;
  cJSON *out=cJSON_CreateObject();if(!out)return NULL;
  int ok=0;
  if(!strcmp(type,"process")) {
    const char *cmd=result_text(q,"process_cmdline"),*engine=result_text(q,"script_engine");
    if(!*cmd)cmd=result_text(q,"script_content");
    ok=result_contains(result_text(row,"cmdline"),cmd) &&
       (!*engine || result_contains(result_text(row,"name"),engine) || result_contains(result_text(row,"cmdline"),engine)) &&result_filter_text(q,"process_name",row,"name",0) && result_filter_text(q,"process_path",row,"path",0) &&
       result_filter_text(q,"process_cmdline",row,"cmdline",0) && result_filter_text(q,"process_user",row,"user",0) &&
       result_rtq_optional_number(q,"process_pid_min",row,"pid",-1) && result_rtq_optional_number(q,"process_pid_max",row,"pid",1) &&
       result_copy_fields(out,row,"type|name|path","pid","");
    if(ok && (*cmd || *engine))ok=result_copy_fields(out,row,"cmdline","","");
    if(ok && *result_text(q,"process_user"))ok=result_copy_fields(out,row,"user","","");
  } else if(!strcmp(type,"network")) {
    ok=result_filter_text(q,"network_remote_ip",row,"remote_ip",0) && result_rtq_optional_number(q,"network_remote_port",row,"remote_port",0) &&
       result_rtq_network_state(q,row) && (!*result_text(q,"network_proto") || result_equal_icase(result_text(q,"network_proto"),result_text(row,"proto"))) &&
       result_copy_fields(out,row,"type|proto|state|local_ip|remote_ip","pid|local_port|remote_port","");
  } else if(!strcmp(type,"file")) {
    const char *path=result_text(row,"path"),*ext=result_text(q,"file_ext");size_t pn=strlen(path),en=strlen(ext);
    ok=result_filter_text(q,"file_path",row,"path",0) && (!*result_text(q,"file_sha256")||result_equal_icase(result_text(q,"file_sha256"),result_text(row,"sha256"))) &&
       (!en||(pn>=en && result_equal_icase(path+pn-en,ext) && (ext[0]=='.'||(pn>en && path[pn-en-1]=='.')))) &&
       result_copy_fields(out,row,"type|path|sha256|source","size","cache_hit");
  } else if(!strcmp(type,"registry")) {
    const char *path=result_text(q,"registry_path");
    ok=*path && result_registry_key(result_text(row,"key"),path,result_equal_icase(result_text(q,"registry_mode"),"subtree")) &&
       result_filter_text(q,"registry_value",row,"value",0) &&
       result_copy_fields(out,row,"type|key|value|data","reg_type","");
  } else if(!strcmp(type,"eventlog")) {
    const char *channel=result_text(q,"eventlog_channel"),*query=result_text(q,"eventlog_query");
    const cJSON *row_channel=cJSON_GetObjectItemCaseSensitive(row,"channel"),
                *row_query=cJSON_GetObjectItemCaseSensitive(row,"query");
    /* Compact rows inherit only the already verified signed batch scope.
     * Old row fields, if supplied alongside the batch, must still agree. */
    int scope_ok=eventlog_batch?
        ((!row_channel || (cJSON_IsString(row_channel) && !strcmp(row_channel->valuestring,*channel?channel:"System"))) &&
         (!row_query || (cJSON_IsString(row_query) && !strcmp(row_query->valuestring,*query?query:"*")))):
        (!strcmp(result_text(row,"channel"),*channel?channel:"System") &&
         !strcmp(result_text(row,"query"),*query?query:"*"));
    ok=*result_text(row,"provider") && *result_text(row,"timestamp") &&
       result_integer(row,"event_id",0,65535,NULL) && result_integer(row,"record_id",1,9007199254740991.0,NULL) &&
       scope_ok && result_copy_fields(out,row,eventlog_batch?"type|provider|timestamp":"type|channel|query|provider|timestamp",
                                     "event_id|record_id|level|process_id|thread_id","");
  } else if(!strcmp(type,"persistence")) {
    ok=result_filter_text(q,"persist_name",row,"name",0) &&
       result_filter_text(q,"persist_path",row,"path",0) &&
       result_filter_text(q,"persist_type",row,"persist_type",0) &&
       result_copy_fields(out,row,"type|name|path|persist_type|suspicious_note","size","");
  } else if(!strcmp(type,"kernel_driver") || !strcmp(type,"driver")) {
    ok=result_filter_text(q,"driver_name",row,"name",0) &&
       result_filter_text(q,"driver_path",row,"path",0) &&
       (!*result_text(q,"driver_sha256")||result_equal_icase(result_text(q,"driver_sha256"),result_text(row,"sha256"))) &&
       result_copy_fields(out,row,"type|name|path|sha256|suspicious_note","","");
  } else if(!strcmp(type,"artifact")) {
    const char *want_src=result_text(q,"artifact_source");
    ok=(!*want_src || result_equal_icase(want_src,"all") || result_equal_icase(want_src,result_text(row,"source"))) &&
       result_filter_text(q,"artifact_value",row,"raw_value",0) &&
       result_copy_fields(out,row,"type|source|value_name|raw_value","","suspicious");
  } else if(!strcmp(type,"memory_region")) {
    ok=result_filter_text(q,"memory_process",row,"process_name",0) &&
       result_rtq_optional_number(q,"memory_pid",row,"pid",0) &&
       result_copy_fields(out,row,"type|process_name|base_addr|alloc_type|protect|backed_file","pid|region_size","");
  }
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *result_cached_row(const cJSON *q,const cJSON *row,const cJSON *contract,const EdrCommandResultAuthorization *a) {
  if(!cJSON_IsObject(row))return NULL;
  if(!strcmp(result_text(row,"type"),"file")) {
    /* Hash-cache records use the same file purpose and no event timestamp. */
    if(!*result_text(q,"file_sha256"))return NULL;
    cJSON *request=cJSON_CreateObject();if(!request)return NULL;
    cJSON_AddStringToObject(request,"file_sha256",result_text(q,"file_sha256"));
    cJSON_AddStringToObject(request,"file_path",result_text(q,"file_path"));
    cJSON_AddStringToObject(request,"file_ext",result_text(q,"file_ext"));
    cJSON *out=result_live_row(request,row,NULL);cJSON_Delete(request);return out;
  }
  double ts,issued,window;
  if(*result_text(q,"file_sha256"))return NULL; /* this scope selects only the hash-cache result shape */
  if(!result_filter_generation(q,"process_start_key",row) ||
      !result_filter_generation(q,"process_creation_filetime_100ns",row) ||
      !result_filter_text(q,"registry_key_contains",row,"registry_key",0) ||
      !result_integer(row,"event_time_ns",1,9007199254740991.0*1000,&ts) ||
      !result_integer(contract,"issued_unix_ms",1,9007199254740991.0,&issued) ||
      !result_integer(contract,"window_s",1,604800,&window) ||
      ts < (issued-window*1000)*1000000 || ts>(issued+300000)*1000000 ||
      strcmp(result_text(row,"endpoint_id"),a->endpoint_id) ||
      !result_filter_number(contract,"event_type",row,"type",0) ||
      !result_filter_number(q,"pid",row,"pid",0) ||
      !result_filter_number(q,"remote_port",row,"dst_port",0) ||
      !result_filter_text(q,"process_name",row,"process_name",0) ||
      !result_filter_text(q,"process_path",row,"exe_path",0) ||
      !result_filter_text(q,"process_cmdline",row,"cmdline",0) ||
      !result_filter_text(q,"remote_ip",row,"remote_ip",1) ||
      !result_filter_text(q,"file_path",row,"file_path",0))return NULL;
  cJSON *out=cJSON_CreateObject();if(!out)return NULL;
  int ok=result_copy_fields(out,row,"source|endpoint_id|process_name|exe_path|process_start_key|process_creation_filetime_100ns|process_generation_source|source_completeness|source_truncated_fields","type|pid|ppid","");
  const cJSON *window_state=cJSON_GetObjectItemCaseSensitive(row,"context_window_state");
  const cJSON *window_gap=cJSON_GetObjectItemCaseSensitive(row,"context_window_gap_reason");
  if(ok && (window_state || window_gap)) {
    ok=cJSON_IsString(window_state) && cJSON_IsString(window_gap) &&
        edr_evidence_window_metadata_valid(window_state->valuestring,window_gap->valuestring) &&
        result_copy_fields(out,row,"context_window_state|context_window_gap_reason","","");
  }
  /* Nanosecond event time is an existing JSON double field. Preserve its
   * representation after checking the signed query time window above. */
  if(ok)ok=cJSON_AddItemToObject(out,"event_time_ns",cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(row,"event_time_ns"),1));
  if(ok && *result_text(q,"process_cmdline"))ok=result_copy_fields(out,row,"cmdline","","");
  const cJSON *event_kind=cJSON_GetObjectItemCaseSensitive(contract,"event_type");
  int file_kind=cJSON_IsNumber(event_kind)&&event_kind->valuedouble==EDR_EVENT_FILE_WRITE;
  int dns_kind=cJSON_IsNumber(event_kind)&&event_kind->valuedouble==EDR_EVENT_NET_DNS_QUERY;
  int registry_kind=cJSON_IsNumber(event_kind)&&event_kind->valuedouble==EDR_EVENT_REG_SET_VALUE;
  if(ok && dns_kind)ok=result_copy_fields(out,row,"dns_query","","");
  if(ok && (registry_kind || *result_text(q,"registry_key_contains")))ok=result_copy_fields(out,row,"registry_key|registry_value|registry_op","","");
  int network_kind=cJSON_IsNumber(event_kind)&&event_kind->valuedouble==EDR_EVENT_NET_CONNECT;
  if(ok && (*result_text(q,"file_path")||*result_text(q,"file_sha256")||file_kind))ok=result_copy_fields(out,row,"file_path","","");
  if(ok && (*result_text(q,"remote_ip")||cJSON_HasObjectItem(q,"remote_port")||network_kind))ok=result_copy_fields(out,row,"remote_ip","dst_port","");
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *result_query(const cJSON *root,const cJSON *contract,const EdrCommandResultAuthorization *a,int cached) {
  const cJSON *q=cJSON_GetObjectItemCaseSensitive(contract,"request");
  const cJSON *rows=cJSON_GetObjectItemCaseSensitive(root,cached?"rows":"results");
  double max_rows;if(!cJSON_IsObject(q)||!cJSON_IsArray(rows)||!result_integer(contract,"max_rows",1,cached?1000:500,&max_rows)||cJSON_GetArraySize(rows)>max_rows)return NULL;
  const cJSON *meta=cJSON_GetObjectItemCaseSensitive(root,"meta");
  const cJSON *eventlog_batch=cached?NULL:cJSON_GetObjectItemCaseSensitive(meta,"eventlog");
  if(eventlog_batch && !result_rtq_eventlog_batch(q,eventlog_batch))return NULL;
  const cJSON *process_batch=cached?NULL:cJSON_GetObjectItemCaseSensitive(meta,"process");
  if(process_batch && (eventlog_batch || !result_rtq_process_batch(q,root,process_batch,rows)))return NULL;
  cJSON *out=cJSON_CreateObject(),*projected=cJSON_CreateArray();
  if(!out||!projected){cJSON_Delete(out);cJSON_Delete(projected);return NULL;}
  cJSON_AddItemToObject(out,cached?"rows":"results",projected);
  for(const cJSON *row=rows->child;row;row=row->next) {
    cJSON *item=cached?result_cached_row(q,row,contract,a):result_live_row(q,row,eventlog_batch);
    if(!item||!cJSON_AddItemToArray(projected,item)){cJSON_Delete(item);cJSON_Delete(out);return NULL;}
  }
  const cJSON *incomplete=cJSON_GetObjectItemCaseSensitive(root,cached?"partial":"truncated");
  if(incomplete && !cJSON_IsBool(incomplete)){cJSON_Delete(out);return NULL;}
  /* Missing completeness is unknown, never silently reported as complete. */
  int partial=!incomplete || cJSON_IsTrue(incomplete);
  if(cached) {
    cJSON_AddStringToObject(out,"source","mixed");
    cJSON_AddBoolToObject(out,"partial",partial);
    cJSON_AddNumberToObject(out,"rows_returned",cJSON_GetArraySize(rows));
    const cJSON *availability=cJSON_GetObjectItemCaseSensitive(root,"availability_reason");
    const cJSON *absence=cJSON_GetObjectItemCaseSensitive(root,"absence_is_evidence");
    if (availability || absence) {
      if (!cJSON_IsString(availability) || !cJSON_IsFalse(absence) ||
          !result_member(availability->valuestring,"available|outside_retention_window|not_collected_or_expired") ||
          (cJSON_GetArraySize(rows)>0 && strcmp(availability->valuestring,"available")) ||
          (cJSON_GetArraySize(rows)==0 && !strcmp(availability->valuestring,"available"))) {
        cJSON_Delete(out); return NULL;
      }
      if (!cJSON_AddStringToObject(out,"availability_reason",availability->valuestring) ||
          !cJSON_AddBoolToObject(out,"absence_is_evidence",0)) { cJSON_Delete(out); return NULL; }
    }
    const cJSON *manifest=cJSON_GetObjectItemCaseSensitive(root,"manifest");
    if(manifest) {
      double issued,window;
      if(!cJSON_IsObject(manifest) || !result_integer(contract,"issued_unix_ms",1,INT64_MAX/1000000LL-300000,&issued) ||
          !result_integer(contract,"window_s",1,604800,&window)) { cJSON_Delete(out); return NULL; }
      cJSON *bound=edr_evidence_recall_manifest(projected,(int64_t)issued,(int64_t)window,partial);
      if(!bound || !cJSON_AddItemToObject(out,"manifest",bound)) { cJSON_Delete(bound); cJSON_Delete(out); return NULL; }
    }
  } else {
    cJSON_AddNumberToObject(out,"total",cJSON_GetArraySize(rows));
    cJSON_AddBoolToObject(out,"truncated",partial);
    const cJSON *collection_partial=cJSON_GetObjectItemCaseSensitive(root,"partial");
    if(collection_partial && !cJSON_IsBool(collection_partial)){cJSON_Delete(out);return NULL;}
    if(cJSON_IsTrue(collection_partial))cJSON_AddBoolToObject(out,"partial",1);
    if(eventlog_batch) {
      cJSON *projected_meta=cJSON_CreateObject(),*projected_eventlog=cJSON_CreateObject();
      if(!projected_meta || !projected_eventlog || !result_copy_fields(projected_eventlog,eventlog_batch,"schema|channel|query","","")) {
        cJSON_Delete(projected_meta);cJSON_Delete(projected_eventlog);cJSON_Delete(out);return NULL;
      }
      if(!cJSON_AddItemToObject(projected_meta,"eventlog",projected_eventlog)) {
        cJSON_Delete(projected_eventlog);cJSON_Delete(projected_meta);cJSON_Delete(out);return NULL;
      }
      if(!cJSON_AddItemToObject(out,"meta",projected_meta)) {
        cJSON_Delete(projected_meta);cJSON_Delete(out);return NULL;
      }
    }
    if(process_batch) {
      cJSON *projected_meta=cJSON_AddObjectToObject(out,"meta"),*projected_process=cJSON_CreateObject();
      if(!projected_meta || !projected_process || !result_copy_fields(projected_process,process_batch,
          "schema|order","pid_min|pid_max|snapshot_pid_max|returned_count|last_pid|next_pid_min","scan_complete|has_more")) {
        cJSON_Delete(projected_process);cJSON_Delete(out);return NULL;
      }
      if(!cJSON_AddItemToObject(projected_meta,"process",projected_process)) {
        cJSON_Delete(projected_process);cJSON_Delete(out);return NULL;
      }
    }
    if(result_query_category(q,"file")) {
      const cJSON *hash=cJSON_GetObjectItemCaseSensitive(meta,"file_hash");
      if(hash) {
        if(!cJSON_IsObject(hash) ||
           !result_member(result_text(hash,"cache_status"),"not_requested|hit|miss|unavailable") ||
           (cJSON_HasObjectItem(hash,"scope") && !result_member(result_text(hash,"scope"),"cache_only|cache_and_exact_path|path_scan|bounded_default_roots"))) {cJSON_Delete(out);return NULL;}
        cJSON *projected_hash=cJSON_CreateObject();
        if(!projected_hash || !result_copy_fields(projected_hash,hash,
            "scope|cache_status","cache_hits|cache_candidates_scanned","cache_attempted|path_scanned")) {
          cJSON_Delete(projected_hash);cJSON_Delete(out);return NULL;
        }
        cJSON *projected_meta=cJSON_GetObjectItemCaseSensitive(out,"meta");
        if(!projected_meta)projected_meta=cJSON_AddObjectToObject(out,"meta");
        if(!projected_meta){cJSON_Delete(projected_hash);cJSON_Delete(out);return NULL;}
        if(!cJSON_AddItemToObject(projected_meta,"file_hash",projected_hash)) {
          cJSON_Delete(projected_hash);cJSON_Delete(out);return NULL;
        }
      }
    }
    const cJSON *guardrail=cJSON_GetObjectItemCaseSensitive(meta,"guardrail");
    if(guardrail) {
      if(!cJSON_IsObject(guardrail) ||
         !result_member(result_text(guardrail,"state"),"ok|throttled_completed|watchdog_killed") ||
         (cJSON_HasObjectItem(guardrail,"profile") && !result_member(result_text(guardrail,"profile"),"STANDARD|STRICT"))) {
        cJSON_Delete(out);return NULL;
      }
      cJSON *projected_guard=cJSON_CreateObject();
      if(!projected_guard || !result_copy_fields(projected_guard,guardrail,
          "profile|state","cpu_cap_pct|mem_limit_mb|rss_mb|elapsed_ms","")) {
        cJSON_Delete(projected_guard);cJSON_Delete(out);return NULL;
      }
      cJSON *projected_meta=cJSON_GetObjectItemCaseSensitive(out,"meta");
      if(!projected_meta)projected_meta=cJSON_AddObjectToObject(out,"meta");
      if(!projected_meta){cJSON_Delete(projected_guard);cJSON_Delete(out);return NULL;}
      if(!cJSON_AddItemToObject(projected_meta,"guardrail",projected_guard)) {
        cJSON_Delete(projected_guard);cJSON_Delete(out);return NULL;
      }
    }
    /* Errors are finite diagnostics. Free text and sampler detail stay local. */
    cJSON *errors=cJSON_CreateArray();if(!errors){cJSON_Delete(out);return NULL;}
    cJSON_AddItemToObject(out,"errors",errors);
    const cJSON *input=cJSON_GetObjectItemCaseSensitive(root,"errors");
    if(input && (!cJSON_IsArray(input)||cJSON_GetArraySize(input)>32)){cJSON_Delete(out);return NULL;}
    int warnings=0;
    for(const cJSON *error=input?input->child:NULL;error;error=error->next) {
      const char *source=result_text(error,"source"),*code=result_text(error,"code");
      if(!result_member(source,"process|process_cmdline|parent_cmdline|network|registry|eventlog|file|file_hash_cache|command_result_transport|watchdog|persistence|kernel_driver|artifact|memory_region") ||
         !result_member(code,"snapshot_failed|too_long|collector_unavailable|partial_access|collector_failed|partial_failure|invalid_hive|access_denied|key_not_found|invalid_utf8|query_failed|render_context_failed|enumeration_failed|oom|sampler_timeout|sampler_failed|process_path_unsupported|cache_query_failed|platform_unsupported|result_truncated|scan_limit|scan_depth_limit|field_unavailable|hash_size_limit|path_not_found|watchdog_killed")) {cJSON_Delete(out);return NULL;}
      cJSON *item=cJSON_CreateObject();if(!item){cJSON_Delete(out);return NULL;}
      const cJSON *retryable=cJSON_GetObjectItemCaseSensitive(error,"retryable");
      if(retryable && !cJSON_IsBool(retryable)){cJSON_Delete(item);cJSON_Delete(out);return NULL;}
      /* Classify finite codes here so free text or a forged severity cannot
       * downgrade a real collection failure. This survives durable replay. */
      int warning=result_member(code,"partial_access|result_truncated|scan_limit|scan_depth_limit|field_unavailable|hash_size_limit");
      cJSON_AddStringToObject(item,"source",source);cJSON_AddStringToObject(item,"code",code);
      cJSON_AddStringToObject(item,"severity",warning?"warning":"error");
      cJSON_AddBoolToObject(item,"retryable",cJSON_IsTrue(retryable));
      cJSON_AddItemToArray(errors,item);
      if(warning)warnings++;
    }
    if(cJSON_GetArraySize(errors))cJSON_AddNumberToObject(out,"warning_count",warnings);
    cJSON_AddItemToObject(out,"error",cJSON_GetArraySize(errors)>warnings?cJSON_CreateString("collector_diagnostic"):cJSON_CreateNull());
  }
  return out;
}
/* The open receipt is a control fact from the session owner, not stdout.
 * Keep a fixed banner for supported consumers without copying the requested
 * shell or accepting a generic successful command as an opened session. */
static cJSON *result_shell_open(const cJSON *root,const EdrCommandResultAuthorization *a,int exit_code) {
  if(exit_code || strcmp(a->command_type,"shell_open") || !a->command_id[0] ||
      strlen(a->command_id)>=EDR_SS_ID_LEN || strcmp(result_text(root,"schema"),"edr.shell.session.v1") ||
      strcmp(result_text(root,"session_id"),a->command_id) || strcmp(result_text(root,"status"),"ok") ||
      !result_integer(root,"exit_code",0,0,NULL) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root,"closed")))return NULL;
  cJSON *out=cJSON_CreateObject();if(!out)return NULL;
  if(!cJSON_AddStringToObject(out,"schema","edr.shell.session.v1") ||
      !cJSON_AddStringToObject(out,"session_id",a->command_id) ||
      !cJSON_AddStringToObject(out,"status","ok") || !cJSON_AddNumberToObject(out,"exit_code",0) ||
      !cJSON_AddBoolToObject(out,"closed",0) ||
      !cJSON_AddStringToObject(out,"raw_detail","shell session opened: authorized session")) {
    cJSON_Delete(out);return NULL;
  }
  return out;
}
static cJSON *result_shell(const cJSON *root,const cJSON *contract,const EdrCommandResultAuthorization *a,int stream) {
  if(!cJSON_IsObject(root))return NULL;
  const char *data=result_text(root,stream?"data":"output");
  if(strlen(data)>(stream?2048u:8191u))return NULL;
  cJSON *out=cJSON_CreateObject();if(!out)return NULL;int ok;
  if(stream) {
    double seq,chunks;
    ok=!strcmp(result_text(root,"schema"),"edr.shell.stream.v1") && !strcmp(result_text(root,"session_id"),a->command_id) &&
       !strcmp(result_text(root,"stream"),"stdout") && result_integer(contract,"max_chunks",1,63,&chunks) &&
       result_integer(root,"seq",1,chunks,&seq) &&
       result_copy_fields(out,root,"schema|session_id|stream|data","seq|exit_code","closed");
  } else {
    const cJSON *q=cJSON_GetObjectItemCaseSensitive(contract,"request");
    const char *command=result_text(q,"command");if(!*command)command=result_text(q,"cmd");
    char digest[65];
    ok=*command && edr_sha256_hex((const uint8_t *)command,strlen(command),digest)==0 &&
        (!strcmp(result_text(root,"command"),command)||!strcmp(result_text(root,"command_sha256"),digest)) &&
        result_copy_fields(out,root,"output","exit_code|timeout_sec","output_truncated") &&
        cJSON_AddStringToObject(out,"command_sha256",digest);
  }
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
#include "command_result_typed.inc"
#include "command_result_file_metadata.inc"
#include "command_result_alert_window.inc"
#include "command_result_ordinary_history.inc"

int edr_command_result_project_detail(const EdrCommandResultAuthorization *a,const char *type,
    int status,int exit_code,const char *detail,char *out,size_t cap) {
  if(!a||!type||!detail||!out||!cap||!a->content_contract[0]||strlen(detail)>=EDR_COMMAND_STATE_DETAIL_CAP)return -1;
  cJSON *contract=edr_egress_parse_purpose_object(a->content_contract,strlen(a->content_contract)),*raw=edr_egress_parse_purpose_object(detail,strlen(detail)),*inner=NULL,*projected=NULL;
  const char *kind=result_text(contract,"kind");double max_bytes;
  if(strcmp(result_text(contract,"schema"),"edr.command.result-purpose.v1")||!result_integer(contract,"max_bytes",1,16383,&max_bytes))goto done;
  /* A pre-v2 writer can renew a durable grant during rollback. Recheck its
   * signed root lifetime on every send, including failed executions. */
  if (status != 1 && !strcmp(kind, EDR_ORDINARY_HISTORY_COMMAND)) {
    EdrOrdinaryHistoryPageQuery page;
    if (strcmp(type, a->command_type) || strcmp(type, kind) ||
        !ordinary_page_scope(cJSON_GetObjectItemCaseSensitive(contract, "request"), &page) ||
        a->expires_unix_ms <= 0 || a->expires_unix_ms > page.expires_unix_ms) goto done;
  }
  const cJSON *wrapper_raw=cJSON_GetObjectItemCaseSensitive(raw,"raw_detail");
  const cJSON *body=raw;
  if(cJSON_IsString(wrapper_raw) && !*result_text(raw,"schema") && cJSON_HasObjectItem(raw,"task_id")) {
    if(strcmp(result_text(raw,"task_id"),a->command_id))goto done;
    inner=edr_egress_parse_purpose_object(wrapper_raw->valuestring,strlen(wrapper_raw->valuestring));body=inner;}
  if(!strcmp(type,"REFRESH_ATTACK_SURFACE") && !strcmp(type,a->command_type) && !strcmp(kind,"attack_surface") &&
      !strcmp(result_text(body,"schema"),"edr.command.status.v1") &&
      (cJSON_GetArraySize(body)==1 ||
       (cJSON_GetArraySize(body)==4 && result_integer(body,"status",status,status,NULL) &&
        result_integer(body,"exit_code",exit_code,exit_code,NULL) &&
        !strcmp(result_text(body,"diagnostic"),status==1?"command_completed":status==2?"command_rejected":"command_failed"))))
    projected=result_status(status,exit_code);
  else if (!strcmp(type, "alert_file_metadata_v1") &&
           !strcmp(a->command_type, type) && !strcmp(kind, type)) {
    projected = result_file_metadata(body,
        cJSON_GetObjectItemCaseSensitive(contract, "request"), status, exit_code);
  }
  else if(status!=1 && !strcmp(result_text(body,"schema"),"edr.command.status.v1")) {
    projected=result_status(status,exit_code);
    if(projected && status==2 && exit_code==19 && !strcmp(type,"agent_update") &&
       !strcmp(type,a->command_type) && !strcmp(kind,"status") &&
       result_integer(body,"status",2,2,NULL) && result_integer(body,"exit_code",19,19,NULL) &&
       result_member(result_text(body,"diagnostic"),
           "agent_update_publisher_subject_length_invalid|agent_update_payload_contract_rejected")) {
      if(!cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(projected,"diagnostic"),result_text(body,"diagnostic"))) {
        cJSON_Delete(projected);projected=NULL;
      }
    }
  }
  else if(status==1 && !strcmp(type,"shell_open") && !strcmp(kind,"shell_stream"))projected=result_shell_open(body,a,exit_code);
  else if(!strcmp(type,"shell_stream") && !strcmp(kind,"shell_stream"))projected=result_shell(body,contract,a,1);
  else if(!strcmp(type,"rtr_shell") && !strcmp(kind,"shell_output") && body && cJSON_HasObjectItem(body,"output"))projected=result_shell(body,contract,a,0);
  else if(status==1 && !strcmp(type,"reg_query") && !strcmp(a->command_type,type) &&
          !strncmp(a->command_id,"cmd_registry_query_",sizeof("cmd_registry_query_")-1) &&
          !strcmp(kind,"batch_registry"))projected=result_query(body,contract,a,0);
  else if(status==1 && !strcmp(type,"rtq_execute") && !strcmp(kind,"rtq"))projected=result_query(body,contract,a,0);
  else if(status==1 && edr_is_private_window_command(type)) {
    const char *wire=inner ? wrapper_raw->valuestring : detail;
    if (!exit_code && !strcmp(type,a->command_type) && !strcmp(kind,type) &&
        strlen(wire)<=(size_t)max_bytes && window_wire_valid((const uint8_t *)wire,strlen(wire)))
      projected=!strcmp(type,ALERT_WINDOW_COMMAND) ? result_alert_window(body,contract,a)
                                                   : result_ordinary_page(body,contract,a);
  }
  else if(status==1 && result_member(type,"rtq_query|rtr_list_connections") && !strcmp(type,a->command_type) && !strcmp(kind,"cached_rtq"))projected=result_query(body,contract,a,1);
  else if(status==1 && !strcmp(type,"rtr_process_tree") && !strcmp(kind,"parent_context"))projected=result_parent_context(body,contract,a);
  else if(!strcmp(type,a->command_type) && !strcmp(kind,"typed")) {
    int rc=result_typed(type,a->command_id,body,cJSON_GetObjectItemCaseSensitive(contract,"request"),status,exit_code,&projected);
    if(rc<0 || (rc==0&&status==1))goto done;
    if(rc==0)projected=result_status(status,exit_code);
  }
  else if(!strcmp(type,a->command_type) && (!strcmp(kind,"status") || status!=1))projected=result_status(status,exit_code);
  if(projected && cJSON_PrintPreallocated(projected,out,(int)cap,0) && strlen(out)<=(size_t)max_bytes) {
    cJSON_Delete(projected);cJSON_Delete(inner);cJSON_Delete(raw);cJSON_Delete(contract);return 0;
  }
done:
  cJSON_Delete(projected);cJSON_Delete(inner);cJSON_Delete(raw);cJSON_Delete(contract);return -1;
}
