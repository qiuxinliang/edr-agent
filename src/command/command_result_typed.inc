/* Purpose-specific result projections. Included by the durable result owner;
 * these routines inspect synthetic/producer JSON, never perform the action.
 * Unknown members stay local. No diagnostic prose, stdout, memory bytes or
 * arbitrary nested objects are copied through a schema label. */
static int typed_text_valid(const char *s,size_t cap) {
  if(!s || strlen(s)>cap)return 0;
  for(const unsigned char *p=(const unsigned char*)s;*p;p++)if(*p<32u)return 0;
  return 1;
}
static int typed_hex(const char *s,size_t count) {
  return s && strlen(s)==count && strspn(s,"0123456789abcdefABCDEF")==count;
}
static int typed_address(const char *s) {
  size_t n=s?strlen(s):0;
  return n>=3 && n<=18 && s[0]=='0' && s[1]=='x' && strspn(s+2,"0123456789abcdefABCDEF")==n-2;
}
static int typed_decimal(const char *s) {
  return s && *s && strlen(s)<=20 && strspn(s,"0123456789")==strlen(s);
}
static cJSON *typed_fields(const cJSON *src,const char *strings,const char *numbers,const char *booleans) {
  if(!cJSON_IsObject(src))return NULL;
  cJSON *out=cJSON_CreateObject();if(!out)return NULL;
  if(!result_copy_fields(out,src,strings,numbers,booleans)){cJSON_Delete(out);return NULL;}
  for(const cJSON *v=out->child;v;v=v->next)if(cJSON_IsString(v)&&!typed_text_valid(v->valuestring,4096)){cJSON_Delete(out);return NULL;}
  return out;
}
static int typed_add_object(cJSON *dst,const char *key,cJSON *value) {
  if(!value)return 0;
  if(!cJSON_AddItemToObject(dst,key,value)){cJSON_Delete(value);return 0;}return 1;
}
static int typed_real(cJSON *out,const cJSON *src,const char *key,double cap) {
  const cJSON *n=cJSON_GetObjectItemCaseSensitive(src,key);if(!n)return 1;
  return cJSON_IsNumber(n) && n->valuedouble>=0 && n->valuedouble<=cap && cJSON_AddNumberToObject(out,key,n->valuedouble)!=NULL;
}
static int typed_enum(const cJSON *src,const char *key,const char *values,int optional) {
  const cJSON *v=cJSON_GetObjectItemCaseSensitive(src,key);
  return (!v&&optional) || (cJSON_IsString(v) && result_member(v->valuestring,values));
}
static cJSON *typed_names(const cJSON *src,unsigned limit,size_t width) {
  if(!cJSON_IsArray(src)||cJSON_GetArraySize(src)>(int)limit)return NULL;
  cJSON *out=cJSON_CreateArray();if(!out)return NULL;
  for(const cJSON *v=src->child;v;v=v->next) {
    if(!cJSON_IsString(v)||!v->valuestring[0]||strlen(v->valuestring)>width||strspn(v->valuestring,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")!=strlen(v->valuestring)||!cJSON_AddItemToArray(out,cJSON_Duplicate(v,1))){cJSON_Delete(out);return NULL;}
  }return out;
}
static cJSON *typed_receipt(const cJSON *src) {
  cJSON *out=typed_fields(src,"sha256|object_key|upload_status|type|content_type","","");if(!out)return NULL;
  const char *hash=result_text(out,"sha256"),*key=result_text(out,"object_key");
  int ok=(!*hash||typed_hex(hash,64))&&strlen(key)<=1024u&&strpbrk(key,"?@\r\n")==NULL;
  if(cJSON_HasObjectItem(out,"upload_status"))ok=ok&&typed_enum(out,"upload_status","ok|failed|not_requested|pending|policy_held",0);
  if(cJSON_HasObjectItem(out,"type"))ok=ok&&typed_enum(out,"type","pmfe_region|pmfe_result|pmfe_reconstructed_pe",0);
  if(cJSON_HasObjectItem(out,"content_type"))ok=ok&&!strcmp(result_text(out,"content_type"),"application/json");
  if(!strcmp(result_text(out,"upload_status"),"ok"))ok=ok&&typed_hex(hash,64)&&*key;
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *typed_pmfe_region(const cJSON *src,const cJSON *request) {
  cJSON *out=typed_fields(src,"base|allocation_base|protection|allocation_protection|kind|mapped_path|sha256","size_bytes|bytes_sampled","read_ok|image_header_valid|private_executable");if(!out)return NULL;
  int ok=typed_address(result_text(out,"base"))&&typed_address(result_text(out,"allocation_base"))&&typed_real(out,src,"score",1)&&typed_real(out,src,"entropy",8);
  const char *hash=result_text(out,"sha256");ok=ok&&(!*hash||typed_hex(hash,64));
  ok=ok&&typed_enum(out,"kind","private_exec|private|image|mapped|memfd_exec|deleted_exec",0);
  const char *protections="UNKNOWN|NOACCESS|R|RW|WC|X|RX|RWX|RXWC|UNKNOWN+GUARD|NOACCESS+GUARD|R+GUARD|RW+GUARD|WC+GUARD|X+GUARD|RX+GUARD|RWX+GUARD|RXWC+GUARD";
  ok=ok&&typed_enum(out,"protection",protections,0)&&typed_enum(out,"allocation_protection",protections,0);
  const cJSON *pe=cJSON_GetObjectItemCaseSensitive(src,"pe");
  if(pe){cJSON *v=typed_fields(pe,"arch","sections|timestamp|entrypoint_rva","");if(v&&!typed_enum(v,"arch","x86|x64|arm64|arm64ec|other",0)){cJSON_Delete(v);v=NULL;}ok=typed_add_object(out,"pe",v)&&ok;}
  const cJSON *threads=cJSON_GetObjectItemCaseSensitive(src,"thread_starts");
  if(threads){cJSON *a=cJSON_CreateArray();ok=ok&&cJSON_IsArray(threads)&&cJSON_GetArraySize(threads)<=8;for(const cJSON *v=threads->child;v&&ok;v=v->next){cJSON *t=typed_fields(v,"start_address","tid","");if(!t||!typed_address(result_text(t,"start_address"))||!cJSON_AddItemToArray(a,t)){cJSON_Delete(t);ok=0;}}ok=typed_add_object(out,"thread_starts",a)&&ok;}
  const cJSON *hits=cJSON_GetObjectItemCaseSensitive(src,"yara_hits");
  if(hits)ok=typed_add_object(out,"yara_hits",typed_names(hits,4,128))&&ok;
  for(unsigned i=0;i<2;i++){const char *name=i?"reconstruction":"evidence";const cJSON *v=cJSON_GetObjectItemCaseSensitive(src,name);if(v){cJSON *r=typed_receipt(v);if(i&&r){if(!typed_enum(v,"status","not_pe|invalid_pe|invalid_headers|unsupported_pe|invalid_sections|size_limit|allocation_failed|path_failed|write_failed|partial|complete",0)||!cJSON_AddStringToObject(r,"status",result_text(v,"status"))){cJSON_Delete(r);r=NULL;}}ok=typed_add_object(out,name,r)&&ok;}}
  (void)request; /* extraction/upload permissions remain with the artifact owner */
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *typed_pmfe(const char *command_id,const cJSON *body,const cJSON *request) {
  if(strcmp(result_text(body,"task_id"),command_id)||!typed_enum(body,"status","completed_clean|completed_suspicious|partial|failed",0)||!typed_enum(body,"verdict","clean|inconclusive|suspicious",0))return NULL;
  const cJSON *target=cJSON_GetObjectItemCaseSensitive(body,"target");double pid,want;
  if(!result_integer(target,"pid",1,2147483647,&pid)||!result_integer(request,"pid",1,2147483647,&want)||pid!=want)return NULL;
  cJSON *out=typed_fields(body,"schema|status|verdict|task_id","","artifact_upload_failed");if(!out)return NULL;
  int ok=typed_add_object(out,"target",typed_fields(target,"path","pid",""));
  const cJSON *scan=cJSON_GetObjectItemCaseSensitive(body,"scan");
  ok=typed_add_object(out,"scan",typed_fields(scan,"","started_unix_ms|finished_unix_ms|duration_ms|regions_total|regions_read|read_failures|threads_total|thread_start_matches|thread_query_failures|bytes_sampled","truncated"))&&ok;
  const cJSON *signals=cJSON_GetObjectItemCaseSensitive(body,"signals");
  cJSON *s=typed_fields(signals,"yara_status|ave_status|dns_status|module_consistency|module_integrity_scope","stomp_suspicious|mz_hits|dns_hits|regions_scanned|private_exec|private_exec_image_hits|private_exec_thread_starts|cow_dirty_image_pages|hw_breakpoint_threads|sensitive_handle_hits|memfd_exec|deleted_exec","");
  if(s){ok=typed_real(s,signals,"dns_best",1)&&typed_real(s,signals,"ave_max_score",1)&&typed_real(s,signals,"entropy_max",8)&&ok;const char *names[]={"yara_status","ave_status","dns_status"};for(unsigned i=0;i<3;i++)ok=typed_enum(s,names[i],i==0?"disabled|no_candidate|running|failed|completed|unsupported|unavailable":"disabled|no_candidate|running|failed|completed|unsupported",1)&&ok;}
  if(s){const char *consistency=result_text(s,"module_consistency"),*scope=result_text(s,"module_integrity_scope");ok=(!*consistency||result_member(consistency,"ok|mismatch|unknown"))&&(!*scope||result_member(scope,"module_header_prefix|file_header_prefix|not_requested"))&&ok;}
  ok=typed_add_object(out,"signals",s)&&ok;
  const cJSON *regions=cJSON_GetObjectItemCaseSensitive(body,"regions");
  if(regions){cJSON *a=cJSON_CreateArray();ok=ok&&cJSON_IsArray(regions)&&cJSON_GetArraySize(regions)<=8;for(const cJSON *v=regions->child;v&&ok;v=v->next){cJSON *r=typed_pmfe_region(v,request);if(!r||!cJSON_AddItemToArray(a,r)){cJSON_Delete(r);ok=0;}}ok=typed_add_object(out,"regions",a)&&ok;}
  const cJSON *artifacts=cJSON_GetObjectItemCaseSensitive(body,"artifacts");
  if(artifacts){cJSON *a=cJSON_CreateArray();ok=ok&&cJSON_IsArray(artifacts)&&cJSON_GetArraySize(artifacts)<=17;for(const cJSON *v=artifacts->child;v&&ok;v=v->next){cJSON *r=typed_receipt(v);if(!r||!cJSON_AddItemToArray(a,r)){cJSON_Delete(r);ok=0;}}ok=typed_add_object(out,"artifacts",a)&&ok;}
  const cJSON *evidence=cJSON_GetObjectItemCaseSensitive(body,"evidence");if(evidence)ok=typed_add_object(out,"evidence",typed_receipt(evidence))&&ok;
  /* Keep the observed correlation state; arbitrary explanation prose stays local. */
  const cJSON *correlation=cJSON_GetObjectItemCaseSensitive(body,"correlation");
  if(correlation){cJSON *c=cJSON_CreateObject();const cJSON *cross=cJSON_GetObjectItemCaseSensitive(correlation,"cross_process_write");if(cross){cJSON *v=typed_fields(cross,"status","","");if(v&&!typed_enum(v,"status","not_observed|unknown|observed",0)){cJSON_Delete(v);v=NULL;}ok=typed_add_object(c,"cross_process_write",v)&&ok;}const cJSON *inj=cJSON_GetObjectItemCaseSensitive(correlation,"injection_signal");if(inj){cJSON *i=typed_fields(inj,"status|event_time_ns","age_ms","observed");if(i&&(!typed_enum(i,"status","observed|not_observed|generation_unavailable|unsupported|unsupported_platform",0)||(*result_text(i,"event_time_ns")&&!typed_decimal(result_text(i,"event_time_ns"))))){cJSON_Delete(i);i=NULL;}if(i&&cJSON_HasObjectItem(inj,"scope")){if(strcmp(result_text(inj,"scope"),"process_level_correlation_not_region_writer_attribution")||!cJSON_AddStringToObject(i,"scope","process_level_correlation_not_region_writer_attribution")){cJSON_Delete(i);i=NULL;}}ok=typed_add_object(c,"injection_signal",i)&&ok;}ok=typed_add_object(out,"correlation",c)&&ok;}
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *typed_forensic(const cJSON *body,const cJSON *request,int exit_code) {
  if(!typed_enum(body,"status","success|partial_success|failed|cancelled",0)||!typed_enum(body,"source","agent_builtin|external_collector|velociraptor|builtin|pmfe|local_fallback|libyara|builtin_substring_heuristic|unavailable",0))return NULL;
  cJSON *out=typed_fields(body,"schema|status|source|sha256|object_key|upload_status","total|cpu_limit_percent","truncated|download");if(!out)return NULL;
  cJSON *receipt=typed_receipt(body);if(!receipt){cJSON_Delete(out);return NULL;}cJSON_Delete(receipt);
  /* Artifact paths are local diagnostics; a named requested artifact is a
   * purpose identifier and may be returned only when it equals the request. */
  const char *artifact=result_text(body,"artifact"),*requested=result_text(request,"artifact");
  int ok=cJSON_AddStringToObject(out,"artifact",*requested&&!strcmp(artifact,requested)?artifact:"")!=NULL;
  ok=cJSON_AddStringToObject(out,"error",exit_code?"operation_failed":"")!=NULL&&ok;
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static int typed_path_in_request(const char *path,const cJSON *request) {
  const char *wanted=result_text(request,"target_path");size_t n=strlen(wanted);
  if(!n||!typed_text_valid(path,4096)||strncmp(path,wanted,n))return 0;
  for(const char *p=path;*p;p++)if((p==path||p[-1]=='/'||p[-1]=='\\')&&p[0]=='.'&&p[1]=='.'&&(p[2]==0||p[2]=='/'||p[2]=='\\'))return 0;
  if(!strcmp(result_text(request,"target_type"),"directory"))return path[n]==0||path[n]=='/'||path[n]=='\\'||wanted[n-1]=='/'||wanted[n-1]=='\\';
  return path[n]==0;
}
static cJSON *typed_yara(const cJSON *body,const cJSON *request,int exit_code) {
  cJSON *out=typed_forensic(body,request,exit_code);if(!out)return NULL;
  int ok=result_copy_fields(out,body,"engine|scan_status|target_type|target_path","files_scanned|files_matched|files_completed|scan_errors|files_skipped|bytes_scanned|matches_returned","matched|matches_truncated");
  ok=ok&&typed_enum(out,"engine","libyara|builtin_substring_heuristic|unavailable|external_collector|velociraptor|builtin",1)&&typed_enum(out,"scan_status","completed|failed|degraded|artifact_only",0);
  if(cJSON_HasObjectItem(out,"target_path"))ok=typed_path_in_request(result_text(out,"target_path"),request)&&ok;
  double max_files=1,requested_limit=0;
  if(!strcmp(result_text(request,"target_type"),"directory")) {
    max_files=1000;
    if(result_integer(request,"max_files",1,10000,&requested_limit))max_files=requested_limit;
  }
  const cJSON *scanned=cJSON_GetObjectItemCaseSensitive(body,"files_scanned");
  if(scanned)ok=result_integer(body,"files_scanned",0,max_files,NULL)&&ok;
  const cJSON *matches=cJSON_GetObjectItemCaseSensitive(body,"matches");
  if(matches){cJSON *a=cJSON_CreateArray();ok=ok&&cJSON_IsArray(matches)&&cJSON_GetArraySize(matches)<=64&&cJSON_GetArraySize(matches)<=max_files;for(const cJSON *v=matches->child;v&&ok;v=v->next){cJSON *m=typed_fields(v,"path","","");if(!m||!typed_path_in_request(result_text(m,"path"),request)||!typed_add_object(m,"rules",typed_names(cJSON_GetObjectItemCaseSensitive(v,"rules"),64,128))||!cJSON_AddItemToArray(a,m)){cJSON_Delete(m);ok=0;}}ok=typed_add_object(out,"matches",a)&&ok;}
  if(!ok){cJSON_Delete(out);return NULL;}return out;
}
static cJSON *typed_alert_evaluation(const cJSON *src, const char *expected) {
  if (!expected || !cJSON_IsObject(src) || strcmp(result_text(src, "ref"), expected) ||
      !typed_enum(src, "status", "found|not_available|unavailable", 0)) return NULL;
  if (strcmp(result_text(src, "status"), "found"))
    return typed_fields(src, "ref|status", "", "");
  const char *ns = result_text(src, "event_ns");
  if (!typed_decimal(ns) || ns[0] == '0' || strlen(ns) > 19 ||
      (strlen(ns) == 19 && strcmp(ns, "9223372036854775807") > 0) ||
      !typed_enum(src, "state", "WARMING_UP|ADAPTIVE_ACTIVE|BENIGN_DRIFT_ADAPTING|FROZEN_SUSPICIOUS_DRIFT", 0) ||
      !cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(src, "hard_prior_shortcircuit")) ||
      !cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(src, "drift_triggered"))) return NULL;
  cJSON *out = typed_fields(src, "ref|status|event_ns|state", "", "hard_prior_shortcircuit|drift_triggered");
  if (!out) return NULL;
  static const char *const scores[] = {"total_score","hst_score","markov_score","cms_score",
                                       "hard_ioa_score","static_heur_score"};
  for (size_t n = 0; n < sizeof(scores)/sizeof(scores[0]); ++n) {
    if (!cJSON_IsNumber(cJSON_GetObjectItemCaseSensitive(src, scores[n])) || !typed_real(out, src, scores[n], 1.0)) {
      cJSON_Delete(out);
      return NULL;
    }
  }
  return out;
}

static int result_typed(const char *type,const char *command_id,const cJSON *body,const cJSON *request,int status,int exit_code,cJSON **out) {
  *out=NULL;
  if(!strcmp(type,"get_listener_summary_v1")) {
    if(status!=1)return 0;
    const char *stamp=result_text(body,"sampledAt");
    const cJSON *rows=cJSON_GetObjectItemCaseSensitive(body,"listeners");
    unsigned yr=0,mo=0,dy=0,hh=0,mm=0,ss=0;
    int valid_stamp=sscanf(stamp,"%4u-%2u-%2uT%2u:%2u:%2uZ",&yr,&mo,&dy,&hh,&mm,&ss)==6;
    static const unsigned days[]={0,31,28,31,30,31,30,31,31,30,31,30,31};
    valid_stamp=valid_stamp && yr>=1970 && mo>=1 && mo<=12 && dy>=1 &&
      dy<=days[mo]+(mo==2 && yr%4==0 && (yr%100!=0 || yr%400==0)) && hh<24 && mm<60 && ss<60;

    if(exit_code || !valid_stamp || !result_integer(request,"schema_version",1,1,NULL) ||
       strcmp(result_text(request,"scope"),"listeners_minimal") ||
       !result_integer(body,"schemaVersion",1,1,NULL) || strlen(stamp)!=20 ||
       stamp[4]!='-' || stamp[7]!='-' || stamp[10]!='T' || stamp[13]!=':' || stamp[16]!=':' || stamp[19]!='Z' ||
       strspn(stamp,"0123456789-T:Z")!=20 || !cJSON_IsArray(rows) || cJSON_GetArraySize(rows)>128 ||
       !cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(body,"truncated")))return -1;
    for(const cJSON *v=body->child;v;v=v->next)if(!result_member(v->string,"schemaVersion|sampledAt|listeners|truncated"))return -1;
    cJSON *items=cJSON_CreateArray();if(!items)return -1;
    for(const cJSON *row=rows->child;row;row=row->next) {
      for(const cJSON *v=row->child;v;v=v->next)if(!result_member(v->string,"port|protocol|scope")){cJSON_Delete(items);return -1;}
      if(!result_integer(row,"port",1,65535,NULL) || !typed_enum(row,"protocol","tcp|tcp6",0) ||
         !typed_enum(row,"scope","loopback|all_interfaces|interface",0)){cJSON_Delete(items);return -1;}
      cJSON *item=typed_fields(row,"protocol|scope","port","");
      if(!item || !cJSON_AddItemToArray(items,item)){cJSON_Delete(item);cJSON_Delete(items);return -1;}
    }
    *out=typed_fields(body,"sampledAt","schemaVersion","truncated");
    if(!*out){cJSON_Delete(items);return -1;}
    if(!typed_add_object(*out,"listeners",items)){cJSON_Delete(*out);*out=NULL;return -1;}
    return 1;
  }
  if(result_member(type,"list_modules|host_process_tree")) {
    if(status!=1)return 0;
    int modules=!strcmp(type,"list_modules");
    const char *key=modules?"modules":"processes",*limit_key=modules?"max_modules":"max_procs";
    double limit=modules?200:2000,count,inline_count,wanted_pid=0,pid=0;
    if(cJSON_HasObjectItem(request,limit_key) && !result_integer(request,limit_key,1,modules?1000:5000,&limit))return -1;
    if(exit_code || !result_integer(body,"count",0,limit,&count) ||
       !result_integer(body,"inline_count",0,count,&inline_count))return -1;
    if(modules && (!result_integer(request,"pid",1,2147483647,&wanted_pid) ||
       !result_integer(body,"pid",1,2147483647,&pid) || pid!=wanted_pid))return -1;
    const cJSON *rows=cJSON_GetObjectItemCaseSensitive(body,key);
    if(!cJSON_IsArray(rows)||cJSON_GetArraySize(rows)!=inline_count)return -1;
    cJSON *projected=cJSON_CreateArray();if(!projected)return -1;
    for(const cJSON *row=rows->child;row;row=row->next) {
      cJSON *item=typed_fields(row,modules?"name|path|base|perms":"name",modules?"size":"pid|ppid",modules?"signed":"");
      int ok=item!=NULL;
      if(modules)ok=ok&&*result_text(item,"path")&&typed_address(result_text(item,"base"));
      else ok=ok&&result_integer(item,"pid",0,2147483647,NULL)&&result_integer(item,"ppid",0,2147483647,NULL)&&*result_text(item,"name");
      if(!ok||!cJSON_AddItemToArray(projected,item)){cJSON_Delete(item);cJSON_Delete(projected);return -1;}
    }
    /* Report attachment outcome independently of the inline snapshot. Paths,
     * object identifiers and arbitrary diagnostics remain local. */
    if(!modules && !typed_enum(body,"upload_status","ok|failed|policy_held|not_requested",1)){
      cJSON_Delete(projected);return -1;
    }
    *out=typed_fields(body,modules?"":"upload_status",modules?"pid|count|inline_count":"count|inline_count","");
    if(!*out){cJSON_Delete(projected);return -1;}
    if(!typed_add_object(*out,key,projected)){cJSON_Delete(*out);*out=NULL;return -1;}
    return 1;
  }
  if(!strcmp(type,"rtr_file_stat")) {
    if(status!=1)return 0;
    const char *path=result_text(body,"path"),*wanted=result_text(request,"path");
    if(exit_code || !*wanted || strcmp(path,wanted) || !typed_text_valid(path,1023) ||
       !typed_hex(result_text(body,"sha256"),64) ||
       !result_integer(body,"size",0,9007199254740991.0,NULL) ||
       !result_integer(body,"mtime",-9007199254740991.0,9007199254740991.0,NULL))return -1;
    *out=typed_fields(body,"path|sha256","size|mtime","");return *out?1:-1;
  }
  if(!result_member(type,"kill_process|kill_process_tree|isolate_host|restore_host|isolate_status|pull_local_baseline|pull_alert_baseline|pull_evidence_cache_profile|pmfe_scan|yara_scan|collect_forensic|forensic|deep_forensic|forensic_deep|targeted_forensic|forensic_targeted|memory_dump|memdump|velo_query"))return 0;
  if(!cJSON_IsObject(body))return status==1?-1:0;
  const char *schema=result_text(body,"schema");
  /* OS/queue errors may carry an untyped diagnostic object. Only their finite
   * failure status may leave the endpoint; no error prose is authorized. */
  if(status!=1 && !*schema && result_member(type,"kill_process|kill_process_tree|isolate_host|restore_host|isolate_status"))return 0;
  if(!strcmp(type,"kill_process")) {
    if(strcmp(schema,"edr.process_response.v1")||strcmp(result_text(body,"action"),"kill_process"))return -1;
    const char *reason=result_text(body,"reason"),*creation=result_text(body,"process_creation_filetime_100ns");double pid,want;
    const char *reasons="process_exit_verified|observed_process_identity_required|policy_disabled|protected_or_disallowed_process|cancelled_before_execution|process_already_gone|process_generation_mismatch|invalid_or_self_process_target|protected_process_target|verified_termination_unsupported_platform|process_termination_unverified|process_open_failed|process_identity_query_failed|process_protection_query_failed|process_terminate_failed|process_exit_wait_failed|process_exit_timeout";
    const cJSON *verified=cJSON_GetObjectItemCaseSensitive(body,"enforcement_verified");
    if(!result_member(reason,reasons)||!cJSON_IsBool(verified)||!typed_decimal(creation)||!result_integer(body,"pid",0,2147483647,&pid))return -1;
    if(strcmp(reason,"observed_process_identity_required") && (!result_integer(request,"pid",1,2147483647,&want)||pid!=want||strcmp(creation,result_text(request,"process_creation_filetime_100ns"))))return -1;
    if(cJSON_IsTrue(verified)!=(status==1&&exit_code==0&&!strcmp(reason,"process_exit_verified")))return -1;
    if(status==1&&(!cJSON_IsTrue(verified)||!pid||!strcmp(creation,"0")))return -1;
    *out=typed_fields(body,"schema|action|process_creation_filetime_100ns|reason","pid","enforcement_verified");return *out?1:-1;
  }
  if(!strcmp(type,"kill_process_tree")) {
    if(strcmp(schema,"edr.process_tree_response.v1")||strcmp(result_text(body,"action"),"kill_process_tree"))return -1;
    const char *reason=result_text(body,"reason"),*creation=result_text(body,"process_creation_filetime_100ns");
    double root_pid,killed,failed,skipped,want;
    const char *reasons="process_tree_exit_verified|process_exit_verified|observed_process_identity_required|policy_disabled|protected_or_disallowed_process|cancelled_during_tree_termination|cancelled_before_execution|process_already_gone|process_generation_mismatch|invalid_or_self_process_target|protected_process_target|verified_termination_unsupported_platform|process_termination_unverified|process_open_failed|process_identity_query_failed|process_protection_query_failed|process_terminate_failed|process_exit_wait_failed|process_exit_timeout";
    const cJSON *verified=cJSON_GetObjectItemCaseSensitive(body,"enforcement_verified");
    if(!result_member(reason,reasons)||!cJSON_IsBool(verified)||!typed_decimal(creation)||
       !result_integer(body,"root_pid",0,2147483647,&root_pid)||
       !result_integer(body,"killed_count",0,64,&killed)||
       !result_integer(body,"failed_count",0,64,&failed)||
       !result_integer(body,"skipped_count",0,64,&skipped))return -1;
    if(strcmp(reason,"observed_process_identity_required") &&
       (!result_integer(request,"pid",1,2147483647,&want)||root_pid!=want||
        strcmp(creation,result_text(request,"process_creation_filetime_100ns"))))return -1;
    if(cJSON_IsTrue(verified)!=(status==1&&exit_code==0&&!strcmp(reason,"process_tree_exit_verified")&&killed>0&&failed==0))return -1;
    if(status==1&&(!cJSON_IsTrue(verified)||!root_pid||!strcmp(creation,"0")))return -1;
    *out=typed_fields(body,"schema|action|process_creation_filetime_100ns|reason","root_pid|killed_count|failed_count|skipped_count","enforcement_verified");return *out?1:-1;
  }
  if(result_member(type,"isolate_host|restore_host|isolate_status")) {
    if(!strcmp(schema,"edr.isolation.status.v1")) {
      const cJSON *isolated=cJSON_GetObjectItemCaseSensitive(body,"isolated"),*restored=cJSON_GetObjectItemCaseSensitive(body,"restored"),*verified=cJSON_GetObjectItemCaseSensitive(body,"enforcement_verified");
      if(!cJSON_IsBool(isolated)||!cJSON_IsBool(restored)||!cJSON_IsTrue(verified)||cJSON_IsTrue(isolated)==cJSON_IsTrue(restored)||status!=1||exit_code)return -1;
      if((!strcmp(type,"isolate_host")&&!cJSON_IsTrue(isolated))||(!strcmp(type,"restore_host")&&!cJSON_IsTrue(restored)))return -1;
      *out=typed_fields(body,"schema","","isolated|restored|enforcement_verified");
      const cJSON *reachable=cJSON_GetObjectItemCaseSensitive(body,"management_reachable");if(reachable&&(!cJSON_IsBool(reachable)&&!cJSON_IsNull(reachable))){cJSON_Delete(*out);*out=NULL;return -1;}
      if(*out&&reachable&&!typed_add_object(*out,"management_reachable",cJSON_Duplicate(reachable,1))){cJSON_Delete(*out);*out=NULL;}
      return *out?1:-1;
    }
    if(!strcmp(type,"isolate_status")&&!strcmp(schema,"edr.isolation.observation.v2")) {
      const cJSON *restored=cJSON_GetObjectItemCaseSensitive(body,"restoration_verified");
      if(!typed_enum(body,"state","normal|isolated|unknown",0)||!cJSON_IsBool(restored)||(cJSON_IsTrue(restored)&&strcmp(result_text(body,"state"),"normal")))return -1;
      *out=typed_fields(body,"schema|state","","restoration_verified");const char *reason=result_text(body,"reason");if(*reason&&!result_member(reason,"recovery_baseline_missing|os_state_unverified"))reason="os_state_unverified";
      if(*out&&!cJSON_AddStringToObject(*out,"reason",reason)){cJSON_Delete(*out);*out=NULL;}return *out?1:-1;
    }return -1;
  }
  if (!strcmp(type, "pull_alert_baseline")) {
    const cJSON *evaluation = cJSON_GetObjectItemCaseSensitive(body, "alert_evaluation");
    const char *ref = baseline_alert_ref(request);
    if (status != 1 && !*schema && !evaluation) return 0;
    if (!ref || !evaluation || status != 1 || exit_code ||
        strcmp(schema, "edr.local_baseline.alert.v1") || strcmp(result_text(body, "status"), "ok")) return -1;
    cJSON *obj = typed_fields(body, "schema|status", "", "");
    if (!obj || !typed_add_object(obj, "alert_evaluation", typed_alert_evaluation(evaluation, ref))) {
      cJSON_Delete(obj);
      return -1;
    }
    *out = obj;
    return 1;
  }
  if(!strcmp(type,"pull_evidence_cache_profile")) {
    if(status!=1 || exit_code)return -1;
    if(strcmp(schema,"edr.evidence_cache.profile.v1") ||
       !typed_enum(body,"status","ok|closed",0) ||
       strcmp(result_text(body,"window_scope"),"process_session"))return -1;
    static const char *const k_top_allowed =
        "schema|status|window_scope|session_active_ms|session_bytes|tracked_slots|"
        "ingest_bytes_per_active_hour|fill_eta_hours|top1_share_bps|top5_share_bps|"
        "db_bytes|wal_bytes|shm_bytes|physical_bytes|max_db_mb|utilization_bps|"
        "p0_candidate_rows|context_facts_written|ordinary_history_reserved_bytes|"
        "ordinary_history_committed_bytes|storage_footprint|heavy_hitters";
    for(const cJSON *v=body->child;v;v=v->next) {
      if(!result_member(v->string,k_top_allowed))return -1;
    }
    static const char *const k_top_ints =
        "session_active_ms|session_bytes|tracked_slots|ingest_bytes_per_active_hour|"
        "fill_eta_hours|top1_share_bps|top5_share_bps|db_bytes|wal_bytes|shm_bytes|"
        "physical_bytes|max_db_mb|utilization_bps|p0_candidate_rows|context_facts_written|"
        "ordinary_history_reserved_bytes|ordinary_history_committed_bytes";
    cJSON *obj=typed_fields(body,"schema|status|window_scope",k_top_ints,"");
    if(!obj)return -1;
    double bps=0;
    if((cJSON_HasObjectItem(body,"top1_share_bps") && !result_integer(body,"top1_share_bps",0,10000,&bps)) ||
       (cJSON_HasObjectItem(body,"top5_share_bps") && !result_integer(body,"top5_share_bps",0,10000,&bps))) {
      cJSON_Delete(obj);return -1;
    }
    const cJSON *fp=cJSON_GetObjectItemCaseSensitive(body,"storage_footprint");
    if(!cJSON_IsObject(fp)) { cJSON_Delete(obj);return -1; }
    for(const cJSON *v=fp->child;v;v=v->next) {
      if(!result_member(v->string,"evidence_bytes|queue_bytes|logs_bytes|program_data_other_bytes|total_bytes|truncated")) {
        cJSON_Delete(obj);return -1;
      }
    }
    if(!cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(fp,"truncated"))) {
      cJSON_Delete(obj);return -1;
    }
    cJSON *fp_out=typed_fields(fp,"","evidence_bytes|queue_bytes|logs_bytes|program_data_other_bytes|total_bytes","truncated");
    if(!fp_out || !typed_add_object(obj,"storage_footprint",fp_out)) {
      cJSON_Delete(obj);return -1;
    }
    const cJSON *hh=cJSON_GetObjectItemCaseSensitive(body,"heavy_hitters");
    if(!cJSON_IsArray(hh) || cJSON_GetArraySize(hh)>20) {
      cJSON_Delete(obj);return -1;
    }
    cJSON *arr=cJSON_CreateArray();
    if(!arr) { cJSON_Delete(obj);return -1; }
    for(const cJSON *row=hh->child;row;row=row->next) {
      if(!cJSON_IsObject(row)) { cJSON_Delete(arr);cJSON_Delete(obj);return -1; }
      for(const cJSON *v=row->child;v;v=v->next) {
        if(!result_member(v->string,"process_name|path_template|event_type|value_class|bytes|rows|share_bps")) {
          cJSON_Delete(arr);cJSON_Delete(obj);return -1;
        }
      }
      const char *proc=result_text(row,"process_name");
      const char *pt=result_text(row,"path_template");
      if(!typed_text_valid(proc,128) || !typed_text_valid(pt,192) ||
         !result_integer(row,"event_type",0,255,NULL) ||
         !result_integer(row,"value_class",0,255,NULL) ||
         !result_integer(row,"bytes",0,9007199254740991.0,NULL) ||
         !result_integer(row,"rows",0,9007199254740991.0,NULL) ||
         !result_integer(row,"share_bps",0,10000,NULL)) {
        cJSON_Delete(arr);cJSON_Delete(obj);return -1;
      }
      cJSON *item=typed_fields(row,"process_name|path_template","event_type|value_class|bytes|rows|share_bps","");
      if(!item || !cJSON_AddItemToArray(arr,item)) {
        cJSON_Delete(item);cJSON_Delete(arr);cJSON_Delete(obj);return -1;
      }
    }
    if(!typed_add_object(obj,"heavy_hitters",arr)) { cJSON_Delete(obj);return -1; }
    *out=obj;
    return 1;
  }
  if(!strcmp(type,"pull_local_baseline")) {
    if(strcmp(schema,"edr.local_baseline.snapshot.v1"))return -1;
    if(!typed_enum(body,"status","ok|uninitialized",0))return -1;
    if(!strcmp(result_text(body,"status"),"uninitialized")) {
      *out=typed_fields(body,"schema|status","","");
      return *out?1:-1;
    }
    if(!typed_enum(body,"state","WARMING_UP|ADAPTIVE_ACTIVE|BENIGN_DRIFT_ADAPTING|FROZEN_SUSPICIOUS_DRIFT",0))return -1;
    if(!typed_enum(body,"drift_reason","none|adwin+pht|adwin_hoeffding_cut|page_hinkley|recovered",1))return -1;
    cJSON *obj=typed_fields(body,
        "schema|status|state|cohort|peak_process|drift_reason",
        "engine_bytes|evaluated_count|benign_evaluated_count|alert_evaluated_count|staging_admitted_count|matured_count|rollback_count|weight_restores|weight_gaps|checkpoint_saves|anomaly_count",
        "sidecar_open|warmup_ready|last_drift_triggered|sidecar_encrypted");
    if(!obj)return -1;
    if(!typed_real(obj,body,"last_total_score",10.0) ||
        !typed_real(obj,body,"last_hst_score",10.0) ||
        !typed_real(obj,body,"last_markov_score",10.0) ||
        !typed_real(obj,body,"last_cms_score",10.0) ||
        !typed_real(obj,body,"peak_total_score",10.0) ||
        !typed_real(obj,body,"peak_hst_score",10.0) ||
        !typed_real(obj,body,"peak_markov_score",10.0) ||
        !typed_real(obj,body,"peak_cms_score",10.0) ||
        !typed_real(obj,body,"adwin_delta",10.0) ||
        !typed_real(obj,body,"adwin_threshold",10.0) ||
        !typed_real(obj,body,"page_hinkley_stat",100000.0) ||
        !typed_real(obj,body,"peak_event_ns",9e18) ||
        !typed_real(obj,body,"last_event_ns",9e18) ||
        !typed_real(obj,body,"last_checkpoint_ns",9e18)) {
      cJSON_Delete(obj);return -1;
    }
    const cJSON *anoms=cJSON_GetObjectItemCaseSensitive(body,"top_anomalies");
    if(anoms) {
      if(!cJSON_IsArray(anoms) || cJSON_GetArraySize(anoms)>16) {
        cJSON_Delete(obj);return -1;
      }
      cJSON *arr=cJSON_CreateArray();
      if(!arr) { cJSON_Delete(obj);return -1; }
      for(const cJSON *row=anoms->child; row; row=row->next) {
        cJSON *item=typed_fields(row,"parent|child|detail|actor_signer","event_type|hit_count","signer_trusted");
        if(!item ||
            !typed_real(item,row,"event_ns",9e18) ||
            !typed_real(item,row,"total_score",10.0) ||
            !typed_real(item,row,"hst_score",10.0) ||
            !typed_real(item,row,"markov_score",10.0) ||
            !typed_real(item,row,"cms_score",10.0) ||
            !cJSON_AddItemToArray(arr,item)) {
          cJSON_Delete(item);cJSON_Delete(arr);cJSON_Delete(obj);return -1;
        }
      }
      if(!typed_add_object(obj,"top_anomalies",arr)) {
        cJSON_Delete(obj);return -1;
      }
    }
    *out=obj;return 1;
  }
  if(!strcmp(type,"pmfe_scan")){if(strcmp(schema,"pmfe_result_v1") || (status==1&&!strcmp(result_text(body,"status"),"failed")))return -1;*out=typed_pmfe(command_id,body,request);return *out?1:-1;}
  if(!strcmp(type,"yara_scan")){if(strcmp(schema,"edr.yara_scan.result.v1") || (status==1&&!result_member(result_text(body,"status"),"success|partial_success")))return -1;*out=typed_yara(body,request,exit_code);return *out?1:-1;}
  if(result_member(type,"collect_forensic|forensic|deep_forensic|forensic_deep|targeted_forensic|forensic_targeted|memory_dump|memdump|velo_query")) {
    if(strcmp(schema,"edr.forensic.result.v1") || (status==1&&!result_member(result_text(body,"status"),"success|partial_success")))return -1;*out=typed_forensic(body,request,exit_code);return *out?1:-1;
  }
  return 0;
}
