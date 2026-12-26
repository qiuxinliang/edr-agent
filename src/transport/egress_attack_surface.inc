/* Fixed collector output grammar. Unknown fields and nested output are denied. */
static int as_member(const char *name,const char *names) {
  if(!name)return 0;
  size_t n=strlen(name);
  for(const char *p=names;*p;) { const char *end=strchr(p,'|');size_t z=end?(size_t)(end-p):strlen(p);
    if(z==n && !memcmp(p,name,n))return 1;
    p=end?end+1:p+z;
  } return 0;
}
static int as_number(const cJSON *v) {
  return cJSON_IsNumber(v) && isfinite(v->valuedouble) && floor(v->valuedouble)==v->valuedouble && v->valuedouble>=0 && v->valuedouble<=9007199254740991.0;
}
static int as_string(const cJSON *v) {return cJSON_IsString(v)&&v->valuestring&&strlen(v->valuestring)<=4096u;}
static int as_fields(const cJSON *o,const char *strings,const char *numbers,const char *bools,const char *arrays,const char *nullable) {
  if(!cJSON_IsObject(o))return 0;
  const cJSON *v;
  cJSON_ArrayForEach(v,o) {
    if(cJSON_IsNull(v)&&as_member(v->string,nullable) &&
        (as_member(v->string,strings)||as_member(v->string,numbers)||as_member(v->string,bools)))continue;
    if(as_member(v->string,strings)) {if(!as_string(v))return 0;}
    else if(as_member(v->string,numbers)) {if(!as_number(v))return 0;}
    else if(as_member(v->string,bools)) {if(!cJSON_IsBool(v))return 0;}
    else if(!strcmp(v->string,"highRiskAllowPorts") && !strcmp(numbers,"inboundAllowRules|inboundBlockRules|outboundAllowRules|outboundBlockRules")) {
      if(!cJSON_IsArray(v)||cJSON_GetArraySize(v)>65536)return 0;
      const cJSON *i;
      cJSON_ArrayForEach(i,v) {
        if(!as_string(i)||!i->valuestring[0])return 0;
        char *end=NULL;
        unsigned long port=strtoul(i->valuestring,&end,10);
        if(!end||*end||port<1||port>65535)return 0;
        for(const char *p=i->valuestring;*p;p++)if(!isdigit((unsigned char)*p))return 0;
      }
    }
    else if(as_member(v->string,arrays)) {
      if(!cJSON_IsArray(v)||cJSON_GetArraySize(v)>8192)return 0;
      const cJSON *i;cJSON_ArrayForEach(i,v)if(!as_string(i))return 0;
    } else return 0;
  }return 1;
}
static int as_rows(const cJSON *rows,const char *name) {
  if(!cJSON_IsArray(rows)||cJSON_GetArraySize(rows)>8192)return 0;
  const char *s="",*n="",*b="",*a="",*nullable="pid|processName|processPath|serviceName|path|configPath";
  if(!strcmp(name,"listeners")){s="id|protocol|bindAddr|processName|processPath|serviceName|scope|riskReason";n="port|pid|riskLevel";}
  else if(!strcmp(name,"services")){s="id|name|displayName|state|startType|account|binaryPath|riskReason";n="pid|riskLevel";}
  else if(!strcmp(name,"scheduledTasks")){s="id|path|name|principal|riskReason";n="riskLevel";b="enabled";a="triggers|actions";}
  else if(!strcmp(name,"startupItems")){s="id|source|name|command|riskReason";n="riskLevel";b="enabled";}
  else if(!strcmp(name,"localAccounts")){s="name|sid|home|shell|riskReason";n="uid|riskLevel";b="enabled|privileged";a="groups";}
  else if(!strcmp(name,"localGroups")){s="name|sid|membersRaw|riskReason";n="memberCount|riskLevel";b="privileged";a="members";}
  else if(!strcmp(name,"shares")){s="name|path|type|remark|riskReason";n="riskLevel";b="adminShare";}
  else if(!strcmp(name,"webServices")){s="id|serviceName|configPath";n="listenPort|pid";a="rootDirs";}
  else if(!strcmp(name,"egressTop")){s="id|remoteIp|protocol|processName|lastSeen|riskTag";n="remotePort|pid|connectionCount";}
  else if(!strcmp(name,"processHighlights")){s="id|name|path|reason|severity|observedAt";n="pid";}
  else if(!strcmp(name,"browserExtensions")){s="id|browser|profile|path";b="enabled";}
  else if(!strcmp(name,"installedSoftware")){s="id|name|version|publisher|installLocation";}
  else return 0;
  const cJSON *row;cJSON_ArrayForEach(row,rows)if(!as_fields(row,s,n,b,a,nullable))return 0;
  return 1;
}
static int as_bucket(const cJSON *o,const char *name,int enabled) {
  if(!cJSON_IsObject(o))return 0;
  const cJSON *v;cJSON_ArrayForEach(v,o) {
    if(!strcmp(v->string,"items")){if(!as_rows(v,name)||(!enabled&&cJSON_GetArraySize(v)))return 0;}
    else if(!strcmp(v->string,"truncated")){if(!cJSON_IsBool(v))return 0;}
    else if(!strcmp(v->string,"collectionStatus")){
      if(!as_string(v)||!as_member(v->valuestring,"collected|partial|unknown|disabled|unsupported")||(!enabled&&strcmp(v->valuestring,"disabled")))return 0;
    } else return 0;
  }return cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(o,"items"));
}
static int as_policy(const cJSON *o,int enabled) {
  if(!cJSON_IsObject(o))return 0;
  if(!enabled)return cJSON_GetArraySize(o)==0;
  const cJSON *v;cJSON_ArrayForEach(v,o) {
    if(!strcmp(v->string,"edrPolicy")) {
      if(!as_fields(v,"aveSensitivity","whitelistRuleCount","webshellMonitorEnabled|shellcodeDetectEnabled","",""))return 0;
    } else if(!strcmp(v->string,"firewall")) {
      if(!as_fields(v,"defaultInbound|defaultOutbound","inboundAllowRules|inboundBlockRules|outboundAllowRules|outboundBlockRules","firewallEnabled","","firewallEnabled|defaultInbound|defaultOutbound|inboundAllowRules|inboundBlockRules|outboundAllowRules|outboundBlockRules"))return 0;
      /* highRiskAllowPorts is a bounded integer array, validated separately below. */
    } else if(!strcmp(v->string,"osSecurity")) {
      if(!as_fields(v,"osPatchLevel|lsmMode","","uacEnabled|depEnabled|aslrEnabled|smbSigningEnabled|smbv1Enabled|rdpNlaEnabled|powershellConstrained|secureBootEnabled","","uacEnabled|depEnabled|aslrEnabled|smbSigningEnabled|smbv1Enabled|rdpNlaEnabled|powershellConstrained|secureBootEnabled|osPatchLevel"))return 0;
      const cJSON *lsm=cJSON_GetObjectItemCaseSensitive(v,"lsmMode");
      if(lsm && (!cJSON_IsString(lsm)||!edr_linux_lsm_mode_valid(lsm->valuestring)))return 0;
    } else return 0;
  }return 1;
}
static int as_disk_row(const cJSON *row) {
  if (!cJSON_IsObject(row)) return 0;
  const cJSON *v;
  cJSON_ArrayForEach(v, row) {
    if (as_member(v->string, "mount|device|fsType|smartHealth")) {
      if (!as_string(v)) return 0;
    } else if (as_member(v->string, "totalMb|freeMb")) {
      if (!as_number(v)) return 0;
    } else if (!strcmp(v->string, "usedPercent")) {
      if (!cJSON_IsNumber(v) || !isfinite(v->valuedouble) || v->valuedouble < 0 || v->valuedouble > 100.0) return 0;
    } else return 0;
  }
  return 1;
}
static int as_host_profile(const cJSON *o) {
  if (!cJSON_IsObject(o)) return 0;
  const cJSON *v;
  cJSON_ArrayForEach(v, o) {
    if (!strcmp(v->string, "os")) {
      if (!as_fields(v, "family|productName|displayName|edition|version|build|kernel|arch|productType|installationType", "ubr", "", "", "")) return 0;
    } else if (!strcmp(v->string, "hardware")) {
      if (!as_fields(v, "cpuModel|vendor|productModel|chassisType|virtualization", "cpuCores|cpuLogical|memoryTotalMb", "hasBattery|isVirtual|isContainer", "", "")) return 0;
    } else if (!strcmp(v->string, "domain")) {
      if (!as_fields(v, "joinType|domainName|forestName|dcName|source", "", "joined|isDomainController", "", "")) return 0;
    } else if (!strcmp(v->string, "disks")) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v) > 32) return 0;
      const cJSON *row;
      cJSON_ArrayForEach(row, v) if (!as_disk_row(row)) return 0;
    } else if (!strcmp(v->string, "networkInterfaces")) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v) > 32) return 0;
      const cJSON *row;
      cJSON_ArrayForEach(row, v) {
        if (!as_fields(row, "name|mac|ipv4|ipv6|gateway", "linkSpeedMbps", "up", "", "")) return 0;
      }
    } else if (!strcmp(v->string, "hotfixes")) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v) > 64) return 0;
      const cJSON *row;
      cJSON_ArrayForEach(row, v) {
        if (!as_fields(row, "id|description|installedOn", "", "", "", "")) return 0;
      }
    } else if (!strcmp(v->string, "pendingReboot")) {
      if (!cJSON_IsBool(v)) return 0;
    } else return 0;
  }
  return 1;
}
static int as_credential_exposure(const cJSON *o) {
  if (!cJSON_IsObject(o)) return 0;
  const cJSON *v;
  cJSON_ArrayForEach(v, o) {
    if (!strcmp(v->string, "posture")) {
      if (!as_fields(v, "", "cachedLogonsCount", "lsassPplEnabled|credentialGuardEnabled|wdigestCleartextEnabled", "", "lsassPplEnabled|credentialGuardEnabled|wdigestCleartextEnabled|cachedLogonsCount")) return 0;
    } else if (!strcmp(v->string, "activeSessions")) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v) > 64) return 0;
      const cJSON *row;
      cJSON_ArrayForEach(row, v) {
        if (!as_fields(row, "user|domain|logonType|authPackage|source", "", "isDomain|isPrivileged", "", "")) return 0;
      }
    } else if (!strcmp(v->string, "indicators")) {
      if (!cJSON_IsArray(v) || cJSON_GetArraySize(v) > 32) return 0;
      const cJSON *row;
      cJSON_ArrayForEach(row, v) {
        if (!as_fields(row, "kind|path|owner|risk", "", "", "", "")) return 0;
      }
    } else return 0;
  }
  return 1;
}
static int as_timestamp(const cJSON *value, const EdrEgressTaskScope *scope) {
  if (!as_string(value) || strlen(value->valuestring) != 20) return 0;
  const char *s = value->valuestring;
  for (unsigned i = 0; i < 20; ++i) {
    char separator = i == 4 || i == 7 ? '-' : i == 10 ? 'T' :
                     i == 13 || i == 16 ? ':' : i == 19 ? 'Z' : 0;
    if (separator ? s[i] != separator : !isdigit((unsigned char)s[i])) return 0;
  }
  int year, month, day, hour, minute, second;
  if (sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2dZ", &year, &month, &day,
             &hour, &minute, &second) != 6) return 0;
  if (year < 1970 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return 0;
  const int lengths[] = {31,28,31,30,31,30,31,31,30,31,30,31};
  int leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
  if (day < 1 || day > lengths[month - 1] + (month == 2 && leap)) return 0;
  int64_t days = 0;
  for (int y = 1970; y < year; ++y)
    days += 365 + (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
  for (int m = 1; m < month; ++m) days += lengths[m - 1] + (m == 2 && leap);
  int64_t timestamp = ((days + day - 1) * 86400 + hour * 3600 + minute * 60 + second) * 1000;
  int64_t upper = (int64_t)time(NULL) * 1000 + 1000;
  if (scope->execution_expires_unix_ms < upper) upper = scope->execution_expires_unix_ms;
  return scope->execution_issued_unix_ms > 0 &&
         timestamp >= scope->execution_issued_unix_ms / 1000 * 1000 && timestamp <= upper;
}
static int validate_attack_surface(const char *path,const char *ct,const void *body,size_t len,const char *tenant,const char *endpoint,char *reason,size_t cap) {
  char expected[512];
  if(!tenant||!*tenant||!endpoint||!*endpoint||!ct||strcmp(ct,"application/json")||!body||!len||len>4u*1024u*1024u)return deny(reason,cap,"attack_surface_body_invalid");
  snprintf(expected,sizeof(expected),"endpoints/%s/attack-surface",endpoint);
  if(strcmp(path,expected))return deny(reason,cap,"attack_surface_route_denied");
  cJSON *r=edr_egress_parse_purpose_object(body,len);int rc=EDR_EGRESS_REQUEST_DENIED;
  const cJSON *id=cJSON_GetObjectItemCaseSensitive(r,"commandId"),*ep=cJSON_GetObjectItemCaseSensitive(r,"endpointId"),*m=cJSON_GetObjectItemCaseSensitive(r,"collectionMask");
  EdrEgressTaskScope scope;
  if(!as_string(id)||!id->valuestring[0]||!as_string(ep)||strcmp(ep->valuestring,endpoint)||!as_number(m)||m->valuedouble>511)goto done;
  rc=edr_egress_task_preflight(EDR_EGRESS_ATTACK_SURFACE,id->valuestring,&scope);
  if(rc)goto done;
  rc=EDR_EGRESS_REQUEST_DENIED;
  uint32_t mask=(uint32_t)m->valuedouble;
  if(strcmp(scope.tenant_id,tenant)||strcmp(scope.endpoint_id,endpoint)||(mask&~scope.collection_mask))goto done;
  const char *required[]={"collectedAt","snapshotKind","stale","ttlSeconds","summary","listeners","webServices","egressTop","processHighlights","services","scheduledTasks","startupItems","localAccounts","localGroups","shares","browserExtensions","installedSoftware","policy","firewall","securityPolicy","groupTTLSeconds","collectionStatus"};
  for(size_t i=0;i<sizeof(required)/sizeof(required[0]);i++)if(!cJSON_HasObjectItem(r,required[i]))goto done;
  const cJSON *v;cJSON_ArrayForEach(v,r) {
    const char *k=v->string;
    if (!strcmp(k,"collectedAt")) {if (!as_timestamp(v, &scope)) goto done;}
    else if(as_member(k,"commandId|endpointId")){if(!as_string(v))goto done;}
    else if(!strcmp(k,"snapshotKind")){if(!as_string(v)||strcmp(v->valuestring,"full"))goto done;}
    else if(!strcmp(k,"collectionMask"))continue;
    else if(!strcmp(k,"stale")){if(!cJSON_IsFalse(v))goto done;}
    else if(!strcmp(k,"ttlSeconds")){if(!as_number(v)||v->valuedouble>86400)goto done;}
    else if(!strcmp(k,"summary")) {
      if(!as_fields(v,"","listenerCount|publicListenerCount|webInstanceCount|suspiciousEgressCount|serviceCount|autoStartServiceCount|scheduledTaskCount|enabledScheduledTaskCount|startupItemCount|privilegedAccountCount|adminGroupMemberCount|shareCount|riskyShareCount|persistenceFindingCount|browserExtensionCount|installedSoftwareCount","","",""))goto done;
    } else if(!strcmp(k,"groupTTLSeconds")){if(!as_fields(v,"","listeners|inventory|policy|egress","","",""))goto done;}
    else if(!strcmp(k,"collectionStatus")) {
      const char *names[] = {"listeners", "publicListeners", "egress"};
      const unsigned bits[] = {0, 1, 8};
      if (!cJSON_IsObject(v) || cJSON_GetArraySize(v) != 3) goto done;
      for (unsigned i = 0; i < 3; ++i) {
        const cJSON *status = cJSON_GetObjectItemCaseSensitive(v, names[i]);
        if (!as_string(status) || !as_member(status->valuestring,
              "collected|partial|unknown|disabled|unsupported")) goto done;
        if (!(mask & (1u << bits[i])) && strcmp(status->valuestring, "disabled")) goto done;
      }
    }
    else if(as_member(k,"listeners|services|scheduledTasks|startupItems|localAccounts|localGroups|shares|browserExtensions|installedSoftware")) {
      unsigned bit=6;
      if(!strcmp(k,"listeners"))bit=0;
      else if(as_member(k,"services|scheduledTasks|startupItems"))bit=3;
      else if(as_member(k,"localAccounts|localGroups"))bit=2;
      else if(!strcmp(k,"shares"))bit=4;
      else if(!strcmp(k,"browserExtensions"))bit=5;
      if(!as_bucket(v,k,(mask&(1u<<bit))!=0))goto done;
    } else if(as_member(k,"webServices|egressTop|processHighlights")) {
      unsigned required_bit=!strcmp(k,"egressTop")?256u:1u;
      if(!as_rows(v,k)||(!(mask&required_bit)&&cJSON_GetArraySize(v)))goto done;
    } else if(!strcmp(k,"policy")){if(!cJSON_IsObject(v)||cJSON_GetArraySize(v))goto done;}
    else if(!strcmp(k,"securityPolicy")){if(!as_policy(v,(mask&128u)!=0))goto done;}
    else if(!strcmp(k,"hostProfile")){if(!as_host_profile(v))goto done;}
    else if(!strcmp(k,"credentialExposure")){if(!as_credential_exposure(v))goto done;}
    else if(!strcmp(k,"firewall")){if(!as_fields(v,"profile","approximateRuleCount","enabled","notes","profile|approximateRuleCount|enabled"))goto done;}
    else goto done;
  }
  const cJSON *summary=cJSON_GetObjectItemCaseSensitive(r,"summary");
  const char *counts[]={"listenerCount|webInstanceCount","publicListenerCount","privilegedAccountCount|adminGroupMemberCount","serviceCount|autoStartServiceCount|scheduledTaskCount|enabledScheduledTaskCount|startupItemCount|persistenceFindingCount","shareCount|riskyShareCount","browserExtensionCount","installedSoftwareCount","","suspiciousEgressCount"};
  for(unsigned bit=0;bit<9;bit++)if(!(mask&(1u<<bit))) {
    cJSON_ArrayForEach(v,summary)if(as_member(v->string,counts[bit])&&(!as_number(v)||v->valuedouble!=0))goto done;
  }
  if(!(mask&128u) && cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(r,"firewall")))goto done;
  rc=0;
done:
  cJSON_Delete(r);
  if(rc==EDR_EGRESS_REQUEST_DENIED && reason&&cap)snprintf(reason,cap,"attack_surface_scope_or_schema_denied");
  return rc;
}
