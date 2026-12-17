#include "../src/collector/security_event_xml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int verify_long_command_line(void) {
  static const size_t source_len = 8901u;
  static const char open[] = "<Event><EventData><Data Name='CommandLine'>";
  static const char close[] = "</Data></EventData></Event>";
  char out[2048];
  size_t measured = 0u;
  size_t xml_len = sizeof(open) - 1u + source_len + sizeof(close);
  char *xml = (char *)malloc(xml_len);
  if (!xml) return 0;
  memcpy(xml, open, sizeof(open) - 1u);
  memset(xml + sizeof(open) - 1u, 'A', source_len);
  memcpy(xml + sizeof(open) - 1u + source_len, close, sizeof(close));

  EdrSecurityXmlTextStatus status = edr_security_xml_get_data_utf8(
      xml, "CommandLine", out, sizeof(out), &measured);
  free(xml);
  if (status != EDR_SECURITY_XML_TEXT_TRUNCATED || measured != source_len ||
      strlen(out) != sizeof(out) - 1u) {
    fprintf(stderr, "long CommandLine mismatch: status=%d measured=%zu retained=%zu\n",
            (int)status, measured, strlen(out));
    return 0;
  }
  for (size_t i = 0u; i < sizeof(out) - 1u; ++i) {
    if (out[i] != 'A') return 0;
  }
  return 1;
}

static int verify_entities_and_bounds(void) {
  static const char xml[] =
      "<EventData><Data Name=\"CommandLine\">a&amp;b&lt;c&gt;&quot;d&apos;e</Data></EventData>";
  static const char expected[] = "a&b<c>\"d'e";
  char exact[sizeof(expected)];
  char short_out[sizeof(expected) - 1u];
  size_t measured = 0u;
  if (edr_security_xml_get_data_utf8(xml, "CommandLine", exact, sizeof(exact),
                                     &measured) != EDR_SECURITY_XML_TEXT_COMPLETE ||
      measured != sizeof(expected) - 1u || strcmp(exact, expected) != 0) {
    return 0;
  }
  return edr_security_xml_get_data_utf8(xml, "CommandLine", short_out,
                                        sizeof(short_out), &measured) ==
             EDR_SECURITY_XML_TEXT_TRUNCATED &&
         measured == sizeof(expected) - 1u &&
         strlen(short_out) == sizeof(short_out) - 1u;
}

static int verify_registry_operation(void) {
  static const struct {
    const char *xml;
    const char *expected;
  } cases[] = {
    {"<Data Name='OperationType'>%%1904</Data>", "set_value"},
    {"<Data Name=\"OperationType\">%%1905</Data>", "set_value"},
    {"<Data Name='OperationType' >%%1906</Data>", "delete_value"},
    {"<Data Name='ObjectValueName'>%%1905</Data>", NULL},
    {"<Data Name='OperationType'/>", NULL},
    {"<Data Name='OperationType'>%%1999</Data>", NULL},
    {"<Data Name='OperationType'>%%19050</Data>", NULL},
    {"<Data Name='OperationType'>%%1906", NULL},
    {"<Data Name='OperationType'>%%1905</Data><Data Name='OperationType'>%%1906</Data>", NULL},
    {"<Data Name=\"OperationType\">%%1905</Data><Data Name='OperationType'>%%1906</Data>", NULL},
    {"<Data Name=\"OperationType\">%%1906</Data><Data Name=\"OperationType\">%%1906</Data>", NULL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const char *actual = edr_security_4657_operation(cases[i].xml, NULL);
    if (cases[i].expected ? !actual || strcmp(actual, cases[i].expected) : actual != NULL) {
      fprintf(stderr, "unexpected 4657 operation for case %zu\n", i);
      return 0;
    }
  }
  return 1;
}

static int verify_wp2_persistence_xml(void) {
  static const char xml_4624[] =
      "<Event><EventData>"
      "<Data Name='TargetUserSid'>S-1-5-21-100-1001</Data>"
      "<Data Name='TargetUserName'>alice</Data>"
      "<Data Name='TargetDomainName'>CORP</Data>"
      "<Data Name='TargetLogonId'>0x1234abcd</Data>"
      "<Data Name='LogonType'>10</Data>"
      "<Data Name='IpAddress'>192.0.2.55</Data>"
      "<Data Name='SubjectLogonId'>0x3e7</Data>"
      "</EventData></Event>";
  EdrSecurity4624Event l4624;
  if (edr_security_parse_4624(xml_4624, &l4624) != 0 || l4624.logon_type != 10u ||
      strcmp(l4624.target_logon_id, "0x1234abcd") != 0 ||
      strcmp(l4624.ip_address, "192.0.2.55") != 0 || l4624.truncated)
    return 0;

  static const char xml_4697[] =
      "<Event><EventData>"
      "<Data Name='ServiceName'>UpdaterSvc</Data>"
      "<Data Name='ImagePath'>C:\\Lab\\updater.exe</Data>"
      "<Data Name='StartType'>2</Data>"
      "<Data Name='SubjectLogonId'>0x1234abcd</Data>"
      "</EventData></Event>";
  EdrSecurityServiceInstallEvent svc;
  if (edr_security_parse_service_install(xml_4697, 0, &svc) != 0 ||
      strcmp(svc.service_name, "UpdaterSvc") != 0 ||
      strcmp(svc.image_path, "C:\\Lab\\updater.exe") != 0 ||
      strcmp(svc.subject_logon_id, "0x1234abcd") != 0 || svc.is_system_7045)
    return 0;

  static const char xml_4698[] =
      "<Event><EventData>"
      "<Data Name='TaskName'>\\Lab\\DemoCheck</Data>"
      "<Data Name='SubjectLogonId'>0x1234abcd</Data>"
      "<Data Name='TaskContent'>&lt;Task&gt;&lt;Actions&gt;&lt;Exec&gt;"
      "&lt;Command&gt;rundll32.exe&lt;/Command&gt;"
      "&lt;Arguments&gt;C:\\Lab\\p.dll,Run&lt;/Arguments&gt;"
      "&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;</Data>"
      "</EventData></Event>";
  EdrSecurityTaskEvent t4698;
  if (edr_security_parse_task_event(xml_4698, 4698u, &t4698) != 0 ||
      strcmp(t4698.op, "create") != 0 ||
      strcmp(t4698.task_name, "\\Lab\\DemoCheck") != 0 ||
      strcmp(t4698.action_command, "rundll32.exe C:\\Lab\\p.dll,Run") != 0 ||
      !t4698.task_content_complete || t4698.task_content_bytes == 0u)
    return 0;

  static const char xml_200[] =
      "<Event><EventData>"
      "<Data Name='TaskName'>\\Lab\\DemoCheck</Data>"
      "<Data Name='ActionName'>rundll32.exe</Data>"
      "<Data Name='InstanceId'>{11111111-2222-3333-4444-555555555555}</Data>"
      "</EventData></Event>";
  EdrSecurityTaskEvent t200;
  if (edr_security_parse_task_event(xml_200, 200u, &t200) != 0 ||
      strcmp(t200.op, "exec_start") != 0 ||
      strcmp(t200.task_instance_id, "{11111111-2222-3333-4444-555555555555}") != 0)
    return 0;
  return 1;
}

static int verify_phase1_ds2_ds3_ds4_xml_and_slots(void) {
  /* DS-2: Security 1102 & System 104 Log Cleared */
  static const char xml_1102[] =
      "<Event><System><EventID>1102</EventID><Channel>Security</Channel></System>"
      "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
      "<SubjectUserSid>S-1-5-21-100-200-300-1001</SubjectUserSid>"
      "<SubjectUserName>attacker</SubjectUserName>"
      "<SubjectDomainName>CORP</SubjectDomainName>"
      "<SubjectLogonId>0x1a2b3</SubjectLogonId>"
      "</LogFileCleared></UserData></Event>";
  EdrEventSlot s1102;
  if (edr_security_build_log_cleared_slot(xml_1102, 1102u, "Security", 1000000ULL, &s1102) != 0 ||
      s1102.type != EDR_EVENT_LOG_CLEARED || s1102.priority != 0u || !s1102.p0_critical ||
      strstr((const char *)s1102.data, "source=eventlog_log_cleared\n") == NULL ||
      strstr((const char *)s1102.data, "user=attacker\n") == NULL ||
      strstr((const char *)s1102.data, "user_domain=CORP\n") == NULL ||
      strstr((const char *)s1102.data, "user_sid=S-1-5-21-100-200-300-1001\n") == NULL ||
      strstr((const char *)s1102.data, "channel=Security") == NULL)
    return 0;

  static const char xml_104[] =
      "<Event><System><EventID>104</EventID><Channel>System</Channel>"
      "<Security UserID='S-1-5-18'/></System>"
      "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
      "<SubjectUserName>alice</SubjectUserName>"
      "<SubjectDomainName>LAB</SubjectDomainName>"
      "<Channel>Application</Channel>"
      "</LogFileCleared></UserData></Event>";
  EdrEventSlot s104;
  if (edr_security_build_log_cleared_slot(xml_104, 104u, NULL, 2000000ULL, &s104) != 0 ||
      s104.type != EDR_EVENT_LOG_CLEARED || s104.priority != 0u ||
      strstr((const char *)s104.data, "user_sid=S-1-5-18\n") == NULL ||
      strstr((const char *)s104.data, "channel=Application") == NULL)
    return 0;

  /* DS-3: WMI-Activity 5861 */
  static const char xml_5861[] =
      "<Event><System><EventID>5861</EventID></System>"
      "<UserData><Operation_ESStoConsumerBinding xmlns='http://manifests.microsoft.com/win/2006/windows/WMI'>"
      "<Namespace>//./root/subscription</Namespace>"
      "<ESS>EvilFilter</ESS>"
      "<CONSUMER>CommandLineEventConsumer.Name=&quot;Evil&quot;</CONSUMER>"
      "<PossibleCause>Permanent</PossibleCause>"
      "</Operation_ESStoConsumerBinding></UserData></Event>";
  EdrEventSlot s5861;
  if (edr_security_build_wmi_5861_slot(xml_5861, 3000000ULL, &s5861) != 0 ||
      s5861.type != EDR_EVENT_SCRIPT_WMI || s5861.priority != 0u || !s5861.p0_critical ||
      strstr((const char *)s5861.data, "source=eventlog_wmi_5861\n") == NULL ||
      strstr((const char *)s5861.data, "namespace=//./root/subscription") == NULL ||
      strstr((const char *)s5861.data, "consumer=CommandLineEventConsumer.Name=\"Evil\"") == NULL ||
      strstr((const char *)s5861.data, "possible_cause=Permanent") == NULL)
    return 0;

  /* DS-4: Defender Operational 1116 & 5007 (plus unsupported rejection) */
  static const char xml_1116[] =
      "<Event><System><EventID>1116</EventID></System><EventData>"
      "<Data Name='Threat Name'>Trojan:Win32/Wacatac.B!ml</Data>"
      "<Data Name='Path'>file:_C:\\Users\\alice\\Downloads\\evil.exe</Data>"
      "<Data Name='Action Name'>Quarantine</Data>"
      "</EventData></Event>";
  EdrEventSlot s1116;
  if (edr_security_build_defender_slot(xml_1116, 1116u, 4000000ULL, &s1116) != 0 ||
      s1116.type != EDR_EVENT_DEFENDER_ALERT || s1116.priority != 0u || !s1116.p0_critical ||
      strstr((const char *)s1116.data, "source=eventlog_defender\n") == NULL ||
      strstr((const char *)s1116.data, "path=file:_C:\\Users\\alice\\Downloads\\evil.exe\n") == NULL ||
      strstr((const char *)s1116.data, "threat_name=Trojan:Win32/Wacatac.B!ml") == NULL ||
      strstr((const char *)s1116.data, "action_name=Quarantine") == NULL)
    return 0;

  static const char xml_5007[] =
      "<Event><System><EventID>5007</EventID></System><EventData>"
      "<Data Name='Old Value'></Data>"
      "<Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Bad = 0x0</Data>"
      "</EventData></Event>";
  EdrEventSlot s5007;
  if (edr_security_build_defender_slot(xml_5007, 5007u, 5000000ULL, &s5007) != 0 ||
      s5007.type != EDR_EVENT_DEFENDER_ALERT || s5007.priority != 0u ||
      strstr((const char *)s5007.data, "event_id=5007") == NULL ||
      strstr((const char *)s5007.data, "new_value=HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Bad = 0x0") == NULL)
    return 0;
  if (edr_security_build_defender_slot(xml_5007, 9999u, 5000000ULL, &s5007) == 0)
    return 0;
  return 1;
}

static int verify_auth_4625_4648_4672(void) {
  const char *xml_4625 =
      "<Event><EventData>"
      "<Data Name='TargetUserName'>Administrator</Data>"
      "<Data Name='TargetDomainName'>CORP</Data>"
      "<Data Name='LogonType'>10</Data>"
      "<Data Name='IpAddress'>10.20.30.40</Data>"
      "<Data Name='WorkstationName'>JUMP01</Data>"
      "<Data Name='Status'>0xc000006d</Data>"
      "<Data Name='SubStatus'>0xc000006a</Data>"
      "<Data Name='FailureReason'>%%2313</Data>"
      "<Data Name='LogonProcessName'>User32 </Data>"
      "</EventData></Event>";
  EdrSecurity4625Event ev25;
  if (edr_security_parse_4625(xml_4625, &ev25) != 0 ||
      ev25.logon_type != 10u ||
      strcmp(ev25.target_username, "Administrator") != 0 ||
      strcmp(ev25.ip_address, "10.20.30.40") != 0 ||
      strcmp(ev25.sub_status, "0xc000006a") != 0)
    return 0;

  const char *xml_4648 =
      "<Event><EventData>"
      "<Data Name='SubjectUserName'>alice</Data>"
      "<Data Name='SubjectDomainName'>CORP</Data>"
      "<Data Name='SubjectLogonId'>0x4a21</Data>"
      "<Data Name='TargetUserName'>svc_backup</Data>"
      "<Data Name='TargetDomainName'>CORP</Data>"
      "<Data Name='TargetServerName'>dc01.corp.local</Data>"
      "<Data Name='IpAddress'>10.0.0.12</Data>"
      "<Data Name='ProcessName'>C:\\Windows\\System32\\runas.exe</Data>"
      "</EventData></Event>";
  EdrSecurity4648Event ev48;
  if (edr_security_parse_4648(xml_4648, &ev48) != 0 ||
      strcmp(ev48.subject_username, "alice") != 0 ||
      strcmp(ev48.target_username, "svc_backup") != 0 ||
      strcmp(ev48.target_server_name, "dc01.corp.local") != 0 ||
      strcmp(ev48.process_name, "C:\\Windows\\System32\\runas.exe") != 0)
    return 0;

  const char *xml_4672 =
      "<Event><EventData>"
      "<Data Name='SubjectUserSid'>S-1-5-21-100-500</Data>"
      "<Data Name='SubjectUserName'>admin</Data>"
      "<Data Name='SubjectDomainName'>CORP</Data>"
      "<Data Name='SubjectLogonId'>0x5b01</Data>"
      "<Data Name='PrivilegeList'>SeDebugPrivilege SeBackupPrivilege</Data>"
      "</EventData></Event>";
  EdrSecurity4672Event ev72;
  if (edr_security_parse_4672(xml_4672, &ev72) != 0 ||
      strcmp(ev72.subject_username, "admin") != 0 ||
      strstr(ev72.privilege_list, "SeDebugPrivilege") == NULL)
    return 0;
  return 1;
}

static int verify_wfp_5447_xml_and_slots(void) {
  const char *xml_hex_pid =
      "<Event><EventData>"
      "<Data Name='ProcessId'>0x1a4</Data>"
      "<Data Name='ProcessName'>C:\\Temp\\silencer.exe</Data>"
      "<Data Name='UserSid'>S-1-5-18</Data>"
      "<Data Name='UserName'>SYSTEM</Data>"
      "<Data Name='ProviderName'>CustomWfpProvider</Data>"
      "<Data Name='ChangeType'>Delete</Data>"
      "<Data Name='FilterName'>EDR Outbound Block</Data>"
      "<Data Name='LayerName'>FWPM_LAYER_ALE_AUTH_CONNECT_V4</Data>"
      "</EventData></Event>";
  EdrSecurityWfp5447Event ev;
  EdrEventSlot slot;
  if (edr_security_parse_wfp_5447(xml_hex_pid, &ev) != 0) return 0;
  if (strcmp(ev.process_id, "0x1a4") != 0 ||
      strcmp(ev.change_type, "Delete") != 0 ||
      strcmp(ev.filter_name, "EDR Outbound Block") != 0)
    return 0;
  if (edr_security_build_wfp_5447_slot(xml_hex_pid, UINT64_C(1700000000000000000), &slot) != 0)
    return 0;
  if (slot.type != EDR_EVENT_FIREWALL_RULE_CHANGE || slot.priority != 0u || slot.p0_critical != 1u)
    return 0;
  if (strstr((const char *)slot.data, "ETW1\nprov=sec\npid=420\neid=5447\nop=0\n") == NULL ||
      strstr((const char *)slot.data, "source=eventlog_wfp_5447") == NULL ||
      strstr((const char *)slot.data, "filter_name=EDR Outbound Block") == NULL)
    return 0;

  const char *xml_dec_pid =
      "<Event><EventData>"
      "<Data Name='ProcessId'>888</Data>"
      "<Data Name='FilterName'>Block Rule</Data>"
      "</EventData></Event>";
  if (edr_security_build_wfp_5447_slot(xml_dec_pid, UINT64_C(1700000000000000001), &slot) != 0 ||
      strstr((const char *)slot.data, "pid=888\neid=5447\n") == NULL)
    return 0;

  const char *xml_empty =
      "<Event><EventData><Data Name='Unrelated'>nothing</Data></EventData></Event>";
  if (edr_security_parse_wfp_5447(xml_empty, &ev) == 0 ||
      edr_security_build_wfp_5447_slot(xml_empty, UINT64_C(1700000000000000002), &slot) == 0)
    return 0;
  return 1;
}

int main(void) {
  char name[512], xml[1024], input[513];
  memset(input, 'v', 511);
  input[511] = '\0';
  snprintf(xml, sizeof(xml), "<Data Name='ObjectValueName'>%s</Data>", input);
  if (edr_security_4657_identity_incomplete(xml, "ObjectValueName", name, sizeof(name)) ||
      strcmp(name, input)) return 1;
  input[511] = 'x';
  input[512] = '\0';
  snprintf(xml, sizeof(xml), "<Data Name='ObjectValueName'>%s</Data>", input);
  if (!edr_security_4657_identity_incomplete(xml, "ObjectValueName", name, sizeof(name)) ||
      strlen(name) != 511) return 1;
  const char *multibyte = "<Data Name='ObjectValueName'>A\xe8\xb0\x83Z</Data>";
  if (!edr_security_4657_identity_incomplete(multibyte, "ObjectValueName", name, 4) ||
      strcmp(name, "A") ||
      !edr_security_4657_identity_incomplete(multibyte, "ObjectValueName", name, 5) ||
      strcmp(name, "A\xe8\xb0\x83")) return 1;
  static const char *const empty[] = {
      "<Data Name='ObjectValueName'></Data>", "<Data Name='ObjectValueName'/>",
      "<Data Name=\"ObjectValueName\" />"};
  for (size_t i = 0u; i < sizeof(empty)/sizeof(empty[0]); ++i) {
    if (edr_security_4657_identity_incomplete(empty[i], "ObjectValueName", name, sizeof(name)) ||
        name[0]) return 1;
  }
  if (!edr_security_4657_identity_incomplete("<Event/>", "ObjectValueName", name, sizeof(name)) ||
      !edr_security_4657_identity_incomplete("<Data Name='ObjectName'>A\nB</Data>",
                                             "ObjectName", name, sizeof(name))) return 1;
  /* A literal ampersand may introduce text that resembles a reference.
   * Only an entity actually left undecoded makes this identity uncertain. */
  if (!edr_security_4657_identity_incomplete("<Data Name='ObjectName'>&#65;</Data>",
                                             "ObjectName", name, sizeof(name)) ||
      edr_security_4657_identity_incomplete("<Data Name='ObjectName'>&amp;#65;</Data>",
                                            "ObjectName", name, sizeof(name))) return 1;
  return verify_long_command_line() && verify_entities_and_bounds() &&
         verify_registry_operation() && verify_wp2_persistence_xml() &&
         verify_phase1_ds2_ds3_ds4_xml_and_slots() &&
         verify_auth_4625_4648_4672() &&
         verify_wfp_5447_xml_and_slots() ? 0 : 1;
}
