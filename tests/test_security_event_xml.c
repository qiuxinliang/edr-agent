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
         verify_registry_operation() && verify_wp2_persistence_xml() ? 0 : 1;
}
