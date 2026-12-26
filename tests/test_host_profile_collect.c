#include "edr/host_profile_collect.h"

#include <stdio.h>
#include <string.h>

static int assert_eq_str(const char *actual, const char *expected, const char *label) {
  if (strcmp(actual, expected) == 0) return 1;
  fprintf(stderr, "FAIL %s: got '%s', expected '%s'\n", label, actual, expected);
  return 0;
}

int main(void) {
  /* 1. Linux /etc/os-release parsing */
  EdrHostProfileSnap snap;
  memset(&snap, 0, sizeof(snap));
  const char *ubuntu =
      "NAME=\"Ubuntu\"\n"
      "VERSION=\"22.04.4 LTS (Jammy Jellyfish)\"\n"
      "ID=ubuntu\n"
      "VERSION_ID=\"22.04\"\n"
      "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n";
  edr_host_profile_parse_os_release(ubuntu, &snap);
  if (!assert_eq_str(snap.os_family, "linux", "os_family") ||
      !assert_eq_str(snap.os_product_name, "Ubuntu", "os_product_name") ||
      !assert_eq_str(snap.os_display_name, "Ubuntu 22.04.4 LTS", "os_display_name") ||
      !assert_eq_str(snap.os_version, "22.04", "os_version")) {
    return 1;
  }

  /* 1b. Kylin / openEuler / UOS / Anolis domestic distro profiles */
  memset(&snap, 0, sizeof(snap));
  snprintf(snap.os_kernel, sizeof(snap.os_kernel), "%s", "6.6.0-72.0.0.76.oe2403sp1.x86_64");
  const char *kylin =
      "NAME=\"Kylin Linux Advanced Server\"\n"
      "ID=kylin\n"
      "ID_LIKE=\"openeuler rhel\"\n"
      "VERSION_ID=\"V11\"\n"
      "PRETTY_NAME=\"Kylin Linux Advanced Server V11 (kf-res02)\"\n";
  edr_host_profile_parse_os_release(kylin, &snap);
  if (!assert_eq_str(snap.os_product_type, "server", "kylin productType") ||
      !assert_eq_str(snap.os_install_type, "kylin", "kylin installType") ||
      strstr(snap.os_display_name, "6.6.0-72.0.0.76.oe2403sp1.x86_64") == NULL) {
    return 1;
  }
  memset(&snap, 0, sizeof(snap));
  const char *openeuler =
      "NAME=\"openEuler\"\nID=openEuler\nVERSION_ID=\"24.03\"\nPRETTY_NAME=\"openEuler 24.03 (LTS-SP1)\"\n";
  edr_host_profile_parse_os_release(openeuler, &snap);
  if (!assert_eq_str(snap.os_product_type, "server", "openeuler productType")) return 1;
  memset(&snap, 0, sizeof(snap));
  const char *uos_server =
      "NAME=\"UnionTech OS Server\"\nID=uos\nID_LIKE=\"rhel\"\nPRETTY_NAME=\"UnionTech OS Server 20\"\n";
  edr_host_profile_parse_os_release(uos_server, &snap);
  if (!assert_eq_str(snap.os_product_type, "server", "uos server productType")) return 1;
  memset(&snap, 0, sizeof(snap));
  const char *uos_desktop =
      "NAME=\"UnionTech OS Desktop\"\nID=uos\nPRETTY_NAME=\"UnionTech OS Desktop 20 Professional\"\n";
  edr_host_profile_parse_os_release(uos_desktop, &snap);
  if (!assert_eq_str(snap.os_product_type, "workstation", "uos desktop productType")) return 1;
  memset(&snap, 0, sizeof(snap));
  const char *anolis =
      "NAME=\"Anolis OS\"\nID=anolis\nVERSION_ID=\"8.8\"\nPRETTY_NAME=\"Anolis OS 8.8\"\n";
  edr_host_profile_parse_os_release(anolis, &snap);
  if (!assert_eq_str(snap.os_product_type, "server", "anolis productType")) return 1;

  /* 2. Windows 10 -> 11 build normalization + UBR */
  memset(&snap, 0, sizeof(snap));
  edr_host_profile_normalize_win_display(
      10u, 0u, 22631u, 3880u, 1, 1u,
      "Windows 10 Enterprise", "23H2", "Enterprise", "Client", &snap);
  if (!assert_eq_str(snap.os_family, "windows", "win11 family") ||
      !assert_eq_str(snap.os_product_type, "workstation", "win11 productType") ||
      !assert_eq_str(snap.os_build, "22631.3880", "win11 build") ||
      strstr(snap.os_display_name, "Windows 11 Enterprise") == NULL ||
      strstr(snap.os_display_name, "23H2") == NULL) {
    fprintf(stderr, "FAIL win11 display: '%s'\n", snap.os_display_name);
    return 1;
  }

  /* 3. Windows Server DC normalization */
  memset(&snap, 0, sizeof(snap));
  edr_host_profile_normalize_win_display(
      10u, 0u, 20348u, 2582u, 1, 2u,
      "Windows Server 2022 Standard", "21H2", "ServerStandard", "Server", &snap);
  if (!assert_eq_str(snap.os_product_type, "domain_controller", "win2022 dc productType") ||
      !assert_eq_str(snap.os_build, "20348.2582", "win2022 build") ||
      strstr(snap.os_display_name, "Windows Server 2022") == NULL) {
    return 1;
  }

  /* 4. SMBIOS Type 1 (System Info) + Type 3 (Chassis) minimal table */
  /* Type 1: type=1, len=8, handle=1, man=1, prod=2, ver=3, ser=0; strings: Dell Inc.\0PowerEdge R750\0\0 */
  /* Type 3: type=3, len=6, handle=2, man=1, chassis_type=23 (Rack Mount Chassis), ver=0, ser=0; strings: Dell Inc.\0\0 */
  static const uint8_t smbios[] = {
      /* Type 1 */
      1, 8, 1, 0, 1, 2, 0, 0,
      'D','e','l','l',' ','I','n','c','.',0,
      'P','o','w','e','r','E','d','g','e',' ','R','7','5','0',0,
      0,
      /* Type 3 */
      3, 6, 2, 0, 1, 23,
      'D','e','l','l',' ','I','n','c','.',0,
      0,
      /* Type 127 End */
      127, 4, 3, 0, 0, 0
  };
  memset(&snap, 0, sizeof(snap));
  edr_host_profile_parse_smbios(smbios, sizeof(smbios), &snap);
  if (!assert_eq_str(snap.vendor, "Dell Inc.", "smbios vendor") ||
      !assert_eq_str(snap.product_model, "PowerEdge R750", "smbios model") ||
      !assert_eq_str(snap.chassis_type, "rack_server", "smbios chassis")) {
    return 1;
  }

  /* 5. Virtualization classification & JSON serialization */
  char virt[32] = "";
  int is_virt = 0;
  edr_host_profile_classify_virtualization("VMware, Inc.", "VMware Virtual Platform", 1, 0, virt, sizeof(virt), &is_virt);
  if (!assert_eq_str(virt, "vmware", "vmware virt") || !is_virt) return 1;

  edr_host_profile_classify_virtualization("Dell Inc.", "PowerEdge R750", 0, 0, virt, sizeof(virt), &is_virt);
  if (!assert_eq_str(virt, "physical", "physical virt") || is_virt) return 1;

  FILE *tmp = tmpfile();
  if (!tmp) return 1;
  snprintf(snap.os_family, sizeof(snap.os_family), "linux");
  snprintf(snap.os_display_name, sizeof(snap.os_display_name), "Ubuntu 22.04.4 LTS");
  snprintf(snap.virtualization, sizeof(snap.virtualization), "kvm");
  snap.is_virtual = 1;
  snap.domain_joined = 1;
  snprintf(snap.domain_join_type, sizeof(snap.domain_join_type), "domain");
  snprintf(snap.domain_name, sizeof(snap.domain_name), "corp.local");
  edr_host_profile_write_json(tmp, &snap);
  long sz = ftell(tmp);
  if (sz <= 20) return 1;
  rewind(tmp);
  char json[4096];
  size_t nr = fread(json, 1u, sizeof(json) - 1u, tmp);
  json[nr] = '\0';
  fclose(tmp);
  if (strstr(json, "\"os\":{") == NULL ||
      strstr(json, "\"hardware\":{") == NULL ||
      strstr(json, "\"domain\":{") == NULL ||
      strstr(json, "\"PowerEdge R750\"") == NULL ||
      strstr(json, "\"corp.local\"") == NULL) {
    fprintf(stderr, "FAIL json output: %s\n", json);
    return 1;
  }

  printf("PASS test_host_profile_collect\n");
  return 0;
}
