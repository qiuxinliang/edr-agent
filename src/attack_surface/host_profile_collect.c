/* §19.11 精确操作系统版本、硬件形态与加域画像采集 */

#include "edr/host_profile_collect.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <lm.h>
#include <dsgetdc.h>
#include <winreg.h>
#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
#include <intrin.h>
#endif
#elif defined(__linux__)
#include <arpa/inet.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>
#else
#include <sys/utsname.h>
#include <unistd.h>
#endif

static void hp_trim_right(char *s) {
  if (!s) return;
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
    s[--n] = '\0';
  }
}

static void hp_trim_both(char *s) {
  if (!s) return;
  char *p = s;
  while (*p && isspace((unsigned char)*p)) p++;
  if (p != s) memmove(s, p, strlen(p) + 1u);
  hp_trim_right(s);
}

static int hp_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nn = strlen(needle);
  for (const char *p = hay; *p; p++) {
    size_t i = 0;
    while (i < nn && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
    if (i == nn) return 1;
  }
  return 0;
}

static void hp_json_escape(FILE *f, const char *s) {
  fputc('"', f);
  for (; s && *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      fputc('\\', f);
      fputc((int)c, f);
    } else if (c < 32u) {
      fprintf(f, "\\u%04x", (unsigned)c);
    } else {
      fputc((int)c, f);
    }
  }
  fputc('"', f);
}

static void hp_init(EdrHostProfileSnap *o) {
  memset(o, 0, sizeof(*o));
  snprintf(o->os_family, sizeof(o->os_family), "%s", "unknown");
  snprintf(o->os_product_type, sizeof(o->os_product_type), "%s", "unknown");
  snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", "unknown");
  snprintf(o->virtualization, sizeof(o->virtualization), "%s", "unknown");
  snprintf(o->domain_join_type, sizeof(o->domain_join_type), "%s", "unknown");
  snprintf(o->domain_source, sizeof(o->domain_source), "%s", "none");
}

const char *edr_host_profile_chassis_from_smbios(uint8_t c) {
  /* SMBIOS System Enclosure Chassis Types (DMTF DSP0134) */
  switch (c) {
    case 8:  /* Portable */
    case 9:  /* Laptop */
    case 10: /* Notebook */
    case 11: /* Hand Held */
    case 14: /* Sub Notebook */
    case 30: /* Tablet */
    case 31: /* Convertible */
    case 32: /* Detachable */
      return "laptop";
    case 3:  /* Desktop */
    case 4:  /* Low Profile Desktop */
    case 5:  /* Pizza Box */
    case 6:  /* Mini Tower */
    case 13: /* All in One */
    case 15: /* Space-saving */
    case 16: /* Lunch Box */
    case 35: /* Mini PC */
      return "desktop";
    case 7:  /* Tower (can be tower server) */
      return "tower_server";
    case 17: /* Main Server Chassis */
    case 23: /* Rack Mount Chassis */
    case 25: /* Multi-system chassis */
      return "rack_server";
    case 28: /* Blade */
    case 29: /* Blade Enclosure */
      return "blade_server";
    default:
      return "unknown";
  }
}

void edr_host_profile_classify_virtualization(
    const char *vendor, const char *model, int has_hv_cpu_bit, int is_container,
    char *virt_out, size_t virt_cap, int *is_virtual_out) {
  if (!virt_out || virt_cap == 0u) return;
  if (is_virtual_out) *is_virtual_out = 0;
  if (is_container) {
    snprintf(virt_out, virt_cap, "%s", "container");
    if (is_virtual_out) *is_virtual_out = 1;
    return;
  }
  const char *v = vendor ? vendor : "";
  const char *m = model ? model : "";
  if (hp_contains_ci(v, "VMware") || hp_contains_ci(m, "VMware")) {
    snprintf(virt_out, virt_cap, "%s", "vmware");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(m, "Virtual Machine") && hp_contains_ci(v, "Microsoft")) {
    snprintf(virt_out, virt_cap, "%s", "hyperv");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "Alibaba") || hp_contains_ci(m, "Alibaba Cloud") || hp_contains_ci(v, "Aliyun")) {
    snprintf(virt_out, virt_cap, "%s", "cloud_aliyun");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "Tencent") || hp_contains_ci(m, "Tencent Cloud")) {
    snprintf(virt_out, virt_cap, "%s", "cloud_tencent");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "Amazon EC2") || hp_contains_ci(m, "Amazon EC2") || hp_contains_ci(m, "Nitro")) {
    snprintf(virt_out, virt_cap, "%s", "cloud_aws");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "Google") || hp_contains_ci(m, "Google Compute Engine")) {
    snprintf(virt_out, virt_cap, "%s", "cloud_gcp");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "QEMU") || hp_contains_ci(m, "KVM") || hp_contains_ci(v, "Bochs") ||
             hp_contains_ci(m, "Standard PC")) {
    snprintf(virt_out, virt_cap, "%s", hp_contains_ci(m, "KVM") ? "kvm" : "qemu");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "innotek") || hp_contains_ci(m, "VirtualBox") || hp_contains_ci(v, "Oracle")) {
    snprintf(virt_out, virt_cap, "%s", "virtualbox");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (hp_contains_ci(v, "Xen") || hp_contains_ci(m, "HVM domU")) {
    snprintf(virt_out, virt_cap, "%s", "xen");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (has_hv_cpu_bit) {
    snprintf(virt_out, virt_cap, "%s", "hyperv");
    if (is_virtual_out) *is_virtual_out = 1;
  } else if (v[0] || m[0]) {
    snprintf(virt_out, virt_cap, "%s", "physical");
    if (is_virtual_out) *is_virtual_out = 0;
  } else {
    snprintf(virt_out, virt_cap, "%s", "unknown");
  }
}

void edr_host_profile_parse_smbios(const uint8_t *raw, size_t len, EdrHostProfileSnap *out) {
  if (!raw || !out || len < 8u) return;
  /* Raw SMBIOS FirmwareTable header: Used20CallingMethod(1), Major(1), Minor(1), DmiRev(1), Length(4) */
  size_t offset = 0u;
  if (len > 8u && raw[0] <= 2u && raw[1] >= 2u && raw[1] <= 5u) {
    uint32_t table_len = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) | ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
    if (table_len > 0u && (size_t)table_len + 8u <= len) {
      offset = 8u;
      len = 8u + (size_t)table_len;
    }
  }

  while (offset + 4u <= len) {
    uint8_t stype = raw[offset];
    uint8_t slen = raw[offset + 1u];
    if (slen < 4u || offset + slen > len) break;
    const uint8_t *strings_start = raw + offset + slen;
    const uint8_t *p = strings_start;
    const char *str_tbl[32];
    size_t str_cnt = 0u;

    while (p + 1u < raw + len) {
      if (p[0] == 0u && p[1] == 0u) {
        p += 2u;
        break;
      }
      if (*p != 0u && str_cnt < 32u) {
        str_tbl[str_cnt++] = (const char *)p;
      }
      while (p < raw + len && *p != 0u) p++;
      if (p < raw + len && *p == 0u) p++;
      if (p < raw + len && *p == 0u) {
        p++;
        break;
      }
    }

    if (stype == 1u && slen >= 7u) {
      uint8_t mfg_idx = raw[offset + 4u];
      uint8_t prod_idx = raw[offset + 5u];
      if (mfg_idx >= 1u && mfg_idx <= str_cnt && !out->vendor[0]) {
        snprintf(out->vendor, sizeof(out->vendor), "%s", str_tbl[mfg_idx - 1u]);
        hp_trim_both(out->vendor);
      }
      if (prod_idx >= 1u && prod_idx <= str_cnt && !out->product_model[0]) {
        snprintf(out->product_model, sizeof(out->product_model), "%s", str_tbl[prod_idx - 1u]);
        hp_trim_both(out->product_model);
      }
    } else if (stype == 3u && slen >= 6u) {
      uint8_t ctype = (uint8_t)(raw[offset + 5u] & 0x7Fu);
      const char *mapped = edr_host_profile_chassis_from_smbios(ctype);
      if (strcmp(mapped, "unknown") != 0 &&
          (!out->chassis_type[0] || strcmp(out->chassis_type, "unknown") == 0)) {
        snprintf(out->chassis_type, sizeof(out->chassis_type), "%s", mapped);
      }
    } else if (stype == 127u) {
      break;
    }

    offset = (size_t)(p - raw);
  }
}

void edr_host_profile_normalize_win_display(
    uint32_t major, uint32_t minor, uint32_t build, uint32_t ubr, int ubr_known,
    uint32_t product_type, const char *reg_product_name, const char *display_ver,
    const char *edition, const char *install_type, EdrHostProfileSnap *out) {
  if (!out) return;
  snprintf(out->os_family, sizeof(out->os_family), "%s", "windows");
  const char *pt = "unknown";
  if (product_type == 1u) pt = "workstation";
  else if (product_type == 2u) {
    pt = "domain_controller";
    out->is_domain_controller = 1;
  } else if (product_type == 3u) pt = "server";
  snprintf(out->os_product_type, sizeof(out->os_product_type), "%s", pt);

  if (edition && edition[0]) snprintf(out->os_edition, sizeof(out->os_edition), "%s", edition);
  if (install_type && install_type[0]) snprintf(out->os_install_type, sizeof(out->os_install_type), "%s", install_type);

  char prod[128] = "";
  if (reg_product_name && reg_product_name[0]) {
    snprintf(prod, sizeof(prod), "%s", reg_product_name);
    hp_trim_both(prod);
  }
  if (product_type == 1u && build >= 22000u) {
    /* Microsoft keeps "Windows 10" in HKLM\...\ProductName on Windows 11 for app compat. */
    const char *win10 = strstr(prod, "Windows 10");
    if (win10) {
      char fixed[128];
      snprintf(fixed, sizeof(fixed), "Windows 11%s", win10 + 10);
      snprintf(prod, sizeof(prod), "%s", fixed);
    } else if (!prod[0]) {
      snprintf(prod, sizeof(prod), "%s", "Windows 11");
    }
  } else if ((product_type == 2u || product_type == 3u) && !prod[0]) {
    if (build >= 26100u) snprintf(prod, sizeof(prod), "%s", "Windows Server 2025");
    else if (build >= 20348u) snprintf(prod, sizeof(prod), "%s", "Windows Server 2022");
    else if (build >= 17763u) snprintf(prod, sizeof(prod), "%s", "Windows Server 2019");
    else snprintf(prod, sizeof(prod), "%s", "Windows Server");
  } else if (!prod[0]) {
    snprintf(prod, sizeof(prod), "Windows %u.%u", major, minor);
  }
  snprintf(out->os_product_name, sizeof(out->os_product_name), "%s", prod);

  if (build > 0u) {
    if (ubr_known) {
      snprintf(out->os_build, sizeof(out->os_build), "%u.%u", build, ubr);
    } else {
      snprintf(out->os_build, sizeof(out->os_build), "%u", build);
    }
  }
  out->os_ubr = ubr;
  out->os_ubr_known = ubr_known ? 1 : 0;

  if (display_ver && display_ver[0]) {
    snprintf(out->os_version, sizeof(out->os_version), "%s", display_ver);
  } else {
    snprintf(out->os_version, sizeof(out->os_version), "%u.%u", major, minor);
  }

  snprintf(out->os_display_name, sizeof(out->os_display_name), "%s%s%s%s%s%s",
           out->os_product_name,
           out->os_version[0] ? " " : "", out->os_version,
           out->os_build[0] ? " (Build " : "", out->os_build, out->os_build[0] ? ")" : "");
}

void edr_host_profile_parse_os_release(const char *content, EdrHostProfileSnap *out) {
  if (!content || !out) return;
  snprintf(out->os_family, sizeof(out->os_family), "%s", "linux");
  char name[128] = "", id[64] = "", id_like[128] = "", version_id[64] = "", pretty[160] = "", variant_id[64] = "";
  const char *p = content;
  while (*p) {
    const char *nl = strchr(p, '\n');
    size_t line_len = nl ? (size_t)(nl - p) : strlen(p);
    char line[512];
    if (line_len >= sizeof(line)) line_len = sizeof(line) - 1u;
    memcpy(line, p, line_len);
    line[line_len] = '\0';
    hp_trim_both(line);
    if (line[0] && line[0] != '#') {
      char *eq = strchr(line, '=');
      if (eq) {
        *eq = '\0';
        char *val = eq + 1;
        size_t vlen = strlen(val);
        if (vlen >= 2u && ((val[0] == '"' && val[vlen - 1u] == '"') ||
                           (val[0] == '\'' && val[vlen - 1u] == '\''))) {
          val[vlen - 1u] = '\0';
          val++;
        }
        if (strcmp(line, "NAME") == 0) snprintf(name, sizeof(name), "%s", val);
        else if (strcmp(line, "ID") == 0) snprintf(id, sizeof(id), "%s", val);
        else if (strcmp(line, "ID_LIKE") == 0) snprintf(id_like, sizeof(id_like), "%s", val);
        else if (strcmp(line, "VERSION_ID") == 0) snprintf(version_id, sizeof(version_id), "%s", val);
        else if (strcmp(line, "PRETTY_NAME") == 0) snprintf(pretty, sizeof(pretty), "%s", val);
        else if (strcmp(line, "VARIANT_ID") == 0) snprintf(variant_id, sizeof(variant_id), "%s", val);
      }
    }
    if (!nl) break;
    p = nl + 1;
  }

  if (name[0]) snprintf(out->os_product_name, sizeof(out->os_product_name), "%s", name);
  else if (pretty[0]) snprintf(out->os_product_name, sizeof(out->os_product_name), "%s", pretty);
  else if (id[0]) snprintf(out->os_product_name, sizeof(out->os_product_name), "%s %s", id, version_id);
  else snprintf(out->os_product_name, sizeof(out->os_product_name), "%s", "Linux");
  if (version_id[0]) snprintf(out->os_version, sizeof(out->os_version), "%s", version_id);
  if (variant_id[0]) snprintf(out->os_edition, sizeof(out->os_edition), "%s", variant_id);
  if (id[0]) snprintf(out->os_install_type, sizeof(out->os_install_type), "%s", id);

  if (hp_contains_ci(variant_id, "workstation") || hp_contains_ci(pretty, "Desktop")) {
    snprintf(out->os_product_type, sizeof(out->os_product_type), "%s", "workstation");
  } else if (hp_contains_ci(variant_id, "server") || hp_contains_ci(pretty, "Server") ||
             hp_contains_ci(id, "centos") || hp_contains_ci(id, "rhel") ||
             hp_contains_ci(id, "rocky") || hp_contains_ci(id, "almalinux") ||
             hp_contains_ci(id, "alpine") || hp_contains_ci(id, "openeuler") ||
             hp_contains_ci(id, "euleros") || hp_contains_ci(id, "anolis") ||
             hp_contains_ci(id, "opencloudos") || hp_contains_ci(id, "sles") ||
             (strlen(id) == 2u && hp_contains_ci(id, "ol")) ||
             ((hp_contains_ci(id, "kylin") || hp_contains_ci(id, "uos")) &&
              (hp_contains_ci(id_like, "openeuler") || hp_contains_ci(id_like, "rhel") ||
               hp_contains_ci(id_like, "fedora") || hp_contains_ci(id_like, "centos") ||
               hp_contains_ci(pretty, "Advanced") || hp_contains_ci(pretty, "Enterprise")))) {
    snprintf(out->os_product_type, sizeof(out->os_product_type), "%s", "server");
  }

  const char *base_display = pretty[0] ? pretty : out->os_product_name;
  if (out->os_kernel[0]) {
    snprintf(out->os_display_name, sizeof(out->os_display_name), "%s (kernel %s)",
             base_display, out->os_kernel);
  } else {
    snprintf(out->os_display_name, sizeof(out->os_display_name), "%s", base_display);
  }
}

#ifdef _WIN32

static int hp_reg_sz(HKEY root, const char *subkey, const char *name, char *out, size_t cap) {
  if (!out || cap == 0u) return -1;
  out[0] = '\0';
  HKEY h = NULL;
  if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return -1;
  DWORD type = 0, sz = (DWORD)cap;
  LONG rc = RegQueryValueExA(h, name, NULL, &type, (LPBYTE)out, &sz);
  RegCloseKey(h);
  if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
    out[0] = '\0';
    return -1;
  }
  out[cap - 1u] = '\0';
  hp_trim_both(out);
  return out[0] ? 0 : -1;
}

static int hp_reg_dw(HKEY root, const char *subkey, const char *name, uint32_t *out) {
  if (!out) return -1;
  HKEY h = NULL;
  if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return -1;
  DWORD type = 0, data = 0, sz = sizeof(data);
  LONG rc = RegQueryValueExA(h, name, NULL, &type, (LPBYTE)&data, &sz);
  RegCloseKey(h);
  if (rc != ERROR_SUCCESS || type != REG_DWORD) return -1;
  *out = (uint32_t)data;
  return 0;
}

static int hp_cpuid_hypervisor(void) {
#if defined(__GNUC__) || defined(__clang__)
#if defined(__x86_64__) || defined(__i386__)
  unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
  __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1));
  return ((ecx >> 31) & 1u) != 0u;
#endif
#elif defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
  int info[4] = {0};
  __cpuid(info, 1);
  return ((unsigned int)info[2] >> 31) & 1u;
#endif
  return 0;
}

static void hp_utf8_wide(const wchar_t *src, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!src || !src[0]) return;
  int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, out, (int)cap, NULL, NULL);
  if (n <= 0) out[0] = '\0';
  out[cap - 1u] = '\0';
}

typedef LONG (WINAPI *FnRtlGetVersion)(PRTL_OSVERSIONINFOEXW);

static void hp_collect_win(EdrHostProfileSnap *o) {
  RTL_OSVERSIONINFOEXW rtl;
  memset(&rtl, 0, sizeof(rtl));
  rtl.dwOSVersionInfoSize = sizeof(rtl);
  HMODULE ntdll = GetModuleHandleA("ntdll.dll");
  FnRtlGetVersion fn = ntdll ? (FnRtlGetVersion)GetProcAddress(ntdll, "RtlGetVersion") : NULL;
  uint32_t maj = 0, minv = 0, bld = 0, pt = 0;
  if (fn && fn(&rtl) == 0) {
    maj = (uint32_t)rtl.dwMajorVersion;
    minv = (uint32_t)rtl.dwMinorVersion;
    bld = (uint32_t)rtl.dwBuildNumber;
    pt = (uint32_t)rtl.wProductType;
  }

  char prod_name[128] = "", disp_ver[64] = "", edition[64] = "", install_type[48] = "", build_str[32] = "";
  const char *cv_key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
  (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "ProductName", prod_name, sizeof(prod_name));
  (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "DisplayVersion", disp_ver, sizeof(disp_ver));
  if (!disp_ver[0]) (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "ReleaseId", disp_ver, sizeof(disp_ver));
  (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "EditionID", edition, sizeof(edition));
  (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "InstallationType", install_type, sizeof(install_type));
  if (hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "CurrentBuildNumber", build_str, sizeof(build_str)) != 0) {
    (void)hp_reg_sz(HKEY_LOCAL_MACHINE, cv_key, "CurrentBuild", build_str, sizeof(build_str));
  }
  if (bld == 0u && build_str[0]) bld = (uint32_t)strtoul(build_str, NULL, 10);

  uint32_t ubr = 0;
  int ubr_known = hp_reg_dw(HKEY_LOCAL_MACHINE, cv_key, "UBR", &ubr) == 0;
  edr_host_profile_normalize_win_display(maj, minv, bld, ubr, ubr_known, pt, prod_name, disp_ver, edition, install_type, o);
  snprintf(o->os_kernel, sizeof(o->os_kernel), "%u.%u.%u", maj, minv, bld);

  SYSTEM_INFO si;
  memset(&si, 0, sizeof(si));
  GetNativeSystemInfo(&si);
  o->cpu_logical = (uint32_t)si.dwNumberOfProcessors;
  switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: snprintf(o->os_arch, sizeof(o->os_arch), "%s", "x86_64"); break;
    case PROCESSOR_ARCHITECTURE_ARM64: snprintf(o->os_arch, sizeof(o->os_arch), "%s", "arm64"); break;
    case PROCESSOR_ARCHITECTURE_INTEL: snprintf(o->os_arch, sizeof(o->os_arch), "%s", "x86"); break;
    default: snprintf(o->os_arch, sizeof(o->os_arch), "%s", "unknown"); break;
  }
  (void)hp_reg_sz(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                  "ProcessorNameString", o->cpu_model, sizeof(o->cpu_model));

  MEMORYSTATUSEX ms;
  memset(&ms, 0, sizeof(ms));
  ms.dwLength = sizeof(ms);
  if (GlobalMemoryStatusEx(&ms)) {
    o->memory_total_mb = (uint64_t)(ms.ullTotalPhys / (1024ULL * 1024ULL));
  }

  SYSTEM_POWER_STATUS sps;
  memset(&sps, 0, sizeof(sps));
  if (GetSystemPowerStatus(&sps)) {
    o->has_battery_known = 1;
    o->has_battery = (sps.BatteryFlag != 255 && (sps.BatteryFlag & 128) == 0) ? 1 : 0;
  }

  UINT sm_sz = GetSystemFirmwareTable(0x52534D42u /* 'RSMB' */, 0u, NULL, 0u);
  if (sm_sz > 8u && sm_sz <= 1024u * 1024u) {
    uint8_t *sm_buf = (uint8_t *)malloc(sm_sz);
    if (sm_buf) {
      if (GetSystemFirmwareTable(0x52534D42u, 0u, sm_buf, sm_sz) == sm_sz) {
        edr_host_profile_parse_smbios(sm_buf, sm_sz, o);
      }
      free(sm_buf);
    }
  }
  if (strcmp(o->chassis_type, "unknown") == 0 && o->has_battery_known && o->has_battery) {
    snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", "laptop");
  }
  edr_host_profile_classify_virtualization(
      o->vendor, o->product_model, hp_cpuid_hypervisor(), 0,
      o->virtualization, sizeof(o->virtualization), &o->is_virtual);
  if (o->is_virtual && strcmp(o->chassis_type, "unknown") == 0) {
    snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", "vm");
  }

  /* AD Join / DC Role */
  LPWSTR join_name = NULL;
  NETSETUP_JOIN_STATUS join_status = NetSetupUnknownStatus;
  if (NetGetJoinInformation(NULL, &join_name, &join_status) == NERR_Success) {
    snprintf(o->domain_source, sizeof(o->domain_source), "%s", "netapi");
    if (join_status == NetSetupDomainName) {
      o->domain_joined = 1;
      snprintf(o->domain_join_type, sizeof(o->domain_join_type), "%s", "domain");
      if (join_name) hp_utf8_wide(join_name, o->domain_name, sizeof(o->domain_name));
    } else if (join_status == NetSetupWorkgroupName) {
      snprintf(o->domain_join_type, sizeof(o->domain_join_type), "%s", "workgroup");
      if (join_name) hp_utf8_wide(join_name, o->domain_name, sizeof(o->domain_name));
    }
    if (join_name) NetApiBufferFree(join_name);
  }
  if (o->domain_joined) {
    PDOMAIN_CONTROLLER_INFOW dc_info = NULL;
    if (DsGetDcNameW(NULL, NULL, NULL, NULL, DS_RETURN_DNS_NAME, &dc_info) == ERROR_SUCCESS && dc_info) {
      if (dc_info->DomainControllerName) {
        const wchar_t *dcw = dc_info->DomainControllerName;
        while (*dcw == L'\\') dcw++;
        hp_utf8_wide(dcw, o->dc_name, sizeof(o->dc_name));
      }
      if (dc_info->DnsForestName) hp_utf8_wide(dc_info->DnsForestName, o->forest_name, sizeof(o->forest_name));
      if (dc_info->DomainName && !o->domain_name[0]) hp_utf8_wide(dc_info->DomainName, o->domain_name, sizeof(o->domain_name));
      NetApiBufferFree(dc_info);
    }
  }

  /* Extended: Fixed logical disks */
  {
    wchar_t drives[512];
    DWORD dlen = GetLogicalDriveStringsW((DWORD)(sizeof(drives) / sizeof(drives[0]) - 1), drives);
    for (wchar_t *d = drives; dlen > 0 && *d && o->disk_count < EDR_HP_MAX_DISKS; d += wcslen(d) + 1) {
      if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
      ULARGE_INTEGER free_avail, total_bytes, total_free;
      if (!GetDiskFreeSpaceExW(d, &free_avail, &total_bytes, &total_free) || total_bytes.QuadPart == 0) continue;
      EdrHostDiskSnap *dk = &o->disks[o->disk_count++];
      hp_utf8_wide(d, dk->mount, sizeof(dk->mount));
      wchar_t fs_name[64];
      fs_name[0] = L'\0';
      if (GetVolumeInformationW(d, NULL, 0, NULL, NULL, NULL, fs_name, (DWORD)(sizeof(fs_name) / sizeof(fs_name[0])))) {
        hp_utf8_wide(fs_name, dk->fs_type, sizeof(dk->fs_type));
      }
      dk->total_mb = (uint64_t)(total_bytes.QuadPart / (1024ULL * 1024ULL));
      dk->free_mb = (uint64_t)(total_free.QuadPart / (1024ULL * 1024ULL));
      if (dk->total_mb > 0 && dk->free_mb <= dk->total_mb) {
        dk->used_percent = (double)(dk->total_mb - dk->free_mb) * 100.0 / (double)dk->total_mb;
      }
      snprintf(dk->smart_health, sizeof(dk->smart_health), "%s", "unsupported");
    }
  }

  /* Extended: Network interfaces */
  {
    ULONG buf_sz = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_sz);
    if (addrs) {
      ULONG rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST, NULL, addrs, &buf_sz);
      if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_sz);
        if (addrs) {
          rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST, NULL, addrs, &buf_sz);
        }
      }
      if (addrs && rc == NO_ERROR) {
        for (PIP_ADAPTER_ADDRESSES a = addrs; a && o->nic_count < EDR_HP_MAX_NICS; a = a->Next) {
          if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
          EdrHostNicSnap *nic = &o->nics[o->nic_count++];
          if (a->FriendlyName) hp_utf8_wide(a->FriendlyName, nic->name, sizeof(nic->name));
          if (a->PhysicalAddressLength == 6) {
            snprintf(nic->mac, sizeof(nic->mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                     a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
                     a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
          }
          nic->up = (a->OperStatus == IfOperStatusUp) ? 1 : 0;
          if (a->TransmitLinkSpeed > 0 && a->TransmitLinkSpeed != (ULONG64)-1) {
            nic->link_speed_mbps = (uint64_t)(a->TransmitLinkSpeed / 1000000ULL);
          }
          for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) continue;
            if (u->Address.lpSockaddr->sa_family == AF_INET && !nic->ipv4[0]) {
              struct sockaddr_in *s4 = (struct sockaddr_in *)u->Address.lpSockaddr;
              inet_ntop(AF_INET, &s4->sin_addr, nic->ipv4, (socklen_t)sizeof(nic->ipv4));
            } else if (u->Address.lpSockaddr->sa_family == AF_INET6 && !nic->ipv6[0]) {
              struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
              inet_ntop(AF_INET6, &s6->sin6_addr, nic->ipv6, (socklen_t)sizeof(nic->ipv6));
            }
          }
          for (PIP_ADAPTER_GATEWAY_ADDRESS_LH g = a->FirstGatewayAddress; g; g = g->Next) {
            if (!g->Address.lpSockaddr) continue;
            if (g->Address.lpSockaddr->sa_family == AF_INET && !nic->gateway[0]) {
              struct sockaddr_in *g4 = (struct sockaddr_in *)g->Address.lpSockaddr;
              inet_ntop(AF_INET, &g4->sin_addr, nic->gateway, (socklen_t)sizeof(nic->gateway));
            }
          }
        }
      }
      if (addrs) free(addrs);
    }
  }

  /* Extended: Pending reboot & CBS KB packages (registry-only, zero PowerShell) */
  {
    HKEY rk = NULL;
    int pending = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending", 0, KEY_READ, &rk) == ERROR_SUCCESS) {
      pending = 1;
      RegCloseKey(rk);
    }
    if (!pending && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired", 0, KEY_READ, &rk) == ERROR_SUCCESS) {
      pending = 1;
      RegCloseKey(rk);
    }
    o->pending_reboot_known = 1;
    o->pending_reboot = pending;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages", 0, KEY_READ, &rk) == ERROR_SUCCESS) {
      DWORD idx = 0;
      wchar_t name_buf[512];
      while (o->hotfix_count < EDR_HP_MAX_HOTFIXES) {
        DWORD nlen = (DWORD)(sizeof(name_buf) / sizeof(name_buf[0]));
        if (RegEnumKeyExW(rk, idx++, name_buf, &nlen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        char utf8[512];
        hp_utf8_wide(name_buf, utf8, sizeof(utf8));
        const char *kb = strstr(utf8, "KB");
        if (!kb) continue;
        size_t kl = 2;
        while (isdigit((unsigned char)kb[kl]) && kl < 24) kl++;
        if (kl < 7) continue;
        char kbid[32];
        snprintf(kbid, sizeof(kbid), "%.*s", (int)kl, kb);
        int dup = 0;
        for (size_t i = 0; i < o->hotfix_count; i++) {
          if (strcmp(o->hotfixes[i].id, kbid) == 0) { dup = 1; break; }
        }
        if (dup) continue;
        EdrHostHotfixSnap *hf = &o->hotfixes[o->hotfix_count++];
        snprintf(hf->id, sizeof(hf->id), "%s", kbid);
        snprintf(hf->description, sizeof(hf->description), "%s", "CBS Package");
      }
      RegCloseKey(rk);
    }
  }
}

#elif defined(__linux__)

static int hp_read_file(const char *path, char *buf, size_t cap) {
  if (!path || !buf || cap == 0u) return -1;
  buf[0] = '\0';
  FILE *fp = fopen(path, "rb");
  if (!fp) return -1;
  size_t n = fread(buf, 1u, cap - 1u, fp);
  fclose(fp);
  buf[n] = '\0';
  return 0;
}

static void hp_collect_linux_domain(EdrHostProfileSnap *o) {
  char buf[4096];
  if (hp_read_file("/etc/sssd/sssd.conf", buf, sizeof(buf)) == 0) {
    for (char *p = buf; *p;) {
      char *nl = strchr(p, '\n');
      if (nl) *nl = '\0';
      hp_trim_both(p);
      if (strncmp(p, "domains", 7) == 0 && (p[7] == ' ' || p[7] == '=')) {
        char *eq = strchr(p, '=');
        if (eq) {
          eq++;
          hp_trim_both(eq);
          char *comma = strchr(eq, ',');
          if (comma) *comma = '\0';
          hp_trim_both(eq);
          if (eq[0]) {
            o->domain_joined = 1;
            snprintf(o->domain_join_type, sizeof(o->domain_join_type), "%s", "domain");
            snprintf(o->domain_name, sizeof(o->domain_name), "%s", eq);
            snprintf(o->domain_source, sizeof(o->domain_source), "%s", "sssd");
            return;
          }
        }
      }
      if (!nl) break;
      p = nl + 1;
    }
  }
  if (hp_read_file("/etc/krb5.conf", buf, sizeof(buf)) == 0) {
    for (char *p = buf; *p;) {
      char *nl = strchr(p, '\n');
      if (nl) *nl = '\0';
      hp_trim_both(p);
      if (strncmp(p, "default_realm", 13) == 0 && (p[13] == ' ' || p[13] == '=')) {
        char *eq = strchr(p, '=');
        if (eq) {
          eq++;
          hp_trim_both(eq);
          if (eq[0] && !hp_contains_ci(eq, "EXAMPLE.COM")) {
            o->domain_joined = 1;
            snprintf(o->domain_join_type, sizeof(o->domain_join_type), "%s", "domain");
            snprintf(o->domain_name, sizeof(o->domain_name), "%s", eq);
            snprintf(o->domain_source, sizeof(o->domain_source), "%s", "krb5");
            return;
          }
        }
      }
      if (!nl) break;
      p = nl + 1;
    }
  }
}

static void hp_collect_linux(EdrHostProfileSnap *o) {
  struct utsname uts;
  memset(&uts, 0, sizeof(uts));
  if (uname(&uts) == 0) {
    snprintf(o->os_kernel, sizeof(o->os_kernel), "%s", uts.release);
    snprintf(o->os_arch, sizeof(o->os_arch), "%s", uts.machine);
    snprintf(o->os_build, sizeof(o->os_build), "%s", uts.release);
  }
  char osrel[4096];
  if (hp_read_file("/etc/os-release", osrel, sizeof(osrel)) == 0) {
    edr_host_profile_parse_os_release(osrel, o);
  } else {
    snprintf(o->os_family, sizeof(o->os_family), "%s", "linux");
    snprintf(o->os_product_name, sizeof(o->os_product_name), "%s", "Linux");
    snprintf(o->os_display_name, sizeof(o->os_display_name), "Linux (kernel %s)", o->os_kernel);
  }

  /* CPU model, logical count, hypervisor bit */
  char *cpuinfo = (char *)calloc(1u, 131072u);
  int hv_bit = 0;
  if (cpuinfo && hp_read_file("/proc/cpuinfo", cpuinfo, 131072u) == 0) {
    uint32_t procs = 0;
    for (char *p = cpuinfo; *p;) {
      char *nl = strchr(p, '\n');
      if (nl) *nl = '\0';
      if (strncmp(p, "processor", 9) == 0) procs++;
      else if (!o->cpu_model[0] &&
               (strncmp(p, "model name", 10) == 0 || strncmp(p, "Model", 5) == 0 ||
                strncmp(p, "Hardware", 8) == 0)) {
        char *col = strchr(p, ':');
        if (col) {
          col++;
          hp_trim_both(col);
          snprintf(o->cpu_model, sizeof(o->cpu_model), "%s", col);
        }
      } else if (strncmp(p, "flags", 5) == 0 && hp_contains_ci(p, "hypervisor")) {
        hv_bit = 1;
      }
      if (!nl) break;
      p = nl + 1;
    }
    o->cpu_logical = procs;
  }
  free(cpuinfo);

  char mem[4096];
  if (hp_read_file("/proc/meminfo", mem, sizeof(mem)) == 0) {
    const char *mt = strstr(mem, "MemTotal:");
    if (mt) {
      unsigned long long kb = strtoull(mt + 9, NULL, 10);
      o->memory_total_mb = (uint64_t)(kb / 1024ULL);
    }
  }

  if (hp_read_file("/sys/class/dmi/id/sys_vendor", o->vendor, sizeof(o->vendor)) == 0) hp_trim_both(o->vendor);
  if (hp_read_file("/sys/class/dmi/id/product_name", o->product_model, sizeof(o->product_model)) == 0) hp_trim_both(o->product_model);
  char cbuf[16];
  if (hp_read_file("/sys/class/dmi/id/chassis_type", cbuf, sizeof(cbuf)) == 0) {
    unsigned long ct = strtoul(cbuf, NULL, 10);
    if (ct > 0 && ct < 128) {
      snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", edr_host_profile_chassis_from_smbios((uint8_t)ct));
    }
  }

  /* Battery presence check */
  DIR *ps_dir = opendir("/sys/class/power_supply");
  if (ps_dir) {
    o->has_battery_known = 1;
    struct dirent *de;
    while ((de = readdir(ps_dir)) != NULL) {
      if (strncmp(de->d_name, "BAT", 3) == 0) {
        o->has_battery = 1;
        break;
      }
    }
    closedir(ps_dir);
  }
  if (o->has_battery && strcmp(o->chassis_type, "unknown") == 0) {
    snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", "laptop");
  }

  /* Container detection */
  int is_cont = (access("/.dockerenv", F_OK) == 0 || access("/run/.containerenv", F_OK) == 0) ? 1 : 0;
  if (!is_cont) {
    char cg[2048];
    if (hp_read_file("/proc/1/cgroup", cg, sizeof(cg)) == 0 &&
        (hp_contains_ci(cg, "docker") || hp_contains_ci(cg, "containerd") ||
         hp_contains_ci(cg, "kubepods") || hp_contains_ci(cg, "/lxc/"))) {
      is_cont = 1;
    }
  }
  o->is_container = is_cont;
  edr_host_profile_classify_virtualization(
      o->vendor, o->product_model, hv_bit, is_cont,
      o->virtualization, sizeof(o->virtualization), &o->is_virtual);
  if (o->is_virtual && strcmp(o->chassis_type, "unknown") == 0) {
    snprintf(o->chassis_type, sizeof(o->chassis_type), "%s", "vm");
  }

  hp_collect_linux_domain(o);

  /* Extended: Mounted real filesystems */
  {
    FILE *mf = fopen("/proc/mounts", "r");
    if (mf) {
      char line[1024];
      while (fgets(line, sizeof(line), mf) && o->disk_count < EDR_HP_MAX_DISKS) {
        char dev[256], mnt[256], fst[64];
        if (sscanf(line, "%255s %255s %63s", dev, mnt, fst) != 3) continue;
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        if (strcmp(fst, "squashfs") == 0 || strcmp(fst, "tmpfs") == 0 || strcmp(fst, "devtmpfs") == 0 ||
            strcmp(fst, "overlay") == 0 || strcmp(fst, "iso9660") == 0) continue;
        int dup = 0;
        for (size_t i = 0; i < o->disk_count; i++) {
          if (strcmp(o->disks[i].mount, mnt) == 0) { dup = 1; break; }
        }
        if (dup) continue;
        struct statvfs st;
        if (statvfs(mnt, &st) != 0 || st.f_blocks == 0) continue;
        EdrHostDiskSnap *dk = &o->disks[o->disk_count++];
        snprintf(dk->mount, sizeof(dk->mount), "%s", mnt);
        snprintf(dk->device, sizeof(dk->device), "%s", dev);
        snprintf(dk->fs_type, sizeof(dk->fs_type), "%s", fst);
        uint64_t total_bytes = (uint64_t)st.f_blocks * (uint64_t)st.f_frsize;
        uint64_t free_bytes = (uint64_t)st.f_bavail * (uint64_t)st.f_frsize;
        dk->total_mb = total_bytes / (1024ULL * 1024ULL);
        dk->free_mb = free_bytes / (1024ULL * 1024ULL);
        if (dk->total_mb > 0 && dk->free_mb <= dk->total_mb) {
          dk->used_percent = (double)(dk->total_mb - dk->free_mb) * 100.0 / (double)dk->total_mb;
        }
        snprintf(dk->smart_health, sizeof(dk->smart_health), "%s", "unsupported");
      }
      fclose(mf);
    }
  }

  /* Extended: Network interfaces + default route gateway */
  {
    char default_gw[48], default_if[64];
    default_gw[0] = '\0';
    default_if[0] = '\0';
    FILE *rf = fopen("/proc/net/route", "r");
    if (rf) {
      char rline[512];
      if (fgets(rline, sizeof(rline), rf)) {
        while (fgets(rline, sizeof(rline), rf)) {
          char ifn[64];
          unsigned long dest = 0, gw = 0;
          if (sscanf(rline, "%63s %lx %lx", ifn, &dest, &gw) == 3 && dest == 0 && gw != 0) {
            struct in_addr ina;
            ina.s_addr = (in_addr_t)gw;
            inet_ntop(AF_INET, &ina, default_gw, (socklen_t)sizeof(default_gw));
            snprintf(default_if, sizeof(default_if), "%s", ifn);
            break;
          }
        }
      }
      fclose(rf);
    }
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0 && ifa) {
      for (struct ifaddrs *it = ifa; it; it = it->ifa_next) {
        if (!it->ifa_name || strcmp(it->ifa_name, "lo") == 0) continue;
        size_t pos = o->nic_count;
        for (size_t i = 0; i < o->nic_count; i++) {
          if (strcmp(o->nics[i].name, it->ifa_name) == 0) { pos = i; break; }
        }
        if (pos == o->nic_count) {
          if (o->nic_count >= EDR_HP_MAX_NICS) continue;
          EdrHostNicSnap *nic = &o->nics[o->nic_count++];
          snprintf(nic->name, sizeof(nic->name), "%s", it->ifa_name);
          nic->up = (it->ifa_flags & IFF_UP) && (it->ifa_flags & IFF_RUNNING) ? 1 : 0;
          char spath[160], sbuf[64];
          snprintf(spath, sizeof(spath), "/sys/class/net/%s/address", it->ifa_name);
          if (hp_read_file(spath, sbuf, sizeof(sbuf)) == 0) {
            hp_trim_both(sbuf);
            snprintf(nic->mac, sizeof(nic->mac), "%s", sbuf);
          }
          snprintf(spath, sizeof(spath), "/sys/class/net/%s/speed", it->ifa_name);
          if (hp_read_file(spath, sbuf, sizeof(sbuf)) == 0) {
            long spd = strtol(sbuf, NULL, 10);
            if (spd > 0) nic->link_speed_mbps = (uint64_t)spd;
          }
          if (default_if[0] && strcmp(default_if, it->ifa_name) == 0 && default_gw[0]) {
            snprintf(nic->gateway, sizeof(nic->gateway), "%s", default_gw);
          }
        }
        if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET && !o->nics[pos].ipv4[0]) {
          struct sockaddr_in *s4 = (struct sockaddr_in *)it->ifa_addr;
          inet_ntop(AF_INET, &s4->sin_addr, o->nics[pos].ipv4, (socklen_t)sizeof(o->nics[pos].ipv4));
        } else if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET6 && !o->nics[pos].ipv6[0]) {
          struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)it->ifa_addr;
          inet_ntop(AF_INET6, &s6->sin6_addr, o->nics[pos].ipv6, (socklen_t)sizeof(o->nics[pos].ipv6));
        }
      }
      freeifaddrs(ifa);
    }
  }

  /* Extended: Pending reboot flag */
  o->pending_reboot_known = 1;
  o->pending_reboot = (access("/var/run/reboot-required", F_OK) == 0) ? 1 : 0;
}

#else

static void hp_collect_other(EdrHostProfileSnap *o) {
  struct utsname uts;
  memset(&uts, 0, sizeof(uts));
  if (uname(&uts) == 0) {
    snprintf(o->os_family, sizeof(o->os_family), "%s", "darwin");
    snprintf(o->os_product_name, sizeof(o->os_product_name), "%s", uts.sysname);
    snprintf(o->os_kernel, sizeof(o->os_kernel), "%s", uts.release);
    snprintf(o->os_arch, sizeof(o->os_arch), "%s", uts.machine);
    snprintf(o->os_display_name, sizeof(o->os_display_name), "%s %s", uts.sysname, uts.release);
  }
}

#endif

void edr_host_profile_snap_collect(EdrHostProfileSnap *out) {
  if (!out) return;
  hp_init(out);
#ifdef _WIN32
  hp_collect_win(out);
#elif defined(__linux__)
  hp_collect_linux(out);
#else
  hp_collect_other(out);
#endif
}

void edr_host_profile_write_json(FILE *f, const EdrHostProfileSnap *s) {
  if (!f || !s) {
    if (f) fprintf(f, "{}");
    return;
  }
  fprintf(f, "{\"os\":{");
  fprintf(f, "\"family\":"); hp_json_escape(f, s->os_family);
  fprintf(f, ",\"productName\":"); hp_json_escape(f, s->os_product_name);
  fprintf(f, ",\"displayName\":"); hp_json_escape(f, s->os_display_name);
  fprintf(f, ",\"edition\":"); hp_json_escape(f, s->os_edition);
  fprintf(f, ",\"version\":"); hp_json_escape(f, s->os_version);
  fprintf(f, ",\"build\":"); hp_json_escape(f, s->os_build);
  if (s->os_ubr_known) fprintf(f, ",\"ubr\":%u", (unsigned)s->os_ubr);
  fprintf(f, ",\"kernel\":"); hp_json_escape(f, s->os_kernel);
  fprintf(f, ",\"arch\":"); hp_json_escape(f, s->os_arch);
  fprintf(f, ",\"productType\":"); hp_json_escape(f, s->os_product_type);
  fprintf(f, ",\"installationType\":"); hp_json_escape(f, s->os_install_type);

  fprintf(f, "},\"hardware\":{");
  fprintf(f, "\"cpuModel\":"); hp_json_escape(f, s->cpu_model);
  fprintf(f, ",\"cpuCores\":%u", (unsigned)s->cpu_cores);
  fprintf(f, ",\"cpuLogical\":%u", (unsigned)s->cpu_logical);
  fprintf(f, ",\"memoryTotalMb\":%llu", (unsigned long long)s->memory_total_mb);
  fprintf(f, ",\"vendor\":"); hp_json_escape(f, s->vendor);
  fprintf(f, ",\"productModel\":"); hp_json_escape(f, s->product_model);
  fprintf(f, ",\"chassisType\":"); hp_json_escape(f, s->chassis_type);
  fprintf(f, ",\"hasBattery\":%s", (s->has_battery_known && s->has_battery) ? "true" : "false");
  fprintf(f, ",\"virtualization\":"); hp_json_escape(f, s->virtualization);
  fprintf(f, ",\"isVirtual\":%s", s->is_virtual ? "true" : "false");
  fprintf(f, ",\"isContainer\":%s", s->is_container ? "true" : "false");

  fprintf(f, "},\"domain\":{");
  fprintf(f, "\"joined\":%s", s->domain_joined ? "true" : "false");
  fprintf(f, ",\"joinType\":"); hp_json_escape(f, s->domain_join_type);
  fprintf(f, ",\"domainName\":"); hp_json_escape(f, s->domain_name);
  fprintf(f, ",\"forestName\":"); hp_json_escape(f, s->forest_name);
  fprintf(f, ",\"dcName\":"); hp_json_escape(f, s->dc_name);
  fprintf(f, ",\"isDomainController\":%s", s->is_domain_controller ? "true" : "false");
  fprintf(f, ",\"source\":"); hp_json_escape(f, s->domain_source);
  fprintf(f, "}");
  if (s->disk_count > 0) {
    fprintf(f, ",\"disks\":[");
    for (size_t i = 0; i < s->disk_count; i++) {
      const EdrHostDiskSnap *dk = &s->disks[i];
      if (i > 0) fputc(',', f);
      fprintf(f, "{\"mount\":"); hp_json_escape(f, dk->mount);
      if (dk->device[0]) { fprintf(f, ",\"device\":"); hp_json_escape(f, dk->device); }
      if (dk->fs_type[0]) { fprintf(f, ",\"fsType\":"); hp_json_escape(f, dk->fs_type); }
      fprintf(f, ",\"totalMb\":%llu,\"freeMb\":%llu,\"usedPercent\":%.1f",
              (unsigned long long)dk->total_mb, (unsigned long long)dk->free_mb, dk->used_percent);
      if (dk->smart_health[0]) { fprintf(f, ",\"smartHealth\":"); hp_json_escape(f, dk->smart_health); }
      fputc('}', f);
    }
    fputc(']', f);
  }
  if (s->nic_count > 0) {
    fprintf(f, ",\"networkInterfaces\":[");
    for (size_t i = 0; i < s->nic_count; i++) {
      const EdrHostNicSnap *nic = &s->nics[i];
      if (i > 0) fputc(',', f);
      fprintf(f, "{\"name\":"); hp_json_escape(f, nic->name);
      if (nic->mac[0]) { fprintf(f, ",\"mac\":"); hp_json_escape(f, nic->mac); }
      if (nic->ipv4[0]) { fprintf(f, ",\"ipv4\":"); hp_json_escape(f, nic->ipv4); }
      if (nic->ipv6[0]) { fprintf(f, ",\"ipv6\":"); hp_json_escape(f, nic->ipv6); }
      if (nic->gateway[0]) { fprintf(f, ",\"gateway\":"); hp_json_escape(f, nic->gateway); }
      if (nic->link_speed_mbps > 0) fprintf(f, ",\"linkSpeedMbps\":%llu", (unsigned long long)nic->link_speed_mbps);
      fprintf(f, ",\"up\":%s}", nic->up ? "true" : "false");
    }
    fputc(']', f);
  }
  if (s->hotfix_count > 0) {
    fprintf(f, ",\"hotfixes\":[");
    for (size_t i = 0; i < s->hotfix_count; i++) {
      const EdrHostHotfixSnap *hf = &s->hotfixes[i];
      if (i > 0) fputc(',', f);
      fprintf(f, "{\"id\":"); hp_json_escape(f, hf->id);
      if (hf->description[0]) { fprintf(f, ",\"description\":"); hp_json_escape(f, hf->description); }
      if (hf->installed_on[0]) { fprintf(f, ",\"installedOn\":"); hp_json_escape(f, hf->installed_on); }
      fputc('}', f);
    }
    fputc(']', f);
  }
  if (s->pending_reboot_known) {
    fprintf(f, ",\"pendingReboot\":%s", s->pending_reboot ? "true" : "false");
  }
  fputc('}', f);
}
