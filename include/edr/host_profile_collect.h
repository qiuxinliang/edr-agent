#ifndef EDR_HOST_PROFILE_COLLECT_H
#define EDR_HOST_PROFILE_COLLECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_HP_MAX_DISKS 16
#define EDR_HP_MAX_NICS 16
#define EDR_HP_MAX_HOTFIXES 32

typedef struct {
  char mount[128];
  char device[128];
  char fs_type[32];
  uint64_t total_mb;
  uint64_t free_mb;
  double used_percent;
  char smart_health[24]; /* healthy | warning | failing | unsupported */
} EdrHostDiskSnap;

typedef struct {
  char name[64];
  char mac[24];
  char ipv4[48];
  char ipv6[64];
  char gateway[48];
  uint64_t link_speed_mbps;
  int up;
} EdrHostNicSnap;

typedef struct {
  char id[32];
  char description[96];
  char installed_on[32];
} EdrHostHotfixSnap;

typedef struct {
  /* OS */
  char os_family[24];
  char os_product_name[128];
  char os_display_name[192];
  char os_edition[64];
  char os_version[64];
  char os_build[48];
  uint32_t os_ubr;
  int os_ubr_known;
  char os_kernel[96];
  char os_arch[32];
  char os_product_type[32]; /* workstation | server | domain_controller | unknown */
  char os_install_type[48];

  /* Hardware */
  char cpu_model[128];
  uint32_t cpu_cores;
  uint32_t cpu_logical;
  uint64_t memory_total_mb;
  char vendor[96];
  char product_model[128];
  char chassis_type[32]; /* laptop | desktop | rack_server | blade_server | tower_server | vm | unknown */
  int has_battery;
  int has_battery_known;
  char virtualization[32]; /* physical | vmware | hyperv | kvm | qemu | virtualbox | xen | cloud_aws | cloud_azure | cloud_aliyun | cloud_tencent | container | unknown */
  int is_virtual;
  int is_container;

  /* Domain / AD membership */
  int domain_joined;
  char domain_join_type[24]; /* domain | workgroup | unknown */
  char domain_name[192];
  char forest_name[192];
  char dc_name[192];
  int is_domain_controller;
  char domain_source[32]; /* netapi | sssd | krb5 | none */

  /* Extended inventory (optional for older readers) */
  EdrHostDiskSnap disks[EDR_HP_MAX_DISKS];
  size_t disk_count;
  EdrHostNicSnap nics[EDR_HP_MAX_NICS];
  size_t nic_count;
  EdrHostHotfixSnap hotfixes[EDR_HP_MAX_HOTFIXES];
  size_t hotfix_count;
  int pending_reboot_known;
  int pending_reboot;
} EdrHostProfileSnap;

void edr_host_profile_snap_collect(EdrHostProfileSnap *out);
void edr_host_profile_write_json(FILE *f, const EdrHostProfileSnap *s);

/* Pure testable parsing/normalization helpers */
void edr_host_profile_parse_os_release(const char *content, EdrHostProfileSnap *out);
void edr_host_profile_normalize_win_display(
    uint32_t major, uint32_t minor, uint32_t build, uint32_t ubr, int ubr_known,
    uint32_t product_type, const char *reg_product_name, const char *display_ver,
    const char *edition, const char *install_type, EdrHostProfileSnap *out);
void edr_host_profile_parse_smbios(const uint8_t *raw, size_t len, EdrHostProfileSnap *out);
void edr_host_profile_classify_virtualization(
    const char *vendor, const char *model, int has_hv_cpu_bit, int is_container,
    char *virt_out, size_t virt_cap, int *is_virtual_out);
const char *edr_host_profile_chassis_from_smbios(uint8_t chassis_type);

#ifdef __cplusplus
}
#endif

#endif /* EDR_HOST_PROFILE_COLLECT_H */
