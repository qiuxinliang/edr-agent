#include "edr/wfp_self_check.h"

#include <assert.h>
#include <stdio.h>

int main(void) {
  assert(edr_wfp_filter_is_third_party_self_block(1, "EDRSilencer", "Block FDSensor", 1) == 1);
  assert(edr_wfp_filter_is_third_party_self_block(1, "", "Outbound Block", 1) == 1);
  assert(edr_wfp_filter_is_third_party_self_block(0, "EDRSilencer", "Allow FDSensor", 1) == 0);
  assert(edr_wfp_filter_is_third_party_self_block(1, "EDRSilencer", "Block Other", 0) == 0);
  assert(edr_wfp_filter_is_third_party_self_block(1, "Microsoft Corporation", "Policy", 1) == 0);
  assert(edr_wfp_filter_is_third_party_self_block(1, "Windows Defender", "Outbound", 1) == 0);

  EdrWfpSelfCheckReport rep;
  assert(edr_wfp_self_check_scan(0, &rep) == 0);
  printf("test_wfp_self_check OK\n");
  return 0;
}
