//go:build cgo

// shim.c: the C shims of package awslc. See shim.h for the contract every shim follows.

#include "shim.h"

#include <stdio.h>

void awslc_drain(awslc_res *res) {
  uint32_t packed;
  res->nerr = 0;
  res->truncated = 0;
  while ((packed = ERR_get_error()) != 0) {
    if (res->nerr == AWSLC_MAX_ERR) {
      res->truncated = 1;
      continue;  // keep draining: nothing may be left for the next call on this thread
    }
    uint32_t i = res->nerr++;
    res->lib[i] = ERR_GET_LIB(packed);
    res->reason[i] = ERR_GET_REASON(packed);
    res->libstr[i] = ERR_lib_error_string(packed);
    // Copied at once: a system entry's text is strerror's, which the next strerror call may overwrite.
    const char *r = ERR_reason_error_string(packed);
    snprintf(res->reasonstr[i], AWSLC_REASON_LEN, "%s", r != NULL ? r : "");
  }
}
