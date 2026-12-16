#include "edr/script_preview.h"
#include "edr/amsi_etw_context.h"
#include "edr/utf8_text.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_whitespace_padding_collapse(void) {
  size_t len = 32768u + 48u;
  char *buf = (char *)malloc(len + 1u);
  assert(buf != NULL);
  const char *head = "powershell.exe ";
  size_t hlen = strlen(head);
  memcpy(buf, head, hlen);
  for (size_t i = hlen; i < 32768u; ++i) {
    buf[i] = (i % 7u == 0u) ? '\t' : (i % 11u == 0u) ? '\n' : ' ';
  }
  const char *tail = "-NoP -Enc SQBFAFgA IEX (New-Object Net.WebClient)";
  size_t tlen = strlen(tail);
  memcpy(buf + 32768u, tail, tlen);
  size_t total = 32768u + tlen;
  buf[total] = '\0';

  EdrScriptPreviewStats stats;
  edr_script_preview_analyze(buf, total, &stats);
  assert(stats.raw_len == total);
  assert(stats.ws_padding_suspected == 1);
  assert(stats.ws_pct >= 95u && stats.ws_pct <= 100u);
  assert(stats.collapsed_len < 128u);

  char out[512];
  EdrScriptPreviewResult res;
  size_t n = edr_script_preview_format(buf, total, out, sizeof(out), &res);
  assert(n == res.out_len && n < sizeof(out));
  assert(res.truncated == 0);
  assert(res.ws_collapsed == 1);
  assert(res.ws_padding_suspected == 1);
  assert(res.ws_pct >= 95u);
  assert(strstr(out, "powershell.exe -NoP -Enc SQBFAFgA IEX (New-Object Net.WebClient)") != NULL);
  assert(edr_utf8_text_valid(out, n));
  free(buf);
}

static void test_head_tail_utf8_truncation(void) {
  /* Build a long script with no spaces, repeating 3-byte CJK and 4-byte emoji
   * across both head and tail boundaries so UTF-8 slicing is exercised. */
  const char *unit = "A\xe4\xb8\xad\xf0\x9f\x9a\x80Z"; /* 9 bytes per cycle */
  size_t ulen = strlen(unit);
  size_t reps = 400u;
  size_t total = reps * ulen + 32u;
  char *src = (char *)malloc(total + 1u);
  assert(src != NULL);
  memcpy(src, "#HEAD#", 6u);
  size_t off = 6u;
  for (size_t i = 0u; i < reps; ++i) {
    memcpy(src + off, unit, ulen);
    off += ulen;
  }
  const char *end_mark = "#TAIL_PAYLOAD_END";
  memcpy(src + off, end_mark, strlen(end_mark));
  off += strlen(end_mark);
  src[off] = '\0';

  char out[512];
  EdrScriptPreviewResult res;
  size_t n = edr_script_preview_format(src, off, out, sizeof(out), &res);
  assert(res.truncated == 1);
  assert(n == res.out_len && n < sizeof(out));
  assert(edr_utf8_text_valid(out, n));
  assert(strncmp(out, "#HEAD#", 6u) == 0);
  assert(strstr(out, EDR_SCRIPT_TRUNC_MARKER) != NULL);
  size_t elen = strlen(end_mark);
  assert(n >= elen && strcmp(out + n - elen, end_mark) == 0);

  char tail_only[128];
  size_t tn = edr_script_tail_format(src, off, tail_only, sizeof(tail_only));
  assert(tn > 0u && tn < sizeof(tail_only));
  assert(edr_utf8_text_valid(tail_only, tn));
  assert(tn >= elen && strcmp(tail_only + tn - elen, end_mark) == 0);
  free(src);
}

static void test_utf16le_and_amsi_decode(void) {
  /* 1. UTF-16LE with BOM + surrogate pair emoji + lone surrogate + trailing NUL */
  const uint8_t bom_buf[] = {
      0xff, 0xfe,                         /* BOM */
      'I', 0x00, 'E', 0x00, 'X', 0x00, ' ', 0x00,
      0x2d, 0x4e,                         /* U+4E2D '中' */
      0x3d, 0xd8, 0x00, 0xde,             /* U+1F600 😀 surrogate pair */
      0x00, 0xd8,                         /* lone invalid high surrogate -> U+FFFD */
      0x00, 0x00                          /* NUL terminator */
  };
  char out[256];
  size_t out_len = 0u;
  size_t r = edr_amsi_decode_raw_to_utf8(bom_buf, sizeof(bom_buf), out, sizeof(out), &out_len);
  assert(r == out_len);
  assert(edr_utf8_text_valid(out, out_len));
  assert(strncmp(out, "IEX \xe4\xb8\xad\xf0\x9f\x98\x80\xef\xbf\xbd", strlen("IEX \xe4\xb8\xad\xf0\x9f\x98\x80\xef\xbf\xbd")) == 0);

  /* 2. UTF-16LE WITHOUT BOM starting with CJK character (raw[1] != 0!),
   * followed by ASCII and trailing NUL pair. */
  const uint8_t no_bom_cjk[] = {
      0x2d, 0x4e, /* U+4E2D '中' */
      ' ', 0x00, 'I', 0x00, 'E', 0x00, 'X', 0x00, ' ', 0x00,
      '1', 0x00, '2', 0x00, '3', 0x00, 0x00, 0x00
  };
  r = edr_amsi_decode_raw_to_utf8(no_bom_cjk, sizeof(no_bom_cjk), out, sizeof(out), &out_len);
  assert(edr_utf8_text_valid(out, out_len));
  assert(strcmp(out, "\xe4\xb8\xad IEX 123") == 0);

  /* 3. UTF-8 passthrough with invalid lone byte */
  const uint8_t raw_utf8[] = {'#', ' ', 'o', 'k', ' ', 0x80, '!', 0x00};
  r = edr_amsi_decode_raw_to_utf8(raw_utf8, sizeof(raw_utf8), out, sizeof(out), &out_len);
  assert(edr_utf8_text_valid(out, out_len));
  assert(strcmp(out, "# ok \xef\xbf\xbd!") == 0);
}

static void test_amsi_context_json_safety_and_tail(void) {
  edr_amsi_etw_context_reset();
  char big[2048];
  memcpy(big, "HEAD \"quote\" \\slash\\ ", 21u);
  memset(big + 21u, ' ', 1024u);
  const char *tail = "TAIL_AMSI_MARKER \"quoted\"";
  memcpy(big + 21u + 1024u, tail, strlen(tail) + 1u);

  assert(edr_amsi_etw_record(9001u, 555ULL, 32768u, "pwsh.exe",
                             "mem", "hash123", big) == 0);
  EdrAmsiEtwObservation obs;
  assert(edr_amsi_etw_lookup(9001u, 555ULL, &obs) == 0);
  assert(strchr(obs.snippet_preview, '"') == NULL);
  assert(strchr(obs.snippet_preview, '\\') == NULL);
  assert(strstr(obs.snippet_preview, "HEAD 'quote' 'slash' TAIL_AMSI_MARKER 'quoted'") != NULL);

  /* Also verify truncation preserves tail + JSON safety inside 512 bytes. */
  memset(big, 'X', 1500u);
  memcpy(big, "#AMSI_H ", 8u);
  memcpy(big + 1480u, " #AMSI_T\"Z", 11u);
  assert(edr_amsi_etw_record(9001u, 555ULL, 32768u, "pwsh.exe",
                             "mem", "hash123", big) == 0);
  assert(edr_amsi_etw_lookup(9001u, 555ULL, &obs) == 0);
  assert(strncmp(obs.snippet_preview, "#AMSI_H ", 8u) == 0);
  assert(strstr(obs.snippet_preview, EDR_SCRIPT_TRUNC_MARKER) != NULL);
  assert(strstr(obs.snippet_preview, "#AMSI_T'Z") != NULL);
  assert(strchr(obs.snippet_preview, '"') == NULL);

  char json[2048];
  assert(edr_amsi_etw_format_json(9001u, 555ULL, json, sizeof(json)) > 0u);
  edr_amsi_etw_context_reset();
}

int main(void) {
  test_whitespace_padding_collapse();
  test_head_tail_utf8_truncation();
  test_utf16le_and_amsi_decode();
  test_amsi_context_json_safety_and_tail();
  puts("script_preview ok");
  return 0;
}
