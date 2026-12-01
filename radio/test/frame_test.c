// cc -fsanitize=address,undefined -I../main frame_test.c ../main/frame.c -o t && ./t
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "frame.h"

int main(void) {
  uint8_t b[FRAME_MAX];
  station_t s = {.bssid = {1, 2, 3, 4, 5, 6}, .signal = -48, .channel = 36, .security = SEC_WPA3, .name = (const uint8_t *)"Home", .name_len = 4};
  assert(frame_station(b, 7, &s) == 16 && !memcmp(b, (uint8_t[]){1, 7, 1, 2, 3, 4, 5, 6, 208, 36, 6, 4, 'H', 'o', 'm', 'e'}, 16));
  uint8_t big[255];
  memset(big, 'x', sizeof big);
  for (s.name = big, s.name_len = 0; s.name_len <= 255; s.name_len++) {
    size_t n = frame_station(b, 0, &s);
    assert(n <= FRAME_MAX && b[11] == n - 12 && b[11] == (s.name_len > 32 ? 32 : s.name_len));
  }
  s.name = NULL, s.name_len = 0;
  assert(frame_station(b, 0, &s) == 12);
  assert(frame_end(b, 9, 120) == 3 && b[0] == 2 && b[1] == 9 && b[2] == 120);
  assert(frame_failed(b, 9, 4) == 3 && b[0] == 3);
  puts("frame ok");
  return 0;
}
