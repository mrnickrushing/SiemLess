#include "frame.h"

#include <string.h>

size_t frame_station(uint8_t out[FRAME_MAX], uint8_t round, const station_t *s) {
  size_t n = s->name_len > 32 ? 32 : s->name_len;
  out[0] = 1;
  out[1] = round;
  memcpy(out + 2, s->bssid, 6);
  out[8] = (uint8_t)s->signal;
  out[9] = s->channel;
  out[10] = s->security;
  out[11] = (uint8_t)n;
  if (n) memcpy(out + 12, s->name, n);
  return 12 + n;
}

size_t frame_end(uint8_t out[FRAME_MAX], uint8_t round, uint8_t count) {
  out[0] = 2, out[1] = round, out[2] = count;
  return 3;
}

size_t frame_failed(uint8_t out[FRAME_MAX], uint8_t round, uint8_t reason) {
  out[0] = 3, out[1] = round, out[2] = reason;
  return 3;
}
