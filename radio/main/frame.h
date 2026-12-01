#pragma once
#include <stddef.h>
#include <stdint.h>

// What the radio says, one message per notification:
//   1, round, BSSID (6), signal (signed dBm), channel, security, name length, name   a Wi-Fi router
//   2, round, how many                                                                  the end of a scan
//   3, round, reason                                                                    the scan failed
#define FRAME_MAX 44

enum { SEC_OPEN, SEC_WEP, SEC_WPA, SEC_WPA2, SEC_WPA_WPA2, SEC_ENTERPRISE, SEC_WPA3, SEC_WPA2_WPA3, SEC_OWE, SEC_OTHER };

typedef struct {
  uint8_t bssid[6];
  int8_t signal;
  uint8_t channel, security;
  const uint8_t *name;
  size_t name_len;
} station_t;

// Returns the length. A name longer than Wi-Fi allows is cut.
size_t frame_station(uint8_t out[FRAME_MAX], uint8_t round, const station_t *s);
size_t frame_end(uint8_t out[FRAME_MAX], uint8_t round, uint8_t count);
size_t frame_failed(uint8_t out[FRAME_MAX], uint8_t round, uint8_t reason);
