// The pocket radio: lists the Wi-Fi routers in reach and tells the phone that is paired with it, over Bluetooth.
// It only listens. Nothing is sent on Wi-Fi (passive scans), nothing is joined, and only beacons are read.
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "frame.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#define PAIR_US (120LL * 1000000)  // new phones can pair only in the first two minutes after power-on
#define MAX_STATIONS 120

void ble_store_config_init(void);

// 5e1eb0d1-5149-4e55-8f10-9d0c51e37a0X
#define UUID(x) BLE_UUID128_INIT(x, 0x7a, 0xe3, 0x51, 0x0c, 0x9d, 0x10, 0x8f, 0x55, 0x4e, 0x49, 0x51, 0xd1, 0xb0, 0x1e, 0x5e)
static const ble_uuid128_t service_id = UUID(0x01), ask_id = UUID(0x02), tell_id = UUID(0x03);

static const char *TAG = "radio";
static volatile uint16_t conn = BLE_HS_CONN_HANDLE_NONE;
static uint16_t tell_handle;
static uint8_t own_addr;
static TaskHandle_t scanner;
static volatile bool scanning, listening;

static int on_gap(struct ble_gap_event *e, void *arg);

static bool trusted(uint16_t c) {
  struct ble_gap_conn_desc d;
  return ble_gap_conn_find(c, &d) == 0 && d.sec_state.encrypted && d.sec_state.bonded;
}

static int on_ask(uint16_t c, uint16_t attr, struct ble_gatt_access_ctxt *x, void *arg) {
  uint8_t b[2];
  uint16_t n = 0;
  if (x->op != BLE_GATT_ACCESS_OP_WRITE_CHR) return BLE_ATT_ERR_UNLIKELY;
  if (!trusted(c)) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
  if (ble_hs_mbuf_to_flat(x->om, b, sizeof b, &n) != 0 || n != 2 || b[0] != 1) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
  if (scanning) return BLE_ATT_ERR_INSUFFICIENT_RES;
  scanning = true;
  xTaskNotify(scanner, b[1], eSetValueWithOverwrite);
  return 0;
}

static int on_tell(uint16_t c, uint16_t attr, struct ble_gatt_access_ctxt *x, void *arg) { return BLE_ATT_ERR_READ_NOT_PERMITTED; }

static const struct ble_gatt_svc_def services[] = {
    {.type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &service_id.u,
     .characteristics = (struct ble_gatt_chr_def[]){
         {.uuid = &ask_id.u, .access_cb = on_ask, .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
         {.uuid = &tell_id.u, .access_cb = on_tell, .val_handle = &tell_handle, .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC},
         {0}}},
    {0}};

static void advertise(void) {
  struct ble_hs_adv_fields f = {0}, r = {0};
  const char *name = ble_svc_gap_device_name();
  f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
  f.uuids128 = &service_id, f.num_uuids128 = 1, f.uuids128_is_complete = 1;
  r.name = (const uint8_t *)name, r.name_len = strlen(name), r.name_is_complete = 1;
  struct ble_gap_adv_params p = {.conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN};
  if (ble_gap_adv_set_fields(&f) || ble_gap_adv_rsp_set_fields(&r) || ble_gap_adv_start(own_addr, NULL, BLE_HS_FOREVER, &p, on_gap, NULL)) ESP_LOGE(TAG, "cannot advertise");
}

static int on_gap(struct ble_gap_event *e, void *arg) {
  struct ble_gap_conn_desc d;
  switch (e->type) {
    case BLE_GAP_EVENT_CONNECT:
      if (e->connect.status != 0) { advertise(); break; }
      conn = e->connect.conn_handle, listening = false;
      ble_gap_security_initiate(conn);
      break;
    case BLE_GAP_EVENT_DISCONNECT:
      conn = BLE_HS_CONN_HANDLE_NONE, listening = false;
      advertise();
      break;
    case BLE_GAP_EVENT_ENC_CHANGE:
      if (e->enc_change.status != 0 || !trusted(e->enc_change.conn_handle)) ble_gap_terminate(e->enc_change.conn_handle, BLE_ERR_AUTH_FAIL);
      break;
    case BLE_GAP_EVENT_SUBSCRIBE:
      if (e->subscribe.attr_handle == tell_handle) listening = e->subscribe.cur_notify;
      break;
    case BLE_GAP_EVENT_REPEAT_PAIRING:  // the phone forgot the radio
      if (esp_timer_get_time() > PAIR_US || ble_gap_conn_find(e->repeat_pairing.conn_handle, &d) != 0) return BLE_GAP_REPEAT_PAIRING_IGNORE;
      ble_store_util_delete_peer(&d.peer_id_addr);
      return BLE_GAP_REPEAT_PAIRING_RETRY;
    default: break;
  }
  return 0;
}

// A phone that is not bonded yet may pair only for a while after power-on, so a stranger cannot later.
static void close_pairing(void *arg) { ble_hs_cfg.sm_bonding = 0, ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT; ESP_LOGI(TAG, "pairing closed"); }

static void tell(const uint8_t *b, size_t n) {
  for (int tries = 0; tries < 100 && listening && conn != BLE_HS_CONN_HANDLE_NONE; tries++) {
    struct os_mbuf *m = ble_hs_mbuf_from_flat(b, n);
    if (m && ble_gatts_notify_custom(conn, tell_handle, m) == 0) return;  // it takes the buffer, also if it fails
    vTaskDelay(pdMS_TO_TICKS(20));
  }
}

static uint8_t security(wifi_auth_mode_t m) {
  switch (m) {
    case WIFI_AUTH_OPEN: return SEC_OPEN;
    case WIFI_AUTH_WEP: return SEC_WEP;
    case WIFI_AUTH_WPA_PSK: return SEC_WPA;
    case WIFI_AUTH_WPA2_PSK: return SEC_WPA2;
    case WIFI_AUTH_WPA_WPA2_PSK: return SEC_WPA_WPA2;
    case WIFI_AUTH_WPA3_PSK: return SEC_WPA3;
    case WIFI_AUTH_WPA2_WPA3_PSK: return SEC_WPA2_WPA3;
    case WIFI_AUTH_OWE: return SEC_OWE;
    case WIFI_AUTH_ENTERPRISE: case WIFI_AUTH_WPA3_ENTERPRISE: case WIFI_AUTH_WPA2_WPA3_ENTERPRISE: case WIFI_AUTH_WPA3_ENT_192: return SEC_ENTERPRISE;
    default: return SEC_OTHER;
  }
}

static void scan(uint8_t round) {
  uint8_t b[FRAME_MAX];
  wifi_scan_config_t c = {.show_hidden = true, .scan_type = WIFI_SCAN_TYPE_PASSIVE, .scan_time.passive = 120};
  esp_err_t err = esp_wifi_scan_start(&c, true);
  uint16_t n = 0;
  if (err == ESP_OK) err = esp_wifi_scan_get_ap_num(&n);
  if (err != ESP_OK) { tell(b, frame_failed(b, round, (uint8_t)err)); return; }
  uint8_t count = 0;
  for (wifi_ap_record_t r; n > 0 && esp_wifi_scan_get_ap_record(&r) == ESP_OK; n--) {
    if (count >= MAX_STATIONS) continue;
    station_t s = {.signal = r.rssi, .channel = r.primary, .security = security(r.authmode), .name = r.ssid, .name_len = strnlen((const char *)r.ssid, 32)};
    memcpy(s.bssid, r.bssid, 6);
    tell(b, frame_station(b, round, &s));
    count++;
  }
  esp_wifi_clear_ap_list();
  tell(b, frame_end(b, round, count));
}

static void scan_task(void *arg) {
  for (uint32_t round;;) {
    xTaskNotifyWait(0, UINT32_MAX, &round, portMAX_DELAY);
    scan((uint8_t)round);
    scanning = false;
  }
}

static void on_sync(void) {
  if (ble_hs_util_ensure_addr(0) != 0 || ble_hs_id_infer_auto(0, &own_addr) != 0) { ESP_LOGE(TAG, "no address"); return; }
  advertise();
}

static void host(void *arg) { nimble_port_run(); nimble_port_freertos_deinit(); }

void app_main(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) { ESP_ERROR_CHECK(nvs_flash_erase()); err = nvs_flash_init(); }
  ESP_ERROR_CHECK(err);
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  wifi_init_config_t w = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&w));
  ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_start());
  xTaskCreate(scan_task, "scan", 4096, NULL, 5, &scanner);

  ESP_ERROR_CHECK(nimble_port_init());
  ble_hs_cfg.sync_cb = on_sync;
  ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
  ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT;
  ble_hs_cfg.sm_bonding = 1, ble_hs_cfg.sm_sc = 1, ble_hs_cfg.sm_mitm = 0;
  ble_hs_cfg.sm_our_key_dist = ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
  ble_svc_gap_init();
  ble_svc_gatt_init();
  ESP_ERROR_CHECK(ble_gatts_count_cfg(services));
  ESP_ERROR_CHECK(ble_gatts_add_svcs(services));
  ESP_ERROR_CHECK(ble_svc_gap_device_name_set("SiemLess radio"));
  ble_store_config_init();
  const esp_timer_create_args_t t = {.callback = close_pairing, .name = "pair"};
  esp_timer_handle_t h;
  ESP_ERROR_CHECK(esp_timer_create(&t, &h));
  ESP_ERROR_CHECK(esp_timer_start_once(h, PAIR_US));
  nimble_port_freertos_init(host);
}
