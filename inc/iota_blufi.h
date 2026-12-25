#ifndef IOTA_BLUFI_H_
#define IOTA_BLUFI_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "iota_error.h"   /* iota_err_blufi_category */

typedef void (*blufi_error_cb_t)(iota_err_blufi_category error, int32_t error_code);


enum blufi_error_state {
	BLUFI_SEQUENCE_ERROR      = 0,
	BLUFI_CHECKSUM_ERROR      = 1,
	BLUFI_DECRYPT_ERROR       = 2,
	BLUFI_ENCRYPT_ERROR       = 3,
	BLUFI_INIT_SECURITY_ERROR = 4,
	BLUFI_DH_MALLOC_ERROR     = 5,
	BLUFI_DH_PARAM_ERROR      = 6,
	BLUFI_READ_PARAM_ERROR    = 7,
	BLUFI_MAKE_PUBLIC_ERROR   = 8,
	BLUFI_DATA_FORMAT_ERROR   = 9,
	BLUFI_CALC_MD5_ERROR      = 10,
	BLUFI_WIFI_SCAN_FAIL      = 11,
	BLUFI_MSG_STATE_ERROR     = 12,
	BLUFI_CALC_SHA_256_ERROR  = 13,
};


enum blufi_event {
	BLUFI_EVENT_BLE_CONNECT,
	BLUFI_EVENT_BLE_DISCONNECT,
	BLUFI_EVENT_SET_WIFI_OPMODE,
	BLUFI_EVENT_REQ_CONNECT_TO_AP,
	BLUFI_EVENT_REQ_DISCONNECT_FROM_AP,
	BLUFI_EVENT_GET_WIFI_STATUS,
	BLUFI_EVENT_DEAUTHENTICATE_STA,
	BLUFI_EVENT_RECV_STA_BSSID,
	BLUFI_EVENT_RECV_STA_SSID,
	BLUFI_EVENT_RECV_STA_PASSWD,
	BLUFI_EVENT_RECV_SOFTAP_SSID,
	BLUFI_EVENT_RECV_SOFTAP_PASSWD,
	BLUFI_EVENT_RECV_SOFTAP_MAX_CONN_NUM,
	BLUFI_EVENT_RECV_SOFTAP_AUTH_MODE,
	BLUFI_EVENT_RECV_SOFTAP_CHANNEL,
	BLUFI_EVENT_RECV_USERNAME,
	BLUFI_EVENT_RECV_CA_CERT,
	BLUFI_EVENT_RECV_CLIENT_CERT,
	BLUFI_EVENT_RECV_SERVER_CERT,
	BLUFI_EVENT_RECV_CLIENT_PRIV_KEY,
	BLUFI_EVENT_RECV_SERVER_PRIV_KEY,
	BLUFI_EVENT_RECV_SLAVE_DISCONNECT_BLE,
	BLUFI_EVENT_GET_WIFI_LIST,
	BLUFI_EVENT_REPORT_ERROR,
	BLUFI_EVENT_RECV_CUSTOM_DATA,
};

typedef void (*blufi_event_cb_t)(enum blufi_event event, const uint8_t *data, size_t len);

#define BLUFI_OPMODE_NULL       0
#define BLUFI_OPMODE_STA        1
#define BLUFI_OPMODE_SOFTAP     2
#define BLUFI_OPMODE_SOFTAP_STA 3

enum blufi_sta_conn_state {
	BLUFI_STA_CONN_SUCCESS = 0x00,   /* connected and got an IP */
	BLUFI_STA_CONN_FAIL    = 0x01,   /* disconnected / failed   */
	BLUFI_STA_CONNECTING   = 0x02,
	BLUFI_STA_NO_IP        = 0x03,   /* connected, no IP yet    */
};

struct blufi_extra_info {
	bool        sta_bssid_set;
	uint8_t     sta_bssid[6];
	const char *sta_ssid;            /* NULL = don't send         */
	size_t      sta_ssid_len;        /* max 32                    */
	bool        sta_max_conn_retry_set;
	uint8_t     sta_max_conn_retry;
	bool        sta_conn_end_reason_set;
	uint8_t     sta_conn_end_reason;
	bool        sta_conn_rssi_set;
	int8_t      sta_conn_rssi;
};

/* One entry of a Wi-Fi scan list for blufi_send_wifi_list(). */
struct blufi_ap_record {
	char   ssid[33];                 /* NUL-terminated, max 32 chars */
	int8_t rssi;
};


int  init_blufi(const char *name, blufi_event_cb_t event_cb);
int  blufi_security_init(void);
void blufi_security_deinit(void);
void register_blufi_error_cb(blufi_error_cb_t error_cb);

int blufi_send_wifi_conn_report(uint8_t opmode, enum blufi_sta_conn_state sta_state, uint8_t softap_conn_num, const struct blufi_extra_info *info);
int blufi_send_wifi_list(const struct blufi_ap_record *list, uint16_t count);
int blufi_send_custom_data(const uint8_t *data, uint16_t len);
int blufi_send_error_info(enum blufi_error_state state);
int blufi_ble_disconnect(void);

int      blufi_aes_encrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len);
int      blufi_aes_decrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len);
uint16_t blufi_crc_checksum(uint8_t iv8, uint8_t *data, int len);
void     blufi_dh_negotiate_data_handler(uint8_t *data, int len, uint8_t **output_data,
					 int *output_len, bool *need_free);

int blufi_send_to_phone(const uint8_t *data, uint16_t len);
uint16_t blufi_get_mtu(void);
void blufi_deliver_event(enum blufi_event event, const uint8_t *data, size_t len);

void blufi_proto_reset(void);
void blufi_proto_handle_frame(const uint8_t *data, uint16_t len);
void blufi_report_error(enum blufi_error_state state);
void blufi_proto_lock(void);
void blufi_proto_unlock(void);

#endif