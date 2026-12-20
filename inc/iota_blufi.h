#ifndef IOTA_BLUFI_H_
#define IOTA_BLUFI_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "iota_error.h"   /* iota_err_blufi_category */

typedef void (*blufi_error_cb_t)(iota_err_blufi_category error, int32_t error_code);


enum blufi_error_state {
	BLUFI_SEQUENCE_ERROR = 0,
	BLUFI_CHECKSUM_ERROR,
	BLUFI_DECRYPT_ERROR,
	BLUFI_ENCRYPT_ERROR,
	BLUFI_INIT_SECURITY_ERROR,
	BLUFI_DH_MALLOC_ERROR,
	BLUFI_DH_PARAM_ERROR,
	BLUFI_READ_PARAM_ERROR,
	BLUFI_MAKE_PUBLIC_ERROR,
	BLUFI_DATA_FORMAT_ERROR,
	BLUFI_CALC_MD5_ERROR,
	BLUFI_WIFI_SCAN_FAIL,
	BLUFI_MSG_STATE_ERROR,
};


enum blufi_event {
	BLUFI_EVENT_CONNECTED,
	BLUFI_EVENT_DISCONNECTED,
	BLUFI_EVENT_RECV_STA_SSID,
	BLUFI_EVENT_RECV_STA_PASSWD,
	BLUFI_EVENT_REQ_CONNECT_TO_AP,
	BLUFI_EVENT_RECV_CUSTOM_DATA,
};

typedef void (*blufi_event_cb_t)(enum blufi_event event, const uint8_t *data, size_t len);


int  init_blufi(const char *name, blufi_event_cb_t event_cb);
int  blufi_security_init(void);
void blufi_security_deinit(void);
void register_blufi_error_cb(blufi_error_cb_t error_cb);


int      blufi_aes_encrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len);
int      blufi_aes_decrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len);
uint16_t blufi_crc_checksum(uint8_t iv8, uint8_t *data, int len);
void     blufi_dh_negotiate_data_handler(uint8_t *data, int len, uint8_t **output_data,
					 int *output_len, bool *need_free);

int blufi_send_to_phone(const uint8_t *data, uint16_t len);

#endif