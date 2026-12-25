/*
 * blufi_proto.c - BluFi frame protocol for Zephyr.
 *
 * This is the part ESP-IDF keeps inside its own Bluetooth code
 * (btc_blufi_prf.c / blufi_protocol.c). Frame layout, numbers and the order of
 * checks follow ESP-IDF master, so the standard ESP BluFi phone app works.
 *
 * Every BluFi message on the air is one or more FRAMES:
 *
 *   byte 0      type        (subtype << 2) | frame type (0 = control, 1 = data)
 *   byte 1      fc          frame control bits (encrypted, checksum, ...)
 *   byte 2      seq         sequence number, +1 for every frame, per direction
 *   byte 3      data_len    number of data bytes (max 255)
 *   byte 4..    data
 *   last 2      CRC16       only if fc has BLUFI_FC_CHECK, low byte first
 *
 * Receive:  check length -> check seq -> decrypt -> check CRC -> send ACK if
 *           asked -> glue fragments together -> dispatch by type.
 * Send:     split into fragments -> add header -> CRC -> encrypt -> notify.
 */
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include "iota_blufi.h"

LOG_MODULE_REGISTER(IOTA_BLUFI_PROTO, LOG_LEVEL_INF);

/*
 * 1 = support key exchange, encryption and checksums (normal BluFi).
 * 0 = behave like an ESP firmware that never registered the crypto callbacks:
 *     key negotiation is ignored, nothing is decrypted or checked, and
 *     everything is sent in plain text. Pick whatever your current product does.
 */
#ifndef IOTA_BLUFI_SECURITY
#define IOTA_BLUFI_SECURITY 1
#endif

/* ------------------------------------------------------------------------ */
/* Type byte                                                                */
/* ------------------------------------------------------------------------ */
#define BLUFI_TYPE_CTRL                 0x0
#define BLUFI_TYPE_DATA                 0x1

#define BLUFI_GET_TYPE(t)               ((t) & 0x03)
#define BLUFI_GET_SUBTYPE(t)            (((t) & 0xFC) >> 2)
#define BLUFI_BUILD_TYPE(type, sub)     ((uint8_t)(((type) & 0x03) | ((sub) << 2)))

/* Control subtypes (commands) */
#define BLUFI_CTRL_SUB_ACK              0x00
#define BLUFI_CTRL_SUB_SET_SEC_MODE     0x01
#define BLUFI_CTRL_SUB_SET_WIFI_OPMODE  0x02
#define BLUFI_CTRL_SUB_CONN_TO_AP       0x03
#define BLUFI_CTRL_SUB_DISCONN_FROM_AP  0x04
#define BLUFI_CTRL_SUB_GET_WIFI_STATUS  0x05
#define BLUFI_CTRL_SUB_DEAUTH_STA       0x06
#define BLUFI_CTRL_SUB_GET_VERSION      0x07
#define BLUFI_CTRL_SUB_DISCONNECT_BLE   0x08
#define BLUFI_CTRL_SUB_GET_WIFI_LIST    0x09

/* Data subtypes (information) */
#define BLUFI_DATA_SUB_NEG              0x00
#define BLUFI_DATA_SUB_STA_BSSID        0x01
#define BLUFI_DATA_SUB_STA_SSID         0x02
#define BLUFI_DATA_SUB_STA_PASSWD       0x03
#define BLUFI_DATA_SUB_SOFTAP_SSID      0x04
#define BLUFI_DATA_SUB_SOFTAP_PASSWD    0x05
#define BLUFI_DATA_SUB_SOFTAP_MAX_CONN  0x06
#define BLUFI_DATA_SUB_SOFTAP_AUTH_MODE 0x07
#define BLUFI_DATA_SUB_SOFTAP_CHANNEL   0x08
#define BLUFI_DATA_SUB_USERNAME         0x09
#define BLUFI_DATA_SUB_CA               0x0A
#define BLUFI_DATA_SUB_CLIENT_CERT      0x0B
#define BLUFI_DATA_SUB_SERVER_CERT      0x0C
#define BLUFI_DATA_SUB_CLIENT_PRIV_KEY  0x0D
#define BLUFI_DATA_SUB_SERVER_PRIV_KEY  0x0E
#define BLUFI_DATA_SUB_WIFI_REP         0x0F   /* device -> phone */
#define BLUFI_DATA_SUB_REPLY_VERSION    0x10   /* device -> phone */
#define BLUFI_DATA_SUB_WIFI_LIST        0x11   /* device -> phone */
#define BLUFI_DATA_SUB_ERROR_INFO       0x12   /* device -> phone */
#define BLUFI_DATA_SUB_CUSTOM_DATA      0x13   /* both ways       */
#define BLUFI_DATA_SUB_STA_MAX_RETRY    0x14   /* TLV in Wi-Fi report */
#define BLUFI_DATA_SUB_STA_END_REASON   0x15   /* TLV in Wi-Fi report */
#define BLUFI_DATA_SUB_STA_RSSI         0x16   /* TLV in Wi-Fi report */

/* ------------------------------------------------------------------------ */
/* Frame control bits                                                       */
/* ------------------------------------------------------------------------ */
#define BLUFI_FC_ENC                    0x01   /* data is encrypted         */
#define BLUFI_FC_CHECK                  0x02   /* 2-byte CRC after the data */
#define BLUFI_FC_DIR_E2P                0x04   /* device -> phone           */
#define BLUFI_FC_REQ_ACK                0x08   /* sender wants an ACK       */
#define BLUFI_FC_FRAG                   0x10   /* more fragments follow     */

/* Security mode byte the phone sends with SET_SEC_MODE */
#define BLUFI_DATA_SEC_MODE_CHECK_MASK  0x01
#define BLUFI_DATA_SEC_MODE_ENC_MASK    0x02
#define BLUFI_CTRL_SEC_MODE_CHECK_MASK  0x10   /* control frames are never encrypted */

/* ------------------------------------------------------------------------ */
/* Sizes                                                                    */
/* ------------------------------------------------------------------------ */
#define BLUFI_HDR_LEN                   4
#define BLUFI_CRC_LEN                   2
#define BLUFI_FRAG_PREFIX_LEN           2
#define BLUFI_MAX_DATA_LEN              255
#define BLUFI_MAX_FRAME                 (BLUFI_HDR_LEN + BLUFI_MAX_DATA_LEN + BLUFI_CRC_LEN)

/* Per-fragment payload = min(MTU, 255) - (4 hdr + 2 prefix + 2 CRC + 3 ATT) */
#define BLUFI_MTU_RESERVED              11

/*
 * Biggest reassembled message we accept from the phone. ESP-IDF allows up to
 * 65535 with malloc; 2 KB is plenty for SSID, password and iota custom data.
 * Raise it if you need enterprise Wi-Fi certificates.
 */
#define BLUFI_MAX_MSG_LEN               2048

/* Biggest Wi-Fi scan list we send in one go (~30 networks). */
#define BLUFI_MAX_WIFI_LIST_LEN         1024

/* Version reported to the phone (same as ESP-IDF: 1.4) */
#define BLUFI_VERSION_MAJOR             0x01
#define BLUFI_VERSION_MINOR             0x04

/* bt_gatt_notify can fail for a moment when BT buffers are full: retry. */
#define BLUFI_TX_RETRIES                50
#define BLUFI_TX_RETRY_DELAY_MS         10

/* ------------------------------------------------------------------------ */
/* State                                                                    */
/* ------------------------------------------------------------------------ */

/*
 * One lock for all protocol state. Frames are received in the BluFi thread,
 * but the app may call blufi_send_*() from any thread. Zephyr mutexes are
 * recursive, so an event callback (which runs with the lock held) may call
 * blufi_send_*() again without deadlocking.
 */
K_MUTEX_DEFINE(blufi_proto_mutex);

static uint8_t recv_seq;        /* seq we expect next from the phone        */
static uint8_t send_seq;        /* seq we put on our next frame             */
static uint8_t sec_mode;        /* what the phone asked for (SET_SEC_MODE)  */

static uint8_t  rx_frame[BLUFI_MAX_FRAME];   /* working copy of one frame  */
static uint8_t  rx_msg[BLUFI_MAX_MSG_LEN];   /* fragments glued together    */
static uint16_t rx_total_len;                /* full message size           */
static uint16_t rx_offset;                   /* bytes collected so far      */

static uint8_t  tx_frame[BLUFI_MAX_FRAME];   /* one outgoing frame          */
static uint8_t  tx_list[BLUFI_MAX_WIFI_LIST_LEN];

void blufi_proto_lock(void)
{
	k_mutex_lock(&blufi_proto_mutex, K_FOREVER);
}

void blufi_proto_unlock(void)
{
	k_mutex_unlock(&blufi_proto_mutex);
}

/* Called on every connect and disconnect: start a fresh session. */
void blufi_proto_reset(void)
{
	blufi_proto_lock();
	recv_seq = 0;
	send_seq = 0;
	sec_mode = 0;
	rx_total_len = 0;
	rx_offset = 0;
	blufi_proto_unlock();
}

/*
 * Like ESP-IDF: errors are only REPORTED to the app (BLUFI_EVENT_REPORT_ERROR).
 * The app decides whether to tell the phone with blufi_send_error_info().
 */
void blufi_report_error(enum blufi_error_state state)
{
	uint8_t code = (uint8_t)state;

	LOG_WRN("BluFi error %d", state);
	blufi_deliver_event(BLUFI_EVENT_REPORT_ERROR, &code, 1);
}

/* ======================================================================== */
/* SEND                                                                     */
/* ======================================================================== */

/*
 * Build and send ONE frame. Caller holds the lock.
 *   frag   : true if more fragments of this message follow
 *   remain : bytes of the message still to send (goes in the frag prefix)
 */
static int blufi_send_frame(uint8_t type, bool frag, uint16_t remain,
			    const uint8_t *chunk, uint8_t chunk_len)
{
	uint8_t *data = &tx_frame[BLUFI_HDR_LEN];
	uint8_t data_len = 0;
	uint8_t fc = BLUFI_FC_DIR_E2P;
	uint8_t seq = send_seq;
	size_t frame_len;
	bool want_crc = false;
	bool want_enc = false;
	int err;

	/* 1. Data: [2-byte prefix if fragment] + chunk */
	if (frag) {
		data[0] = (uint8_t)(remain & 0xFF);     /* little-endian */
		data[1] = (uint8_t)(remain >> 8);
		data_len = BLUFI_FRAG_PREFIX_LEN;
		fc |= BLUFI_FC_FRAG;
	}

	if (chunk_len > 0) {
		memcpy(&data[data_len], chunk, chunk_len);
		data_len += chunk_len;
	}

	/* 2. Header (fc is filled in at the end) */
	tx_frame[0] = type;
	tx_frame[2] = seq;
	tx_frame[3] = data_len;

	/* 3. Which protection did the phone ask for? */
#if IOTA_BLUFI_SECURITY
	if (BLUFI_GET_TYPE(type) == BLUFI_TYPE_CTRL) {
		want_crc = (sec_mode & BLUFI_CTRL_SEC_MODE_CHECK_MASK) != 0;
	} else {
		uint8_t sub = BLUFI_GET_SUBTYPE(type);

		/* Key exchange and error frames are always sent unprotected. */
		if (sub != BLUFI_DATA_SUB_NEG && sub != BLUFI_DATA_SUB_ERROR_INFO) {
			want_crc = (sec_mode & BLUFI_DATA_SEC_MODE_CHECK_MASK) != 0;
			want_enc = (sec_mode & BLUFI_DATA_SEC_MODE_ENC_MASK) != 0;
		}
	}
#endif

	frame_len = BLUFI_HDR_LEN + data_len;

	/* 4. CRC over seq, data_len and the PLAIN data (before encrypting) */
	if (want_crc) {
		uint16_t crc = blufi_crc_checksum(seq, &tx_frame[2], data_len + 2);

		data[data_len]     = (uint8_t)(crc & 0xFF);   /* low byte first */
		data[data_len + 1] = (uint8_t)(crc >> 8);
		fc |= BLUFI_FC_CHECK;
		frame_len += BLUFI_CRC_LEN;
	}

	/* 5. Encrypt the data bytes only (not the header, not the CRC) */
	if (want_enc) {
		if (blufi_aes_encrypt(seq, data, data_len) != data_len) {
			blufi_report_error(BLUFI_ENCRYPT_ERROR);
			return -EIO;
		}
		fc |= BLUFI_FC_ENC;
	}

	tx_frame[1] = fc;

	/* 6. Notify. Retry briefly if Bluetooth buffers are full. */
	for (int tries = 0; ; tries++) {
		err = blufi_send_to_phone(tx_frame, (uint16_t)frame_len);
		if ((err != -ENOMEM && err != -ENOBUFS) || tries >= BLUFI_TX_RETRIES) {
			break;
		}
		k_msleep(BLUFI_TX_RETRY_DELAY_MS);
	}

	if (err) {
		LOG_WRN("Send failed (%d), type 0x%02x seq %u", err, type, seq);
		return err;
	}

	/* Only a frame that really went out uses up a sequence number. */
	send_seq = seq + 1;
	return 0;
}

/* Send one whole message, split into fragments if it doesn't fit. */
static int blufi_send_msg(uint8_t type, const uint8_t *data, uint16_t len)
{
	uint16_t frag_size;
	uint16_t remain = len;
	const uint8_t *p = data;
	int err;

	if (len > 0 && data == NULL) {
		return -EINVAL;
	}

	frag_size = MIN(blufi_get_mtu(), BLUFI_MAX_DATA_LEN) - BLUFI_MTU_RESERVED;

	blufi_proto_lock();

	do {
		bool frag = remain > frag_size;
		uint8_t chunk = frag ? (uint8_t)frag_size : (uint8_t)remain;

		err = blufi_send_frame(type, frag, remain, p, chunk);
		if (err) {
			break;
		}

		p += chunk;
		remain -= chunk;
	} while (remain > 0);

	blufi_proto_unlock();
	return err;
}

/* ---- Public send functions (replace esp_blufi_send_*) ---- */

int blufi_send_wifi_conn_report(uint8_t opmode, enum blufi_sta_conn_state sta_state,
				uint8_t softap_conn_num,
				const struct blufi_extra_info *info)
{
	uint8_t buf[64];   /* 3 fixed + at most 8 + 34 + 3 + 3 + 3 = 54 bytes */
	size_t n = 0;

	/* Fixed part */
	buf[n++] = opmode;
	buf[n++] = (uint8_t)sta_state;
	buf[n++] = softap_conn_num;

	/* Optional TLVs: [type][len][value...], same order as ESP-IDF */
	if (info != NULL) {
		if (info->sta_bssid_set) {
			buf[n++] = BLUFI_DATA_SUB_STA_BSSID;
			buf[n++] = 6;
			memcpy(&buf[n], info->sta_bssid, 6);
			n += 6;
		}

		if (info->sta_ssid != NULL) {
			size_t l = MIN(info->sta_ssid_len, 32);

			buf[n++] = BLUFI_DATA_SUB_STA_SSID;
			buf[n++] = (uint8_t)l;
			memcpy(&buf[n], info->sta_ssid, l);
			n += l;
		}

		if (info->sta_max_conn_retry_set) {
			buf[n++] = BLUFI_DATA_SUB_STA_MAX_RETRY;
			buf[n++] = 1;
			buf[n++] = info->sta_max_conn_retry;
		}

		if (info->sta_conn_end_reason_set) {
			buf[n++] = BLUFI_DATA_SUB_STA_END_REASON;
			buf[n++] = 1;
			buf[n++] = info->sta_conn_end_reason;
		}

		if (info->sta_conn_rssi_set) {
			buf[n++] = BLUFI_DATA_SUB_STA_RSSI;
			buf[n++] = 1;
			buf[n++] = (uint8_t)info->sta_conn_rssi;
		}
	}

	return blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_WIFI_REP),
			      buf, (uint16_t)n);
}

int blufi_send_wifi_list(const struct blufi_ap_record *list, uint16_t count)
{
	size_t n = 0;
	int err;

	if (count > 0 && list == NULL) {
		return -EINVAL;
	}

	blufi_proto_lock();   /* tx_list is shared */

	/* Each entry: [ssid_len + 1][rssi][ssid bytes, no NUL] */
	for (uint16_t i = 0; i < count; i++) {
		size_t l = strnlen(list[i].ssid, 32);

		if (n + 2 + l > sizeof(tx_list)) {
			LOG_WRN("Wi-Fi list truncated to %u of %u networks", i, count);
			break;
		}

		tx_list[n++] = (uint8_t)(l + 1);
		tx_list[n++] = (uint8_t)list[i].rssi;
		memcpy(&tx_list[n], list[i].ssid, l);
		n += l;
	}

	err = blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_WIFI_LIST),
			     tx_list, (uint16_t)n);

	blufi_proto_unlock();
	return err;
}

int blufi_send_custom_data(const uint8_t *data, uint16_t len)
{
	if (data == NULL || len == 0) {
		return -EINVAL;
	}

	return blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_CUSTOM_DATA),
			      data, len);
}

int blufi_send_error_info(enum blufi_error_state state)
{
	uint8_t code = (uint8_t)state;

	return blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_ERROR_INFO),
			      &code, 1);
}

/* ======================================================================== */
/* RECEIVE: dispatch a complete message                                     */
/* ======================================================================== */

static void blufi_handle_negotiation(uint8_t *data, uint16_t len)
{
#if IOTA_BLUFI_SECURITY
	uint8_t *out = NULL;
	int out_len = 0;
	bool need_free = false;

	/* The DH code in iota_blufi.c does the maths and tells us what to reply. */
	blufi_dh_negotiate_data_handler(data, len, &out, &out_len, &need_free);

	if (out != NULL && out_len > 0) {
		blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_NEG),
			       out, (uint16_t)out_len);
	}

	if (need_free && out != NULL) {
		free(out);
	}
#else
	ARG_UNUSED(data);
	ARG_UNUSED(len);
	LOG_WRN("Phone started key negotiation, but IOTA_BLUFI_SECURITY is 0: ignored");
#endif
}

static void blufi_handle_ctrl(uint8_t sub, uint8_t *data, uint16_t len)
{
	switch (sub) {
	case BLUFI_CTRL_SUB_ACK:
		/* Phone confirms one of our frames. Nothing to do. */
		break;

	case BLUFI_CTRL_SUB_SET_SEC_MODE:
		if (len < 1) {
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			return;
		}
		sec_mode = data[0];
		LOG_INF("Security mode set to 0x%02x", sec_mode);
		break;

	case BLUFI_CTRL_SUB_SET_WIFI_OPMODE:
		if (len < 1) {
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			return;
		}
		blufi_deliver_event(BLUFI_EVENT_SET_WIFI_OPMODE, data, 1);
		break;

	case BLUFI_CTRL_SUB_CONN_TO_AP:
		blufi_deliver_event(BLUFI_EVENT_REQ_CONNECT_TO_AP, NULL, 0);
		break;

	case BLUFI_CTRL_SUB_DISCONN_FROM_AP:
		blufi_deliver_event(BLUFI_EVENT_REQ_DISCONNECT_FROM_AP, NULL, 0);
		break;

	case BLUFI_CTRL_SUB_GET_WIFI_STATUS:
		/* App must answer with blufi_send_wifi_conn_report(). */
		blufi_deliver_event(BLUFI_EVENT_GET_WIFI_STATUS, NULL, 0);
		break;

	case BLUFI_CTRL_SUB_DEAUTH_STA:
		blufi_deliver_event(BLUFI_EVENT_DEAUTHENTICATE_STA, data, len);
		break;

	case BLUFI_CTRL_SUB_GET_VERSION: {
		/* Answered right here, like ESP-IDF does. */
		uint8_t ver[2] = { BLUFI_VERSION_MAJOR, BLUFI_VERSION_MINOR };

		blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_DATA, BLUFI_DATA_SUB_REPLY_VERSION),
			       ver, sizeof(ver));
		break;
	}

	case BLUFI_CTRL_SUB_DISCONNECT_BLE:
		/* App should call blufi_ble_disconnect(). */
		blufi_deliver_event(BLUFI_EVENT_RECV_SLAVE_DISCONNECT_BLE, NULL, 0);
		break;

	case BLUFI_CTRL_SUB_GET_WIFI_LIST:
		/* App must scan and answer with blufi_send_wifi_list(). */
		blufi_deliver_event(BLUFI_EVENT_GET_WIFI_LIST, NULL, 0);
		break;

	default:
		LOG_WRN("Unknown control subtype 0x%02x, ignored", sub);
		break;
	}
}

/* Data subtypes that just carry bytes to the app, and their events. */
static bool blufi_data_sub_to_event(uint8_t sub, enum blufi_event *event)
{
	switch (sub) {
	case BLUFI_DATA_SUB_STA_SSID:         *event = BLUFI_EVENT_RECV_STA_SSID;           break;
	case BLUFI_DATA_SUB_STA_PASSWD:       *event = BLUFI_EVENT_RECV_STA_PASSWD;         break;
	case BLUFI_DATA_SUB_SOFTAP_SSID:      *event = BLUFI_EVENT_RECV_SOFTAP_SSID;        break;
	case BLUFI_DATA_SUB_SOFTAP_PASSWD:    *event = BLUFI_EVENT_RECV_SOFTAP_PASSWD;      break;
	case BLUFI_DATA_SUB_SOFTAP_MAX_CONN:  *event = BLUFI_EVENT_RECV_SOFTAP_MAX_CONN_NUM; break;
	case BLUFI_DATA_SUB_SOFTAP_AUTH_MODE: *event = BLUFI_EVENT_RECV_SOFTAP_AUTH_MODE;   break;
	case BLUFI_DATA_SUB_SOFTAP_CHANNEL:   *event = BLUFI_EVENT_RECV_SOFTAP_CHANNEL;     break;
	case BLUFI_DATA_SUB_USERNAME:         *event = BLUFI_EVENT_RECV_USERNAME;           break;
	case BLUFI_DATA_SUB_CA:               *event = BLUFI_EVENT_RECV_CA_CERT;            break;
	case BLUFI_DATA_SUB_CLIENT_CERT:      *event = BLUFI_EVENT_RECV_CLIENT_CERT;        break;
	case BLUFI_DATA_SUB_SERVER_CERT:      *event = BLUFI_EVENT_RECV_SERVER_CERT;        break;
	case BLUFI_DATA_SUB_CLIENT_PRIV_KEY:  *event = BLUFI_EVENT_RECV_CLIENT_PRIV_KEY;    break;
	case BLUFI_DATA_SUB_SERVER_PRIV_KEY:  *event = BLUFI_EVENT_RECV_SERVER_PRIV_KEY;    break;
	case BLUFI_DATA_SUB_CUSTOM_DATA:      *event = BLUFI_EVENT_RECV_CUSTOM_DATA;        break;
	default:
		return false;
	}
	return true;
}

static void blufi_handle_data(uint8_t sub, uint8_t *data, uint16_t len)
{
	enum blufi_event event;

	switch (sub) {
	case BLUFI_DATA_SUB_NEG:
		blufi_handle_negotiation(data, len);
		return;

	case BLUFI_DATA_SUB_STA_BSSID:
		if (len != 6) {
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			return;
		}
		blufi_deliver_event(BLUFI_EVENT_RECV_STA_BSSID, data, 6);
		return;

	case BLUFI_DATA_SUB_SOFTAP_MAX_CONN:
	case BLUFI_DATA_SUB_SOFTAP_AUTH_MODE:
	case BLUFI_DATA_SUB_SOFTAP_CHANNEL:
		if (len < 1) {
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			return;
		}
		break;   /* then delivered below */

	case BLUFI_DATA_SUB_WIFI_REP:
	case BLUFI_DATA_SUB_REPLY_VERSION:
	case BLUFI_DATA_SUB_WIFI_LIST:
	case BLUFI_DATA_SUB_ERROR_INFO:
		LOG_WRN("Phone sent device-to-phone type 0x%02x, ignored", sub);
		return;

	default:
		break;
	}

	if (blufi_data_sub_to_event(sub, &event)) {
		blufi_deliver_event(event, data, len);
	} else {
		LOG_WRN("Unknown data subtype 0x%02x, ignored", sub);
	}
}

static void blufi_dispatch(uint8_t type, uint8_t *data, uint16_t len)
{
	uint8_t sub = BLUFI_GET_SUBTYPE(type);

	if (BLUFI_GET_TYPE(type) == BLUFI_TYPE_CTRL) {
		blufi_handle_ctrl(sub, data, len);
	} else if (BLUFI_GET_TYPE(type) == BLUFI_TYPE_DATA) {
		blufi_handle_data(sub, data, len);
	} else {
		LOG_WRN("Unknown frame type 0x%02x, ignored", type);
	}
}

/* ======================================================================== */
/* RECEIVE: one frame from the phone (called from the BluFi thread)         */
/* ======================================================================== */
void blufi_proto_handle_frame(const uint8_t *in, uint16_t in_len)
{
	uint8_t type, fc, seq, data_len;
	uint8_t *data;
	size_t expected_len;

	blufi_proto_lock();

	/* 1. Size sanity */
	if (in == NULL || in_len < BLUFI_HDR_LEN || in_len > sizeof(rx_frame)) {
		blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
		goto out;
	}

	/* Work on our own copy: decryption changes the bytes in place. */
	memcpy(rx_frame, in, in_len);

	type     = rx_frame[0];
	fc       = rx_frame[1];
	seq      = rx_frame[2];
	data_len = rx_frame[3];
	data     = &rx_frame[BLUFI_HDR_LEN];

	/* 2. Length must match the header exactly */
	expected_len = BLUFI_HDR_LEN + data_len + ((fc & BLUFI_FC_CHECK) ? BLUFI_CRC_LEN : 0);
	if (in_len != expected_len) {
		LOG_WRN("Frame length %u, header says %u", in_len, (unsigned int)expected_len);
		blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
		goto out;
	}

	/* 3. Sequence number must be the next one. If not, drop the frame. */
	if (seq != recv_seq) {
		LOG_WRN("Sequence error: got %u, expected %u", seq, recv_seq);
		blufi_report_error(BLUFI_SEQUENCE_ERROR);
		goto out;
	}

	/* Counted as received even if decrypt/CRC fails below (same as ESP-IDF). */
	recv_seq++;

#if IOTA_BLUFI_SECURITY
	/* 4. Decrypt (data bytes only, iv8 = seq) */
	if (fc & BLUFI_FC_ENC) {
		if (blufi_aes_decrypt(seq, data, data_len) != data_len) {
			blufi_report_error(BLUFI_DECRYPT_ERROR);
			goto out;
		}
	}

	/* 5. CRC over seq, data_len and the decrypted data */
	if (fc & BLUFI_FC_CHECK) {
		uint16_t calc = blufi_crc_checksum(seq, &rx_frame[2], data_len + 2);
		uint16_t got  = (uint16_t)(data[data_len] | (data[data_len + 1] << 8));

		if (calc != got) {
			LOG_WRN("Checksum error: got 0x%04x, calculated 0x%04x", got, calc);
			blufi_report_error(BLUFI_CHECKSUM_ERROR);
			goto out;
		}
	}
#endif

	/* 6. ACK if the phone asked for one. Data = the phone's seq. */
	if (fc & BLUFI_FC_REQ_ACK) {
		uint8_t ack = seq;

		blufi_send_msg(BLUFI_BUILD_TYPE(BLUFI_TYPE_CTRL, BLUFI_CTRL_SUB_ACK), &ack, 1);
	}

	/* 7a. A fragment: collect it and wait for the rest. */
	if (fc & BLUFI_FC_FRAG) {
		uint16_t chunk;

		if (data_len < BLUFI_FRAG_PREFIX_LEN) {
			rx_offset = 0;
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			goto out;
		}

		/* First fragment: its 2-byte prefix is the full message size. */
		if (rx_offset == 0) {
			rx_total_len = (uint16_t)(data[0] | (data[1] << 8));

			if (rx_total_len == 0 || rx_total_len > sizeof(rx_msg)) {
				LOG_WRN("Message of %u bytes not supported (max %u)",
					rx_total_len, (unsigned int)sizeof(rx_msg));
				rx_total_len = 0;
				blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
				goto out;
			}
		}

		chunk = data_len - BLUFI_FRAG_PREFIX_LEN;
		if (rx_offset + chunk > rx_total_len) {
			rx_offset = 0;
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			goto out;
		}

		memcpy(&rx_msg[rx_offset], &data[BLUFI_FRAG_PREFIX_LEN], chunk);
		rx_offset += chunk;
		goto out;
	}

	/* 7b. Last fragment of a longer message: finish and dispatch it. */
	if (rx_offset > 0) {
		uint16_t total;

		if (rx_offset + data_len != rx_total_len) {
			rx_offset = 0;
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			goto out;
		}

		memcpy(&rx_msg[rx_offset], data, data_len);
		total = rx_total_len;
		rx_offset = 0;
		rx_total_len = 0;

		/* The final frame's type byte decides what the message is. */
		blufi_dispatch(type, rx_msg, total);
		goto out;
	}

	/* 7c. A normal, single-frame message. */
	blufi_dispatch(type, data, data_len);

out:
	blufi_proto_unlock();
}