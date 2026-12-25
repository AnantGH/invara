#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/crc.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/hci.h>

#include <mbedtls/dhm.h>
#include <mbedtls/aes.h>
#include <mbedtls/md5.h>

#include "iota_error.h"
#include "iota_blufi.h"


#define SEC_TYPE_DH_PARAM_LEN       0x00
#define SEC_TYPE_DH_PARAM_DATA      0x01
#define SEC_TYPE_DH_P               0x02
#define SEC_TYPE_DH_G               0x03
#define SEC_TYPE_DH_PUBLIC          0x04

#define DH_SELF_PUB_KEY_LEN         128
#define DH_SELF_PUB_KEY_BIT_LEN     (DH_SELF_PUB_KEY_LEN * 8)
#define SHARE_KEY_LEN               128
#define SHARE_KEY_BIT_LEN           (SHARE_KEY_LEN * 8)
#define PSK_LEN                     16

#define BLUFI_SVC_UUID_VAL          0xFFFF   /* BluFi service              */
#define BLUFI_P2E_UUID_VAL          0xFF01   /* Phone -> ESP (write)       */
#define BLUFI_E2P_UUID_VAL          0xFF02   /* ESP -> Phone (notify)      */

/*
 * Biggest single write the phone can send = ATT MTU - 3.
 * Matches CONFIG_BT_L2CAP_TX_MTU=247 / CONFIG_BT_BUF_ACL_RX_SIZE=251 in prj.conf.
 */
#define BLUFI_MAX_FRAME_LEN         244
#define BLUFI_RX_QUEUE_DEPTH        6

#define BLUFI_THREAD_STACK_SIZE     6144     /* DH math is stack-hungry    */
#define BLUFI_THREAD_PRIORITY       K_PRIO_PREEMPT(8)

struct blufi_security {
    uint8_t  self_public_key[DH_SELF_PUB_KEY_LEN];
    uint8_t  share_key[SHARE_KEY_LEN];
    size_t   share_len;
    uint8_t  psk[PSK_LEN];
    uint8_t  *dh_param;
    int      dh_param_len;
    uint8_t  iv[16];
    mbedtls_dhm_context dhm;
    mbedtls_aes_context aes;
};

static struct blufi_security *blufi_sec;

static blufi_error_cb_t blufi_error_cb;
static blufi_event_cb_t blufi_event_cb;

static struct bt_conn *blufi_conn;
static bool blufi_notify_enabled;

/* ------------------------------------------------------------------------ */
/* One thread owns all BluFi state.                                         */
/* The BT stack only copies incoming data into this queue; the heavy work   */
/* (DH, AES, calling iota callbacks) happens in blufi_thread_fn.            */
/* ------------------------------------------------------------------------ */
enum blufi_item_kind {
    BLUFI_ITEM_FRAME,
    BLUFI_ITEM_CONNECTED,
    BLUFI_ITEM_DISCONNECTED,
};

struct blufi_rx_item {
    uint8_t  kind;
    uint16_t len;
    uint8_t  data[BLUFI_MAX_FRAME_LEN];
};

K_MSGQ_DEFINE(blufi_rx_msgq, sizeof(struct blufi_rx_item), BLUFI_RX_QUEUE_DEPTH, 4);

static void dispatch_blufi_error(iota_err_blufi_category error,
                         int32_t error_code)
{
    if (blufi_error_cb == NULL) {
        return;
    }

    blufi_error_cb(error, error_code);
}

void register_blufi_error_cb(blufi_error_cb_t error_cb)
{
	blufi_error_cb = error_cb;
}

int blufi_aes_encrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len)
{
	int ret;
	size_t iv_offset = 0;
	uint8_t iv0[16];

	if (blufi_sec == NULL) {
		return -1;
	}

	memcpy(iv0, blufi_sec->iv, sizeof(blufi_sec->iv));
	iv0[0] = iv8;   /* set iv8 as the iv0[0] */

	ret = mbedtls_aes_crypt_cfb128(&blufi_sec->aes, MBEDTLS_AES_ENCRYPT, crypt_len,
				       &iv_offset, iv0, crypt_data, crypt_data);
	if (ret) {
		return -1;
	}

	return crypt_len;
}

int blufi_aes_decrypt(uint8_t iv8, uint8_t *crypt_data, int crypt_len)
{
	int ret;
	size_t iv_offset = 0;
	uint8_t iv0[16];

	if (blufi_sec == NULL) {
		return -1;
	}

	memcpy(iv0, blufi_sec->iv, sizeof(blufi_sec->iv));
	iv0[0] = iv8;   /* set iv8 as the iv0[0] */

	ret = mbedtls_aes_crypt_cfb128(&blufi_sec->aes, MBEDTLS_AES_DECRYPT, crypt_len,
				       &iv_offset, iv0, crypt_data, crypt_data);
	if (ret) {
		return -1;
	}

	return crypt_len;
}

uint16_t blufi_crc_checksum(uint8_t iv8, uint8_t *data, int len)
{
	ARG_UNUSED(iv8);
	return (uint16_t)~crc16_itu_t(0xFFFF, data, (size_t)len);
}

void blufi_dh_negotiate_data_handler(uint8_t *data, int len, uint8_t **output_data,
				     int *output_len, bool *need_free)
{
	int ret;

	if (blufi_sec == NULL) {
		LOG_ERR("BLUFI Security is not initialized");
		blufi_report_error(BLUFI_INIT_SECURITY_ERROR);
		return;
	}

	/* NEW: the original read data[0] without checking len. */
	if (data == NULL || len < 1) {
		blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
		return;
	}

	uint8_t type = data[0];

	switch (type) {
	case SEC_TYPE_DH_PARAM_LEN:
		/* NEW: original read data[1] and data[2] without checking len. */
		if (len < 3) {
			blufi_report_error(BLUFI_DATA_FORMAT_ERROR);
			return;
		}

		blufi_sec->dh_param_len = ((data[1] << 8) | data[2]);

		if (blufi_sec->dh_param) {
			free(blufi_sec->dh_param);
			blufi_sec->dh_param = NULL;
		}

		if (blufi_sec->dh_param_len == 0) {
			blufi_report_error(BLUFI_DH_PARAM_ERROR);
			return;
		}

		blufi_sec->dh_param = malloc(blufi_sec->dh_param_len);
		if (blufi_sec->dh_param == NULL) {
			LOG_ERR("%s, malloc failed", __func__);
			blufi_report_error(BLUFI_DH_MALLOC_ERROR);
			return;
		}
		break;

	case SEC_TYPE_DH_PARAM_DATA: {
		if (blufi_sec->dh_param == NULL) {
			LOG_ERR("%s, blufi_sec->dh_param == NULL", __func__);
			blufi_report_error(BLUFI_DH_PARAM_ERROR);
			return;
		}

		/*
		 * NEW: the original copied dh_param_len bytes no matter how many
		 * the phone actually sent -> reading past the end of `data`.
		 */
		if (len - 1 < blufi_sec->dh_param_len) {
			LOG_ERR("DH param data too short (%d < %d)", len - 1,
				blufi_sec->dh_param_len);
			free(blufi_sec->dh_param);
			blufi_sec->dh_param = NULL;
			blufi_report_error(BLUFI_DH_PARAM_ERROR);
			return;
		}

		memcpy(blufi_sec->dh_param, &data[1], blufi_sec->dh_param_len);

		uint8_t *param = blufi_sec->dh_param;
		const uint8_t *param_end = blufi_sec->dh_param + blufi_sec->dh_param_len;

		ret = mbedtls_dhm_read_params(&blufi_sec->dhm, &param, param_end);

		free(blufi_sec->dh_param);
		blufi_sec->dh_param = NULL;

		if (ret) {
			LOG_ERR("%s read param failed %d", __func__, ret);
			blufi_report_error(BLUFI_READ_PARAM_ERROR);
			return;
		}

		size_t dhm_len = mbedtls_dhm_get_len(&blufi_sec->dhm);

		/*
		 * NEW: self_public_key and share_key are 128 bytes. A phone that
		 * sends a bigger prime (e.g. 2048-bit = 256 bytes) would make
		 * mbedTLS write past the end of them.
		 */
		if (dhm_len == 0 || dhm_len > DH_SELF_PUB_KEY_LEN) {
			LOG_ERR("Unsupported DH size %u bytes", (unsigned int)dhm_len);
			blufi_report_error(BLUFI_DH_PARAM_ERROR);
			return;
		}

		ret = mbedtls_dhm_make_public(&blufi_sec->dhm, (int)dhm_len,
					      blufi_sec->self_public_key, dhm_len,
					      myrand, NULL);
		if (ret) {
			LOG_ERR("%s make public failed %d", __func__, ret);
			blufi_report_error(BLUFI_MAKE_PUBLIC_ERROR);
			return;
		}

		/*
		 * CHANGED: buffer size is now in bytes (SHARE_KEY_LEN). The
		 * original passed SHARE_KEY_BIT_LEN (1024), claiming the buffer
		 * was 8x bigger than it is. Also passes myrand instead of NULL:
		 * newer mbedTLS versions refuse NULL here, and the return value
		 * is now checked.
		 */
		ret = mbedtls_dhm_calc_secret(&blufi_sec->dhm,
					      blufi_sec->share_key, SHARE_KEY_LEN,
					      &blufi_sec->share_len,
					      myrand, NULL);
		if (ret) {
			LOG_ERR("%s calc secret failed %d", __func__, ret);
			blufi_report_error(BLUFI_DH_PARAM_ERROR);
			return;
		}

		ret = mbedtls_md5(blufi_sec->share_key, blufi_sec->share_len, blufi_sec->psk);
		if (ret) {
			blufi_report_error(BLUFI_CALC_MD5_ERROR);
			return;
		}

		ret = mbedtls_aes_setkey_enc(&blufi_sec->aes, blufi_sec->psk, 128);
		if (ret) {
			blufi_report_error(BLUFI_ENCRYPT_ERROR);
			return;
		}

		/* Our public key goes back to the phone. Not heap, so no free. */
		*output_data = &blufi_sec->self_public_key[0];
		*output_len = (int)dhm_len;
		*need_free = false;
		break;
	}

	case SEC_TYPE_DH_P:
	case SEC_TYPE_DH_G:
	case SEC_TYPE_DH_PUBLIC:
		break;

	default:
		LOG_WRN("Unknown DH negotiate type 0x%02x", type);
		break;
	}
}
int blufi_security_init(void)
{
	blufi_proto_unlock();

	if (blufi_sec != NULL) {
		blufi_proto_unlock();
		return 0;
	}

	blufi_sec = malloc(sizeof(struct blufi_security));
	if (blufi_sec == NULL) {
		return -ENOMEM;
	}

	memset(blufi_sec, 0x0, sizeof(struct blufi_security));

	mbedtls_dhm_init(&blufi_sec->dhm);
	mbedtls_aes_init(&blufi_sec->aes);

	memset(blufi_sec->iv, 0x0, sizeof(blufi_sec->iv));

	blufi_proto_unlock();
	return 0;
}

void blufi_security_deinit(void)
{
	if (blufi_sec == NULL) {
		return;
	}

	if (blufi_sec->dh_param) {
		free(blufi_sec->dh_param);
		blufi_sec->dh_param = NULL;
	}

	mbedtls_dhm_free(&blufi_sec->dhm);
	mbedtls_aes_free(&blufi_sec->aes);

	/* Wipe keys from RAM before giving the memory back. */
	memset(blufi_sec, 0x0, sizeof(struct blufi_security));

	free(blufi_sec);
	blufi_sec = NULL;
}

static ssize_t blufi_p2e_write(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			       const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
	/* Writes are handled one at a time in the BT RX thread, so a static
	 * buffer is safe and keeps ~250 bytes off that thread's stack. */
	static struct blufi_rx_item item;

	ARG_UNUSED(conn);
	ARG_UNUSED(attr);
	ARG_UNUSED(flags);

	if (offset != 0) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
	}

	if (len == 0 || len > BLUFI_MAX_FRAME_LEN) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}

	item.kind = BLUFI_ITEM_FRAME;
	item.len = len;
	memcpy(item.data, buf, len);

	if (k_msgq_put(&blufi_rx_msgq, &item, K_NO_WAIT) != 0) {
		LOG_WRN("BluFi RX queue full, frame dropped");
		return BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
	}

	return len;
}

/* Phone turned notifications on 0xFF02 on or off. */
static void blufi_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
	ARG_UNUSED(attr);
	blufi_notify_enabled = (value == BT_GATT_CCC_NOTIFY);
}

/*
 * Attribute table:
 *   attrs[0] service 0xFFFF
 *   attrs[1] P2E characteristic declaration
 *   attrs[2] P2E value        (phone writes here)
 *   attrs[3] E2P characteristic declaration
 *   attrs[4] E2P value        (we notify from here)
 *   attrs[5] E2P CCC          (phone enables notifications here)
 */
BT_GATT_SERVICE_DEFINE(blufi_svc,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_DECLARE_16(BLUFI_SVC_UUID_VAL)),
	BT_GATT_CHARACTERISTIC(BT_UUID_DECLARE_16(BLUFI_P2E_UUID_VAL),
			       BT_GATT_CHRC_WRITE | BT_GATT_CHRC_WRITE_WITHOUT_RESP,
			       BT_GATT_PERM_WRITE,
			       NULL, blufi_p2e_write, NULL),
	BT_GATT_CHARACTERISTIC(BT_UUID_DECLARE_16(BLUFI_E2P_UUID_VAL),
			       BT_GATT_CHRC_NOTIFY,
			       BT_GATT_PERM_NONE,
			       NULL, NULL, NULL),
	BT_GATT_CCC(blufi_ccc_changed, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE),
);

#define BLUFI_E2P_ATTR (&blufi_svc.attrs[4])

static struct bt_conn *blufi_conn_get(void)
{
	struct bt_conn *conn = NULL;
	k_spinlock_key_t key = k_spin_lock(&blufi_conn_lock);

	if (blufi_conn != NULL) {
		conn = bt_conn_ref(blufi_conn);
	}

	k_spin_unlock(&blufi_conn_lock, key);
	return conn;
}

int blufi_send_to_phone(const uint8_t *data, uint16_t len)
{
	struct bt_conn *conn = blufi_conn;

	if (conn == NULL) {
		return -ENOTCONN;
	}

	if (!blufi_notify_enabled) {
		return -EACCES;
	}

	/* One notification can carry at most MTU - 3 bytes. Bigger messages
	 * must be split into BluFi fragments by the protocol layer. */
	if (len > bt_gatt_get_mtu(conn) - 3) {
		return -EMSGSIZE;
	}

	return bt_gatt_notify(conn, BLUFI_E2P_ATTR, data, len);
}

uint16_t blufi_get_mtu(void)
{
	struct bt_conn *conn = blufi_conn_get();
	uint16_t mtu;

	if (conn == NULL) {
		return BLUFI_MIN_MTU;
	}

	mtu = bt_gatt_get_mtu(conn);
	bt_conn_unref(conn);

	/* Zephyr returns 0 if the link has just gone down. Never pass that on:
	 * the protocol layer subtracts its header sizes from this number. */
	return MAX(mtu, BLUFI_MIN_MTU);
}

/* Replaces esp_blufi_disconnect(): end the BLE link with the phone. */
int blufi_ble_disconnect(void)
{
	struct bt_conn *conn = blufi_conn_get();
	int err;

	if (conn == NULL) {
		return -ENOTCONN;
	}

	err = bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
	bt_conn_unref(conn);
	return err;
}

/* Hand an event to the application's callback (if one was given). */
void blufi_deliver_event(enum blufi_event event, const uint8_t *data, size_t len)
{
	if (blufi_event_cb != NULL) {
		blufi_event_cb(event, data, len);
	}
}

static const struct bt_data blufi_ad[] = {
	BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
	BT_DATA_BYTES(BT_DATA_UUID16_ALL, BT_UUID_16_ENCODE(BLUFI_SVC_UUID_VAL)),
};

static int blufi_adv_start(void)
{
	const char *name = bt_get_name();
	struct bt_data sd[] = {
		BT_DATA(BT_DATA_NAME_COMPLETE, (const uint8_t *)name, strlen(name)),
	};

	int err = bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, blufi_ad, ARRAY_SIZE(blufi_ad),
				  sd, ARRAY_SIZE(sd));
	if (err == -EALREADY) {
		err = 0;
	}

	if (err) {
		LOG_ERR("Advertising failed to start (%d)", err);
	} else {
		LOG_INF("Advertising as \"%s\"", name);
	}

	return err;
}

static void blufi_queue_event(enum blufi_item_kind kind)
{
	static struct blufi_rx_item item;

	item.kind = kind;
	item.len = 0;

	if (k_msgq_put(&blufi_rx_msgq, &item, K_NO_WAIT) != 0) {
		LOG_ERR("BluFi queue full, lost connection event %d", kind);
	}
}

static void blufi_connected(struct bt_conn *conn, uint8_t err)
{
	if (err) {
		LOG_WRN("Connection failed (0x%02x)", err);
		return;
	}

	if (blufi_conn != NULL) {
		/* A phone is already provisioning: refuse a second one. */
		bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
		return;
	}

	blufi_conn = bt_conn_ref(conn);
	LOG_INF("Phone connected");
	blufi_queue_event(BLUFI_ITEM_CONNECTED);
}

static void blufi_disconnected(struct bt_conn *conn, uint8_t reason)
{
	if (conn != blufi_conn) {
		return;
	}

	LOG_INF("Phone disconnected (reason 0x%02x)", reason);
	blufi_notify_enabled = false;
	bt_conn_unref(blufi_conn);
	blufi_conn = NULL;
	blufi_queue_event(BLUFI_ITEM_DISCONNECTED);
}


static void blufi_recycled(void)
{
	blufi_adv_start();
}

BT_CONN_CB_DEFINE(blufi_conn_callbacks) = {
	.connected    = blufi_connected,
	.disconnected = blufi_disconnected,
	.recycled     = blufi_recycled,
};

static void blufi_thread_fn(void *p1, void *p2, void *p3)
{
	static struct blufi_rx_item item;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (1) {
		k_msgq_get(&blufi_rx_msgq, &item, K_FOREVER);

		switch (item.kind) {
		case BLUFI_ITEM_CONNECTED:
			blufi_proto_reset();
			blufi_deliver_event(BLUFI_EVENT_BLE_CONNECT, NULL, 0);
			break;

		case BLUFI_ITEM_DISCONNECTED:
			blufi_proto_reset();
			blufi_deliver_event(BLUFI_EVENT_BLE_DISCONNECT, NULL, 0);
			break;

		case BLUFI_ITEM_FRAME:
			blufi_proto_handle_frame(item.data, item.len);
			break;

		default:
			break;
		}
	}
}

K_THREAD_DEFINE(blufi_tid, BLUFI_THREAD_STACK_SIZE, blufi_thread_fn,
		NULL, NULL, NULL, BLUFI_THREAD_PRIORITY, 0, 0);

int init_blufi(const char *name, blufi_event_cb_t event_cb)
{
	int err;

	if (name == NULL) {
		return -EINVAL;
	}

	blufi_event_cb = event_cb;

	err = bt_enable(NULL);
	if (err && err != -EALREADY) {
		LOG_ERR("bt_enable failed (%d)", err);
		return err;
	}

	LOG_INF("Bluetooth enabled");

	err = bt_set_name(name);
	if (err) {
		LOG_ERR("bt_set_name failed (%d)", err);
		return err;
	}

	LOG_INF("Adv Name => %s", name);

	return blufi_adv_start();
}
