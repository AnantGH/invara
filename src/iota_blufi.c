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

