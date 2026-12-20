#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include "cJSON.h"

#include "iota_application_data_manager.h"
#include "iota_web_server.h"

#include "iota_mqtt.h"
#include "iota_udp.h"
#include "iota_blufi.h"
#include "iota_ota.h"
#include "iota_time.h"
#include "iota_device_reset.h"
#include "iota_dynamic_topic.h"


#if CONFIG_BT_NIMBLE_BLUFI_ENABLE
    // DO NOTHING
#else
    #include "iota_web_server.h"
#endif

LOG_MODULE_REGISTER(IOTA_APPLICATION_DATA_MANAGER, LOG_LEVEL_INFO);

/********************* Data From Internet To Application ***********************/
#define CMD_TASK                                  "cmd_tsk"
#define CMD_TASK_SIZE                             4096
#define CMD_TASK_PRIORITY                         7
#define CMD_DATA_QUEUE_SIZE		                  10

#define STATE_REPORT_TASK                          "state_rpt"
#define STATE_REPORT_TASK_SIZE                     4096
#define STATE_REPORT_TASK_PRIORITY                 7
#define STATE_REPORT_QUEUE_SIZE                    10

#define OTA_DEFAULT_URL "http:"

K_MSGQ_DEFINE(cmd_msgq, sizeof(t_cmd_param *), CMD_DATA_QUEUE_SIZE, sizeof(void *));
K_MSGQ_DEFINE(state_report_msgq, sizeof(t_state_report_param *),
              STATE_REPORT_QUEUE_SIZE, sizeof(void *));

/* Queues hold POINTERS to heap-allocated messages (same as the FreeRTOS queues). */
K_MSGQ_DEFINE(cmd_msgq, sizeof(t_cmd_param *), CMD_DATA_QUEUE_SIZE, sizeof(void *));
K_MSGQ_DEFINE(state_report_msgq, sizeof(t_state_report_param *),
              STATE_REPORT_QUEUE_SIZE, sizeof(void *));


static inline data_cb_t get_cmd_cb(void)
{
    return (data_cb_t)atomic_ptr_get(&cmd_evt_handler);
}

static inline state_report_cb_t get_state_report_cb(void)
{
    return (state_report_cb_t)atomic_ptr_get(&state_report_evt_handler);
}

static void free_cmd(t_cmd_param *p)
{
    if (p != NULL) {
        free(p->data_ptr);
        free(p);
    }
}

static void free_report(t_state_report_param *p)
{
    if (p != NULL) {
        free(p->data_ptr);
        free(p);
    }
}

static void drain_cmd_queue(void)
{
    t_cmd_param *p;

    while (k_msgq_get(&cmd_msgq, &p, K_NO_WAIT) == 0) {
        free_cmd(p);
    }
}

static void drain_state_report_queue(void)
{
    t_state_report_param *p;

    while (k_msgq_get(&state_report_msgq, &p, K_NO_WAIT) == 0) {
        free_report(p);
    }
}

/* True if json[key] exists, is a number, and equals 1. */
static bool json_flag_set(const cJSON *json, const char *key)
{
    const cJSON *item = cJSON_GetObjectItem(json, key);

    return cJSON_IsNumber(item) && item->valueint == 1;
}

/********************** DATA FROM INTERNET TO APPLICATION ***********************/

static void parse_control_msg(char *ctrl_msg, uint16_t ctrl_msg_len)
{
    if (ctrl_msg == NULL || ctrl_msg_len == 0) {
        LOG_ERR("NULL control msg");
        return;
    }

    cJSON *json = cJSON_ParseWithLength(ctrl_msg, ctrl_msg_len);
    if (json == NULL) {
        LOG_ERR("Parsing failed");
        return;
    }

    /* Force push: report device state, echoing the timestamp if present. */
    if (json_flag_set(json, IOTFY_PARAM_CONTROL_FPUSH)) {
        t_state_report_param query = {
            .state_report_type = MSG_FROM_APPLICATION_TO_MQTT,
            .data_ptr = NULL,
            .data_len = 0,
        };
        char ts_string[24];
        const cJSON *ts = cJSON_GetObjectItem(json, IOTFY_PARAM_TIMESTAMP_KEY);

        if (cJSON_IsNumber(ts)) {
            snprintf(ts_string, sizeof(ts_string), "%" PRIu64,
                     (uint64_t)ts->valuedouble);
            query.data_ptr = ts_string;   /* query_dvc_info() makes its own copy */
            query.data_len = strlen(ts_string);
        }
        query_dvc_info(&query);
    }

    if (json_flag_set(json, IOTFY_PARAM_CONTROL_RST)) {
        initaite_dvc_rst();
    }

    if (json_flag_set(json, IOTFY_PARAM_CONTROL_OTA)) {
        char *ota_url = NULL;

#if defined(CONFIG_CLOUD_AZURE) || defined(CONFIG_CLOUD_AWS)
        const cJSON *url = cJSON_GetObjectItem(json, IOTFY_PARAM_CONTROL_OTA_URL);

        if (cJSON_IsString(url)) {
            ota_url = url->valuestring;
        }
#else
        ota_url = OTA_DEFAULT_URL;
#endif
        if (ota_url != NULL && ota_url[0] != '\0') {
            initiate_ota(ota_url, strlen(ota_url));
        }
    }

    const cJSON *mqtt_obj = cJSON_GetObjectItem(json, IOTFY_PARAM_CONTROL_MQTT_KEY);

    if (cJSON_IsObject(mqtt_obj)) {
        const cJSON *broker = cJSON_GetObjectItem(mqtt_obj, IOTFY_PARAM_BROKER_URL_KEY);
        const cJSON *cert   = cJSON_GetObjectItem(mqtt_obj, IOTFY_PARAM_CERTS_URL_KEY);

        if (cJSON_IsString(broker) && broker->valuestring[0] != '\0') {
            disconnect_from_mqtt();
            k_msleep(200);
            destroy_mqtt();
            k_msleep(200);

            if (cJSON_IsString(cert)) {
                /* TODO: download certs from cert->valuestring and store them */
            }

            update_broker_url(broker->valuestring, strlen(broker->valuestring));
            reconnect_to_mqtt();
        }
    }

#if !defined(CONFIG_CLOUD_AZURE)
    if (cJSON_GetObjectItem(json, IOTFY_PARAM_CONTROL_TOPIC) != NULL) {
        dynamic_topic_handler(ctrl_msg, ctrl_msg_len);
    }
#endif

    cJSON_Delete(json);
}

static void cmd_thread_fn(void *p1, void *p2, void *p3)
{
    ARG_UNUSED(p1);
    ARG_UNUSED(p2);
    ARG_UNUSED(p3);

    t_cmd_param *cmd;

    while (1) {
        k_msgq_get(&cmd_msgq, &cmd, K_FOREVER);

        /* Read the callback once, so deregister can't make it NULL mid-use. */
        data_cb_t cb = get_cmd_cb();

        if (cmd->data_type == CONTROL_MSG_FROM_MQTT) {
            parse_control_msg(cmd->data_ptr, cmd->data_len);
        }

        switch (cmd->data_type) {
        case SHADOW_MSG_FROM_MQTT:
        case CONTROL_MSG_FROM_MQTT:
        case MSG_FROM_UDP:
        case MSG_FROM_WEBSERVER:
        case MSG_FROM_BLE:
            if (cb != NULL) {
                cb(cmd);
            }
            break;

        default:
            LOG_WRN("Unknown cmd type %d", cmd->data_type);
            break;
        }

        free_cmd(cmd);
    }
}

K_THREAD_DEFINE(cmd_tsk, CMD_TASK_SIZE, cmd_thread_fn, NULL, NULL, NULL, CMD_TASK_PRIORITY, 0, 0);

bool pass_cmd_in_queue(t_cmd_type data_type, char *msg, uint16_t msg_len)
{
    if (msg == NULL || msg_len == 0) {
        LOG_ERR("CMD_DATA null");
        return false;
    }

    if (get_cmd_cb() == NULL) {
        LOG_ERR("No cmd callback registered");
        return false;
    }

    cJSON *root = cJSON_ParseWithLength(msg, msg_len);
    if (root == NULL) {
        LOG_ERR("Failed to parse JSON");
        return false;
    }

    const cJSON *new_state = root;

    if (data_type == SHADOW_MSG_FROM_MQTT || data_type == MSG_FROM_UDP ||
        data_type == MSG_FROM_BLE) {
        const cJSON *state = cJSON_GetObjectItem(root, "state");

        new_state = cJSON_GetObjectItem(state, "desired");   /* NULL-safe */
    }

    const cJSON *ts_kv = cJSON_GetObjectItem(new_state, IOTFY_PARAM_TIMESTAMP_KEY);

    if (!cJSON_IsNumber(ts_kv)) {
        LOG_WRN("Timestamp key not found or not a number");
        cJSON_Delete(root);
        return false;
    }

    uint64_t ts = (uint64_t)ts_kv->valuedouble;

    cJSON_Delete(root);

    if (adjust_system_time(ts)) {
        LOG_INF("Set ts: %" PRIu64, ts);
    }

    t_cmd_param *p = calloc(1, sizeof(*p));
    if (p == NULL) {
        LOG_ERR("calloc failed");
        return false;
    }

    p->data_ptr = calloc(msg_len + 1, sizeof(char));
    if (p->data_ptr == NULL) {
        LOG_ERR("calloc failed");
        free(p);
        return false;
    }

    memcpy(p->data_ptr, msg, msg_len);
    p->data_type = data_type;
    p->data_len  = msg_len;

    if (k_msgq_put(&cmd_msgq, &p, K_NO_WAIT) != 0) {
        LOG_WRN("cmd queue full, dropping message");
        free_cmd(p);
        return false;
    }

    return true;
}

bool register_cmd_evt_callback(data_cb_t usr_cb)
{
    if (usr_cb == NULL) {
        LOG_ERR("cmd callback null");
        return false;
    }

    atomic_ptr_set(&cmd_evt_handler, (void *)usr_cb);
    return true;
}

void deregister_cmd_evt_callback(void)
{
    atomic_ptr_set(&cmd_evt_handler, NULL);
    drain_cmd_queue();
    /* Note: if the thread is inside the old callback right now, that call
     * finishes after this returns. Add a semaphore handshake if the caller
     * must be sure the callback is no longer running. */
}



/********************* DATA FROM APPLICATION TO INTERNET ***********************/

static void state_report_thread_fn(void *p1, void *p2, void *p3)
{
    ARG_UNUSED(p1);
    ARG_UNUSED(p2);
    ARG_UNUSED(p3);

    t_state_report_param *report;

    while (1) {
        k_msgq_get(&state_report_msgq, &report, K_FOREVER);

        state_report_cb_t cb = get_state_report_cb();

        LOG_INF("data_type [%d], len [%d]", report->state_report_type,
                report->data_len);

        if (cb != NULL) {
            cb(report);
        }

        free_report(report);
    }
}

K_THREAD_DEFINE(state_rpt, STATE_REPORT_TASK_SIZE,
                state_report_thread_fn, NULL, NULL, NULL,
                STATE_REPORT_TASK_PRIORITY, 0, 0);

bool publish_msg_payload(t_state_report_param *dvc_param, char *msg_payload,
                         uint16_t msg_len)
{
    if (msg_payload == NULL || msg_len == 0) {
        LOG_ERR("Msg len null");
        return false;
    }

    LOG_INF("Payload len = %d", msg_len);

    if (dvc_param == NULL) {   /* external trigger: send everywhere */
        pass_msg_to_mqtt(msg_payload, msg_len, STATE_MSG);
#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
        pass_msg_to_blufi(msg_payload, msg_len);
#else
        pass_msg_to_udp(msg_payload, msg_len);
#endif
        return true;
    }

    bool ret = false;

    switch (dvc_param->state_report_type) {
    case MSG_FROM_APPLICATION_TO_MQTT:
    case MSG_FROM_APPLICATION_TO_SNTP:
        ret = pass_msg_to_mqtt(msg_payload, msg_len, STATE_MSG);
        break;

    case MSG_FROM_APPLICATION_TO_UDP:
        ret = pass_msg_to_udp(msg_payload, msg_len);
        break;

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    case MSG_FROM_APPLICATION_TO_BLE:
        ret = pass_msg_to_blufi(msg_payload, msg_len);
        break;
#else
    case MSG_FROM_APPLICATION_TO_WEBSERVER:
        ret = pass_msg_to_webserver(msg_payload, msg_len);
        break;
#endif

    default:
        break;
    }

    return ret;
}

void query_dvc_info(t_state_report_param *cmd_data_params)
{
    if (cmd_data_params == NULL || get_state_report_cb() == NULL) {
        return;
    }

    t_state_report_param *q = calloc(1, sizeof(*q));
    if (q == NULL) {
        LOG_ERR("calloc failed in query_dvc_info");
        return;
    }

    q->state_report_type = cmd_data_params->state_report_type;

    if (cmd_data_params->data_ptr != NULL) {
        size_t len = strlen(cmd_data_params->data_ptr);

        q->data_ptr = calloc(len + 1, sizeof(char));
        if (q->data_ptr == NULL) {
            LOG_ERR("calloc failed in query_dvc_info");
            free(q);
            return;
        }
        memcpy(q->data_ptr, cmd_data_params->data_ptr, len);
        q->data_len = len;                              /
    }

    if (k_msgq_put(&state_report_msgq, &q, K_NO_WAIT) != 0) {
        LOG_WRN("state report queue full, dropping");
        free_report(q);
    }
}

bool register_state_report_evt_callback(state_report_cb_t usr_cb)
{
    if (usr_cb == NULL) {
        LOG_ERR("state report callback null");
        return false;
    }

    atomic_ptr_set(&state_report_evt_handler, (void *)usr_cb);
    return true;
}

void deregister_state_report_evt_callback(void)
{
    atomic_ptr_set(&state_report_evt_handler, NULL);
    drain_state_report_queue();
}
