#ifndef IOTA_APPLICATION_DATA_MANAGER_H
#define IOTA_APPLICATION_DATA_MANAGER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SHADOW_MSG_FROM_MQTT,
    CONTROL_MSG_FROM_MQTT,
    MSG_FROM_UDP,
    MSG_FROM_WEBSERVER,
    MSG_FROM_BLE,
    MSG_FROM_APPLICATION_TO_MQTT,
    MSG_FROM_APPLICATION_TO_UDP,
    MSG_FROM_APPLICATION_TO_WEBSERVER,
    MSG_FROM_APPLICATION_TO_BLE,
    MSG_FROM_APPLICATION_TO_SNTP
} t_cmd_type;

typedef struct {
    t_cmd_type state_report_type;
    char *data_ptr;
    uint16_t data_len;
} t_state_report_param;

typedef struct {
    t_cmd_type data_type;
    char *data_ptr;
    uint16_t data_len;
} t_cmd_param;

typedef void (*data_cb_t)(t_cmd_param *cmd);
typedef void (*state_report_cb_t)(t_state_report_param *report);

bool pass_cmd_in_queue(t_cmd_type data_type, char *msg, uint16_t msg_len);

void query_dvc_info(t_state_report_param *cmd_data_params);

bool publish_msg_payload(t_state_report_param *dvc_param,
                         char *msg_payload,
                         uint16_t msg_len);

bool register_cmd_evt_callback(data_cb_t usr_cb);
void deregister_cmd_evt_callback(void);

bool register_state_report_evt_callback(state_report_cb_t usr_cb);
void deregister_state_report_evt_callback(void);

#ifdef __cplusplus
}
#endif

#endif 