#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>

#include <cJSON.h>

#include "iota_mqtt.h"
#include "iota_error.h"
#include "iota_system_task.h"
#include "iota_data_manager.h"
#include "iota_application_data_manager.h"

#include "iota_dynamic_topic_manager.h"

LOG_MODULE_REGISTER(I_DYN, LOG_LEVEL_INF);

#define DYNAMIC_TOPIC_INIT_STACK_SIZE           3072
#define DYNAMIC_TOPIC_TASK_PRIORITY             K_PRIO_PREEMPT(7)   /* lower number = higher priority */

typedef struct t_dynamic_topic {
    char    dynamic_topic_id[200];            //value part of node contains the element
    struct  t_dynamic_topic *next;  //the next part of node contains the address of next element of list
} dynamic_topic_t;

static dynamic_topic_t *dynamic_topic_head = NULL;

/* Was an EventGroupHandle_t. Define it once with K_EVENT_DEFINE(system_event)
 * in the Zephyr version of iota_system_task.c. Needs CONFIG_EVENTS=y. */
extern struct k_event system_event;

/* initiate_dynamic_topic_task() gives this to wake the thread. */
K_SEM_DEFINE(dynamic_topic_init_sem, 0, 1);

/* 1 while a request is in progress. Replaces "task handle != NULL". */
static atomic_t dynamic_topic_init_busy;

static void insert_topic_in_dynamic_list(char* id) {
    if(id == NULL) {
        LOG_ERR("Id NULL");
        return;
    }

    dynamic_topic_t *new_topic_node = NULL;
    new_topic_node = (dynamic_topic_t *)calloc(1, sizeof(dynamic_topic_t));

    if(new_topic_node == NULL) {
        LOG_ERR("calloc Failed");
        return;
    }

    memset(new_topic_node->dynamic_topic_id, '\0', sizeof(new_topic_node->dynamic_topic_id));
    memcpy(new_topic_node->dynamic_topic_id, id, strlen(id));

    new_topic_node->next = NULL;           
    new_topic_node->next = dynamic_topic_head;  

    dynamic_topic_head = new_topic_node;              
}

static void clear_dynamic_topic_list(void) {
    if(dynamic_topic_head == NULL) {
        LOG_INF("param NULL");
        return;
    }

    dynamic_topic_t *current = dynamic_topic_head;
    dynamic_topic_t *next_node = NULL;
    while (current != NULL) {
       next_node = current->next;
       free(current);
       current = next_node;
    }
    dynamic_topic_head = NULL;
}

static void remove_dynamic_topic_from_list(char *id) {
    if(dynamic_topic_head == NULL || id == NULL) {
        LOG_INF("param NULL");
        return;
    }

    dynamic_topic_t *cur  = dynamic_topic_head;
    dynamic_topic_t *prev = NULL;
    dynamic_topic_t *del  = NULL;
    
    while (cur!= NULL) {
        if((strncmp(id, cur->dynamic_topic_id, strlen(id)) == 0)) {
            if(prev!= NULL) {
                del = cur;
                prev->next = cur->next;
                prev       = cur;
                cur        = cur->next;
            } else {
                del = cur;
                cur = cur->next;
                dynamic_topic_head = cur;
            }
            free(del);
            LOG_INF("Found element deleted");
        } else {
            prev = cur;
            cur = cur->next;
        }
    }
}

static void save_dynamic_topic_in_file(void) {
    cJSON* root = NULL;
    root        = cJSON_CreateObject();
    cJSON* data = cJSON_CreateArray();

    if(data == NULL || root == NULL) {
        LOG_ERR("save Topic NULL");
        return;
    }

    cJSON_AddItemToObject(root, IOTFY_DYNAMIC_TOPIC_PARAM_DATA, data);
    dynamic_topic_t *iterator = dynamic_topic_head;
    while(iterator!= NULL) {
        cJSON_AddItemToArray(data, cJSON_CreateString(dynamic_topic_head->dynamic_topic_id));
        iterator = iterator->next;
    }

    char* jsonBuffer = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (jsonBuffer == NULL) {
        LOG_ERR("Failed to serialize json");
        return;
    }

    bool ret = save_dynamic_topic(jsonBuffer, strlen(jsonBuffer));
    LOG_INF("save Topic Status %d", ret);
    free(jsonBuffer);
}

static void load_dynamic_topic_from_file(void) {

    size_t dynamic_topic_data_len = MAX_DYNAMIC_TOPIC_SIZE + 1;
    char *dynamic_topic_data = calloc(dynamic_topic_data_len, sizeof(char));
    if(dynamic_topic_data == NULL) {
        LOG_ERR("calloc Failed");
        return;
    }

    bool ret = load_dynamic_topic(dynamic_topic_data, dynamic_topic_data_len);
    if(ret == false) {
        free(dynamic_topic_data);
        LOG_ERR("Dynamic topic load failed");
        return;
    }
  
    cJSON *node = cJSON_Parse(dynamic_topic_data);
    free(dynamic_topic_data);

    if (node == NULL) {
        LOG_ERR(" load JSON Parsing Err '%s'", cJSON_GetErrorPtr());
        return;
    }

    if (cJSON_GetObjectItem(node, IOTFY_DYNAMIC_TOPIC_PARAM_DATA) == NULL) {
        LOG_ERR("data Param NULL");
        cJSON_Delete(node);
        return;
    }

    cJSON *int_array = NULL;
    int_array = cJSON_GetObjectItem(node, IOTFY_DYNAMIC_TOPIC_PARAM_DATA);
    if (!cJSON_IsArray(int_array)) {
        cJSON_Delete(node);
        LOG_ERR(" Not Array FAILED");
        return;
    }

    cJSON *iterator = NULL;
    cJSON_ArrayForEach(iterator, int_array) {
        if (cJSON_IsString(iterator)) {
            insert_topic_in_dynamic_list(iterator->valuestring);
        }
    }
    cJSON_Delete(node);
    LOG_INF("Load dynamic Topic Complete");
}

static void publish_dynamic_topics_query_message(void) {
    LOG_INF("in publish Topic Query message");
   
    cJSON* root = NULL;
    root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, IOTFY_PARAM_MESSAGE_TYPE_KEY, IOTFY_PARAM_MESSAGE_TYPE_TOPIC);
  
    char* payload = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (payload == NULL) {
        LOG_ERR("Failed to print JSON payload");
        return;
    }

    pass_msg_to_mqtt(payload, strlen(payload), OTHER_MSG);
    free(payload);
}

static void publish_control_ack_message(char *ctrl_msg_id) {
    if(ctrl_msg_id == NULL) {
        LOG_ERR("ctrl_msg_id NULL");
        return;
    }

    LOG_INF("publish control ack message");
    cJSON* root = NULL;
    root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, IOTFY_PARAM_MESSAGE_TYPE_KEY, IOTFY_PARAM_MESSAGE_TYPE_ACK);
    cJSON_AddStringToObject(root, IOTFY_PARAM_CONTROL_MSGID, ctrl_msg_id);
  
    char* payload = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (payload == NULL) {
        LOG_ERR("Failed to print JSON payload");
        return;
    }

    pass_msg_to_mqtt(payload, strlen(payload), OTHER_MSG);
    free(payload);
}

/*
 * The FreeRTOS version created a task, did this work once and deleted the task.
 * Here one thread exists from boot and sleeps until it is asked to do the work.
 */
static void dynamic_topic_init_thread(void *p1, void *p2, void *p3) {
    ARG_UNUSED(p1);
    ARG_UNUSED(p2);
    ARG_UNUSED(p3);

    while (1) {
        k_sem_take(&dynamic_topic_init_sem, K_FOREVER);

        LOG_INF("Dynamic Topic Init Task");
        k_event_wait_all(&system_event, MQTT_CONNECTED_BIT, false, K_FOREVER);
        clear_dynamic_topic_list();
        publish_dynamic_topics_query_message();
        atomic_clear(&dynamic_topic_init_busy);
    }
}

K_THREAD_DEFINE(i_dyn, DYNAMIC_TOPIC_INIT_STACK_SIZE, dynamic_topic_init_thread,
                NULL, NULL, NULL, DYNAMIC_TOPIC_TASK_PRIORITY, 0, 0);

bool is_dynamic_topic_in_list(char *id, uint16_t id_len) {
    if(dynamic_topic_head == NULL) {
        return  false;
    }

    if(id == NULL || id_len == 0) {
        return false;
    }

    dynamic_topic_t *cur = dynamic_topic_head;
    while(cur!= NULL) { 
        if(strncmp(id, cur->dynamic_topic_id, strlen(id)) == 0) {
            return true;
        }
        cur = cur->next;
    }

    return false;
}

void init_dynamic_topic(void) {
    dynamic_topic_head = NULL;
    load_dynamic_topic_from_file();
}

void reset_dynamic_topic(void) {
    clear_dynamic_topic_list();
    clear_topic_file();
}

void initiate_dynamic_topic_task(void) {
    /* Change 0 -> 1. If it was already 1, a request is in progress. */
    if(!atomic_cas(&dynamic_topic_init_busy, 0, 1)) {
        return;
    }

    k_sem_give(&dynamic_topic_init_sem);
}

void dynamic_topic_handler(char *topic_msg, uint16_t topic_msg_len) {
    
    LOG_INF("In dynamic topic handler");
    if(topic_msg == NULL || topic_msg_len == 0) {
        LOG_ERR("msg Null");
        return;
    }

    cJSON *node = cJSON_Parse(topic_msg);
    if (node == NULL) {
        LOG_ERR("JSON Parsing Err '%s'", cJSON_GetErrorPtr());
        return;
    }

   if (cJSON_GetObjectItem(node, IOTFY_DYNAMIC_TOPIC_PARAM_DATA) == NULL) {
        LOG_ERR("data Param NULL");
        cJSON_Delete(node);
        return;
    }

    if(cJSON_GetObjectItem(node, IOTFY_PARAM_CONTROL_MSGID)!= NULL) {
        char *ctrl_msg_id = cJSON_GetObjectItem(node, IOTFY_PARAM_CONTROL_MSGID)->valuestring;
        publish_control_ack_message(ctrl_msg_id);
    }
    
    cJSON *int_array = NULL;
    int_array = cJSON_GetObjectItem(node, IOTFY_DYNAMIC_TOPIC_PARAM_DATA);
    if (!cJSON_IsArray(int_array)) {
        cJSON_Delete(node);
        LOG_ERR(" Not Array FAILED");
        return;
    }

    bool isTopicPresent = false;
    cJSON *iterator = NULL;
    cJSON_ArrayForEach(iterator, int_array) {

        if (cJSON_GetObjectItem(iterator, IOTFY_PARAM_MESSAGE_TYPE_KEY) == NULL) {
            continue;
        }
        
        char *key = cJSON_GetObjectItem(iterator, IOTFY_PARAM_MESSAGE_TYPE_KEY)->valuestring;
        if(strncmp(IOTFY_DYNAMIC_TOPIC_PARAM_GRP_KEY, key, 3)!= 0) {
            continue;
        }
        LOG_INF("got grp type");

        if(cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_ID_KEY) == NULL) {
            break;
        }

        if(cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_ACTION_KEY) == NULL) {
            break;
        }

        if(cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_TOPIC) == NULL) {
            break;
        }

        char *id = cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_ID_KEY)-> valuestring;
        char *topic = cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_TOPIC)-> valuestring;
        uint8_t action = cJSON_GetObjectItem(iterator, IOTFY_DYNAMIC_TOPIC_PARAM_ACTION_KEY)-> valueint;

        isTopicPresent = is_dynamic_topic_in_list(id, strlen(id));
        if (action == 0 && !isTopicPresent) {
            LOG_INF("Subscribe topic = %s", topic);
            subcribe_to_dynamic_topic(topic, strlen(topic));
            insert_topic_in_dynamic_list(id);
        } else if (action == 1 && isTopicPresent) {
            LOG_INF("Unsubscribe topic = %s", topic);
            unsubcribe_to_dynamic_topic(topic, strlen(topic));
            remove_dynamic_topic_from_list(id);
        }
    }

    cJSON_Delete(node);
    save_dynamic_topic_in_file();
}
