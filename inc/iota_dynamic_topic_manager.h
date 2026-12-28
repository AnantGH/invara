#ifndef __IOTA_DYNAMIC_TOPIC_MANAGER_H
#define __IOTA_DYNAMIC_TOPIC_MANAGER_H
	#include <stdbool.h>
	#include <stdint.h>

	#if CONFIG_CLOUD_AZURE
		// Dynamic topics are not supported
	#else
		#define IOTFY_DYNAMIC_TOPIC_PARAM_DATA          "data"
		#define IOTFY_DYNAMIC_TOPIC_PARAM_GRP_KEY       "grp"
		#define IOTFY_DYNAMIC_TOPIC_PARAM_ID_KEY        "id"
		#define IOTFY_DYNAMIC_TOPIC_PARAM_ACTION_KEY    "action"
		#define IOTFY_DYNAMIC_TOPIC_PARAM_TOPIC         "topic"

		#define IOTFY_DYNAMIC_GRP_SUFFIX                "abcdwxyz"

		void init_dynamic_topic(void);
		void reset_dynamic_topic(void);

		void initiate_dynamic_topic_task(void);
		bool is_dynamic_topic_in_list(char *topic_id, uint16_t topic_len);
		void dynamic_topic_handler(char *topic_msg, uint16_t topic_msg_len);
	#endif
#endif
