#ifndef __IOTA_DATA_MANAGER_H
#define __IOTA_DATA_MANAGER_H


#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "iota_error.h"
#include <cJSON.h>

#define MAX_AP_SSID_LENGTH						40
#define MAX_AP_PASSWORD_LENGTH					30
#define MAX_AP_UDID_LENGTH						20

#define MAX_CRT_CERT_LENGTH						2200
#define MAX_PVT_KEY_LENGTH						2200
#define MAX_CA_CERT_LENGTH						2200

#define MAX_USER_TOKEN_LENGTH					100
#define MAX_FIRMWARE_LENGTH						17
#define MAX_BATCH_ID_LEGTH						20

#define MAX_WIFI_SSID_LENGTH					33
#define MAX_WIFI_PSWD_LENGTH					65

#define MAX_DYNAMIC_TOPIC_SIZE					1500
#define OTA_STATUS_LENGTH						200
#define MAX_ACTION_TOKEN_LENGTH					129

#define MAX_BROKER_URL_LENGTH					100

#if CONFIG_CLOUD_IOTFY
    #define MAX_HOME_ID_LENGTH					0
#else
    #define MAX_HOME_ID_LENGTH                  100
#endif

#define MAX_HTTP_URL_LENGTH						200

#if CONFIG_CLOUD_AZURE
	#define MAX_MQTT_USERNAME_LENGTH           	255
	#define MAX_REPORT_TOPIC_LENGTH 			100
#else
    #define MAX_CONTROL_TOPIC_LENGTH            MAX_HOME_ID_LENGTH + 60
    #define MAX_SHADOW_TOPIC_LENGTH             MAX_HOME_ID_LENGTH + 60
    #define MAX_REPORT_TOPIC_LENGTH             MAX_HOME_ID_LENGTH + 60
#endif


/*****************************************************************************/
bool iota_check_dvc_uat(void);
bool iota_check_dvc_udid(void);
bool iota_check_dvc_info(void);
bool iota_check_dvc_apssid(void);
bool iota_check_dvc_appswd(void);
bool iota_check_dvc_fv_version(void);
bool iota_check_dvc_wifi_credentials(void);

bool get_udid(char *buf, uint16_t len);
bool get_apssid(char *buf, uint16_t len);
bool get_appswd(char *buf, uint16_t len);
bool get_wifi_ssid(char *buf, uint16_t len);
bool get_wifi_pswd(char *buf, uint16_t len);
bool get_fv_version(char *buf, uint16_t len);

iota_err_t get_user_access_token(char *buffer, uint16_t len);

bool 	   is_dvc_ap_ids_present(void);
bool 	   is_uat_present(void);
bool 	   is_wifi_credentials_present(void);
iota_err_t update_uat(char *buffer, size_t buffer_len);
iota_err_t update_wifi_credentials(char *wifi_ssid, uint16_t ssid_len, 
			char *wifi_pswd, uint16_t pswd_len);

bool iota_check_home_id(void);
bool iota_check_broker_url(void);

bool free_app_certs(void);
bool is_app_cert_available(void);
bool is_home_id_present(void);
bool is_broker_url_present(void);
bool get_home_id(char *buf, uint16_t len);
bool get_broker_url(char *buf, uint16_t len);

/*********** GLOBAL CRT KEY CERT FUNCTION ***********/
bool save_app_cert(char *temp_crt, size_t len);
bool load_app_cert(char *temp_crt, size_t len);
bool clear_app_cert(void);

/*********** GLOBAL PVT KEY CERT FUNCTION ***********/
bool save_app_pvt_key(char *temp_crt, size_t len);
bool load_app_pvt_key(char *temp_crt, size_t len);
bool clear_app_pvt_key(void);

/******FILE SYSTEM RELATED METHODS*********************/
int clear_nvs(void);
int init_file_system(void);
bool free_usr_data(void);

/*********** AP SSID FUNCTION ****************/
bool save_apssid(char *ap_ssid_buf, size_t apssid_buf_len);
bool load_apssid(char *ap_ssid_buf, size_t apssid_buf_len);
iota_err_t update_apssid(char *ap_ssid_buf, size_t apssid_buf_len);

/*********** AP PSWD FUNCTION ***************/
bool save_appswd(char *ap_pswd_buf, size_t len);
bool load_appswd(char *ap_pswd_buf, size_t len);
iota_err_t update_appswd(char *ap_pswd_buf, size_t len);

/*********** UDID FUNCTION *****************/
bool save_udid(char *temp_id, size_t len);
bool load_udid(char *temp_id, size_t len);
iota_err_t update_udid(char *temp_id, size_t len);

/*********** CRT CERT FUNCTION *************/
bool save_default_cert(char *temp_crt, size_t len);
bool load_default_cert(char *temp_crt, size_t len);

/*********** PVT KEY CERT FUNCTION *********/
bool save_default_pvt_key(char *temp_crt, size_t len);
bool load_default_pvt_key(char  *temp_crt, size_t len);

/***********CA CERT FUNCTION ****************/
bool save_ca_cert(char *temp_crt, size_t len);
bool load_ca_cert(char  *temp_crt, size_t len);

/***************UAT FUNCTION ********************/
bool save_uat(char *temp_uat, size_t len);
bool load_uat(char  *temp_uat, size_t len);
bool clear_dvc_uat(void);

/***************FV FUNCTION *********************/
bool save_fv_version(char *fv_ver, size_t len);
bool load_fv_version(char  *fv_ver, size_t len);
bool update_fv_version(char *fv_ver, size_t len);

/***************HOME_ID FUNCTION ********************/
bool save_home_id(char *temp_hid, size_t len);
bool load_home_id(char  *temp_hid, size_t len);
bool clear_dvc_home_id(void);
bool update_dvc_home_id(char *hid, size_t hid_len);

/***************BROKER_URL FUNCTION *********************/
bool save_broker_url(char *b_url, size_t len);
bool load_broker_url(char  *b_url, size_t len);
bool clear_broker_url(void);
bool update_broker_url(char *b_url, size_t b_len);

/***************BATCH ID FUNCTION ***************/
bool save_batch_id(char *batch_buf, size_t len);
bool load_batch_id(char *batch_buf,  size_t len);

/**************USER WIFI SSID FUNCTION ***********/
bool save_wifi_ssid(char *wifi_ssid, size_t len);
bool load_wifi_ssid(char *wifi_ssid,  size_t len);
bool clear_wifi_ssid(void);

/***********USER WIFI PSWD FUNCTION ***********/
bool save_wifi_pswd(char *wifi_pswd, size_t len);
bool load_wifi_pswd(char *wifi_pswd,  size_t len);
bool clear_wifi_pswd(void);

/**************OTA FUNCTION *********************/
bool save_ota_status(char *ota_data, size_t len);
bool load_ota_status(char *ota_data, size_t len);
bool clear_ota_status(void);

/***********DYNAMIC TOPIC FUNCTION ***********/
bool save_dynamic_topic(char *topic_msg, size_t len);
bool load_dynamic_topic(char *topic_msg, size_t len);
bool clear_topic_file(void);

/***********SAVE CUSTOM DATA FUNCTION ***********/
bool save_custom_data(char *name_space, char *key_name, char *data);
bool load_custom_data(char *name_space, char *key_name, char *data_buf, size_t len);

#endif
