#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>

#include <zephyr/logging/log.h>

#include "iota_error.h"
#include "iota_filesystem.h"
#include "iota_data_manager.h"

LOG_MODULE_REGISTER(D_MNGR, LOG_LEVEL_INF);

static const char* iota_namespace  			= "iota";
static const char* iota_apssid_key 			= "apssid";
static const char* iota_appswd_key 			= "appswd";
static const char* iota_udid_key   			= "udid";

static const char* iota_ca_key              = "ca";

static const char* iota_default_cert_key    = "crt";
static const char* iota_default_pvt_key    	= "pvt";

static const char* iota_app_cert_key        = "app_crt";
static const char* iota_app_pvt_key         = "app_pvt";

static const char* iota_uat_key 			= "uat";
static const char* iota_fv_key 				= "fv";
static const char* iota_batch_key   		= "batch";
static const char* iota_usr_wifi_ssid_key   = "usw";
static const char* iota_usr_wifi_pswd_key   = "usp";
static const char* iota_dynamic_topic_key   = "topic";
static const char* iota_ota_key             = "ota";

static const char* iota_broker_url_key      = "brk_l";
static const char* iota_home_id_key         = "h_id";

static char user_access_token[MAX_USER_TOKEN_LENGTH + 1] = {'\0'};
static char iota_apssid[MAX_AP_SSID_LENGTH + 1]          = {'\0'};
static char iota_appassword[MAX_AP_PASSWORD_LENGTH + 1]  = {'\0'};
static char iota_udid[MAX_AP_UDID_LENGTH + 1]            = {'\0'};
static char iota_wifi_ssid[MAX_WIFI_SSID_LENGTH + 1]	 = {'\0'};
static char iota_wifi_pswd[MAX_WIFI_PSWD_LENGTH + 1]	 = {'\0'};
static char iota_fv_version[MAX_FIRMWARE_LENGTH + 1]	 = {'\0'};

static char iota_home_id[MAX_HOME_ID_LENGTH + 1]         = {'\0'};
static char iota_broker_url[MAX_BROKER_URL_LENGTH + 1]   = {'\0'};

bool iota_check_dvc_info(void) {
    bool apssid_ret = false, appswd_ret = false, apudid_ret = false;
    apssid_ret = iota_check_dvc_apssid();
    appswd_ret = iota_check_dvc_appswd();
    apudid_ret = iota_check_dvc_udid();

    if(apudid_ret == false) {
        return false;
    }

    return true;
}

bool iota_check_dvc_apssid(void) {
    char temp_buffer[MAX_AP_SSID_LENGTH + 1] = {'\0'};
    bool ret = false;
    ret = load_apssid(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(iota_apssid, '\0', sizeof(iota_apssid));
    memcpy(iota_apssid, temp_buffer, strlen(temp_buffer));
    LOG_INF("Dvc Apssid %s", iota_apssid);
    return true;
}

bool iota_check_dvc_appswd(void) {
    char temp_buffer[MAX_AP_PASSWORD_LENGTH + 1] = {'\0'};
    bool ret = false;
    ret = load_appswd(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(iota_appassword, '\0', sizeof(iota_appassword));
    memcpy(iota_appassword, temp_buffer, strlen(temp_buffer));
    LOG_INF("Dvc Appassword %s", iota_appassword);
    return true;
}

bool iota_check_dvc_udid(void) {
    char temp_buffer[MAX_AP_UDID_LENGTH + 1] = {'\0'};
    bool ret = false;
    ret = load_udid(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(iota_udid, '\0', sizeof(iota_udid));
    memcpy(iota_udid, temp_buffer, strlen(temp_buffer));
    LOG_INF("Dvc udid %s", iota_udid);
    return true;
}

bool iota_check_dvc_fv_version(void) {
	char temp_buffer[MAX_FIRMWARE_LENGTH + 1] = {'\0'};
    bool ret = false;
    ret = load_fv_version(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(iota_fv_version, '\0', sizeof(iota_fv_version));
    memcpy(iota_fv_version, temp_buffer, strlen(temp_buffer));
    LOG_INF("Dvc fv %s", iota_fv_version);
    return true;
}

bool iota_check_dvc_uat(void) {
    char temp_buffer[MAX_USER_TOKEN_LENGTH + 1] = {'\0'};
    bool ret = false;
    ret = load_uat(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(user_access_token, '\0', sizeof(user_access_token));
    memcpy(user_access_token, temp_buffer, strlen(temp_buffer));
    LOG_INF("Dvc Uat %s", user_access_token);
    return true;
}

bool iota_check_dvc_wifi_credentials (void) {
	char temp_wifissid_buffer[MAX_WIFI_SSID_LENGTH + 1] = {'\0'};
	char temp_wifipswd_buffer[MAX_WIFI_PSWD_LENGTH + 1] = {'\0'};
    bool wifi_pswd_ret = false;
    bool wifi_ssid_ret = false;

    wifi_ssid_ret = load_wifi_ssid(temp_wifissid_buffer, sizeof(temp_wifissid_buffer));
    wifi_pswd_ret = load_wifi_pswd(temp_wifipswd_buffer, sizeof(temp_wifipswd_buffer));

    if(wifi_ssid_ret == false || wifi_pswd_ret == false) {
    	return false;
    }

    memset(iota_wifi_ssid, '\0', sizeof(iota_wifi_ssid));
    memcpy(iota_wifi_ssid, temp_wifissid_buffer, strlen(temp_wifissid_buffer));

    memset(iota_wifi_pswd, '\0', sizeof(iota_wifi_pswd));
    memcpy(iota_wifi_pswd, temp_wifipswd_buffer, strlen(temp_wifipswd_buffer));

    LOG_INF("Dvc wifi ssid %s", iota_wifi_ssid);
    LOG_INF("Dvc wifi pswd %s", iota_wifi_pswd);
    return true;
}

bool get_apssid(char *buf, uint16_t len) {
    if(len< MAX_AP_SSID_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_apssid, strlen(iota_apssid));
    return true;
}

bool get_appswd(char *buf, uint16_t len) {
    if(len< MAX_AP_PASSWORD_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_appassword, strlen(iota_appassword));
    return true;
}

bool get_udid(char *buf, uint16_t len) {
    if(len< MAX_AP_UDID_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_udid, strlen(iota_udid));
    return true;
}

bool get_fv_version(char *buf, uint16_t len) {
	if(len<MAX_FIRMWARE_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_fv_version, strlen(iota_fv_version));
    return true;
}

bool is_dvc_ap_ids_present(void) {
    if(strlen(iota_apssid) == 0 || strlen(iota_appassword) == 0 || strlen(iota_udid) == 0) {
        return false;
    }
    return true;
}

bool is_uat_present(void) {
    if(strlen(user_access_token) == 0) {
        return false;
    }
    return true;
}

bool is_wifi_credentials_present(void) {
	if(strlen(iota_wifi_ssid) == 0 || strlen(iota_wifi_pswd) == 0) {
        return false;
    }
    return true;
}

bool get_wifi_ssid(char *buf, uint16_t len) {
	if(strlen(iota_wifi_ssid) == 0) {
		return false;
	}

	if(len< MAX_WIFI_SSID_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_wifi_ssid, strlen(iota_wifi_ssid));
    return true;
}

bool get_wifi_pswd(char *buf, uint16_t len) {
	if(strlen(iota_wifi_pswd) == 0) {
		return false;
	}

	if(len< MAX_WIFI_PSWD_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_wifi_pswd, strlen(iota_wifi_pswd));
    return true;
}

iota_err_t update_wifi_credentials(char *wifi_ssid, uint16_t ssid_len, char *wifi_pswd, uint16_t pswd_len) {

	if (ssid_len >MAX_WIFI_SSID_LENGTH) {
        return IOTA_ERROR_OUT_OF_MEM;
    }

    if (pswd_len > MAX_WIFI_PSWD_LENGTH) {
        return IOTA_ERROR_OUT_OF_MEM;
    }

    bool ssid_ret = save_wifi_ssid(wifi_ssid, ssid_len);
    bool pswd_ret = save_wifi_pswd(wifi_pswd, pswd_len);

    if (ssid_ret == false || pswd_ret == false) {
    	return IOTA_ERROR;
    }

    memset(iota_wifi_ssid, '\0', sizeof(iota_wifi_ssid));
    memcpy(iota_wifi_ssid, wifi_ssid, ssid_len);

    memset(iota_wifi_pswd, '\0', sizeof(iota_wifi_pswd));
    memcpy(iota_wifi_pswd, wifi_pswd, pswd_len);
    return IOTA_OK;
}

iota_err_t get_user_access_token(char *buffer, uint16_t buffer_len) {

    if(buffer_len< MAX_USER_TOKEN_LENGTH) {
        return IOTA_ERROR_OUT_OF_MEM;
    }

    if(strlen(user_access_token) == 0) {
    	return IOTA_ERROR;
    }
    memcpy(buffer, user_access_token, strlen(user_access_token));
    return IOTA_OK;
}

iota_err_t update_uat(char *buffer, size_t buffer_len) {
    LOG_INF("updating uat");
    if(buffer == NULL) {
        return IOTA_ERROR;
    }

    if(buffer_len> MAX_USER_TOKEN_LENGTH) {
        return IOTA_ERROR;
    }

    if(!save_uat(buffer, buffer_len)) {
        return IOTA_ERROR;
    }

    LOG_INF("new UAT [%s] [%d]", buffer, buffer_len);
    memset(user_access_token, '\0', sizeof(user_access_token));
    memcpy(user_access_token, buffer, buffer_len);
    return IOTA_OK;
}

/******FILE SYSTEM RELATED METHODS*********************/
int clear_nvs(void) {
    int err = clear_name_space((char*)iota_namespace);
    return err;
}

int init_file_system(void) {
	int err = iota_init_filesystem();
	return err;
}

bool free_usr_data(void) {
    bool ret_uat = false, ret_ssid = false, ret_pswd = false;
    ret_uat  = clear_dvc_uat();
    ret_ssid = clear_wifi_ssid();
    ret_pswd = clear_wifi_pswd();

    if(ret_uat == false || ret_ssid == false || ret_pswd == false){
        return false;
    }
    return true;
}

/*********** AP SSID FUNCTION *****************************/
bool save_apssid(char *apssid_buf, size_t apssid_buf_len) {
	if(apssid_buf == NULL || apssid_buf_len == 0) {
		LOG_ERR("apssid NULL");
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_apssid_key, apssid_buf);
	return ret;
}

bool load_apssid(char *apssid_buf, size_t apssid_buf_len) {
	bool ret = false;
	if(apssid_buf_len< MAX_AP_SSID_LENGTH) {
		LOG_ERR("apssid_load_buf_low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_apssid_key, apssid_buf, apssid_buf_len);
	return ret;
}

iota_err_t update_apssid(char *ap_ssid_buf, size_t apssid_buf_len) {
    LOG_INF("updating apssid");
    if(ap_ssid_buf == NULL) {
        return false;
    }

    if(apssid_buf_len> MAX_AP_SSID_LENGTH) {
        return false;
    }

    if(!save_apssid(ap_ssid_buf, apssid_buf_len)) {
        return false;
    }

    LOG_INF("new apssid[%s] [%d]", ap_ssid_buf, apssid_buf_len);
    memset(iota_apssid, '\0', sizeof(iota_apssid));
    memcpy(iota_apssid, ap_ssid_buf, apssid_buf_len);
    return true;
}

/*********** AP PSWD FUNCTION **********************************/
bool save_appswd(char *ap_pswd_buf, size_t ap_pswd_buf_len) {
	if(ap_pswd_buf == NULL || ap_pswd_buf_len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_appswd_key, ap_pswd_buf);
	return ret;
}

bool load_appswd(char *ap_pswd_buf, size_t ap_pswd_buf_len) {
	bool ret = false;
	if(ap_pswd_buf_len< MAX_AP_PASSWORD_LENGTH) {
		LOG_ERR("apssid_load_buf_low");
    	return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_appswd_key, ap_pswd_buf, ap_pswd_buf_len);
	return ret;
}

iota_err_t update_appswd(char *ap_pswd_buf, size_t len) {
    LOG_INF("updating appswd");
    if(ap_pswd_buf == NULL) {
        return false;
    }

    if(len> MAX_AP_PASSWORD_LENGTH) {
        return false;
    }

    if(!save_appswd(ap_pswd_buf, len)) {
        return false;
    }

    LOG_INF("new appswd[%s] [%d]", ap_pswd_buf, len);
    memset(iota_appassword, '\0', sizeof(iota_appassword));
    memcpy(iota_appassword, ap_pswd_buf, len);
    return true;
}

/*********** UDID FUNCTION ***********/
bool save_udid(char *udid, size_t udid_len) {
	if(udid == NULL || udid_len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_udid_key, udid);
	return ret;
}

bool load_udid(char *udid, size_t udid_len) {
	bool ret = false;
	if(udid_len< MAX_AP_UDID_LENGTH) {
		LOG_ERR("udid load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_udid_key, udid, udid_len);
	return ret;
}

iota_err_t update_udid(char *temp_id, size_t len) {
    LOG_INF("updating udid");
    if(temp_id == NULL) {
        return false;
    }

    if(len> MAX_AP_UDID_LENGTH) {
        return false;
    }

    if(!save_udid(temp_id, len)) {
        return false;
    }

    LOG_INF("new udid[%s] [%d]", temp_id, len);
    memset(iota_udid, '\0', sizeof(iota_udid));
    memcpy(iota_udid, temp_id, len);
    return true;
}

/*********** CRT CERT FUNCTION ***********/
bool save_default_cert(char *temp_crt, size_t len) {
	if(temp_crt == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_default_cert_key, temp_crt);
	return ret;
}

bool load_default_cert(char *temp_crt, size_t len) {
	bool ret = false;
	if(len< MAX_CRT_CERT_LENGTH) {
		LOG_ERR("crt load buf low");
    	return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_default_cert_key, temp_crt, len);
	return ret;
}

/*********** PVT KEY CERT FUNCTION ***********/
bool save_default_pvt_key(char *temp_crt, size_t len) {
	if(temp_crt == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_default_pvt_key, temp_crt);
	return ret;
}

bool load_default_pvt_key(char *temp_crt, size_t len) {
	bool ret = false;
	if(len< MAX_PVT_KEY_LENGTH) {
		LOG_ERR("pvt key load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_default_pvt_key, temp_crt, len);
	return ret;
}

/***********CA CERT FUNCTION ***********/
bool save_ca_cert(char *temp_crt, size_t len) {
	if(temp_crt == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_ca_key, temp_crt);
	return ret;
}

bool load_ca_cert(char *temp_crt, size_t len) {
	bool ret = false;
	if(len< MAX_CA_CERT_LENGTH) {
		LOG_ERR("ca cert load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_ca_key, temp_crt, len);
	return ret;
}

/***********UAT FUNCTION ***********/
bool save_uat(char *temp_uat, size_t len) {
	if(temp_uat == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_uat_key, temp_uat);
	return ret;
}

bool load_uat(char *temp_uat, size_t len) {
	bool ret = false;
	if(len < MAX_USER_TOKEN_LENGTH) {
		LOG_ERR("uat load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_uat_key, temp_uat, len);
	return ret;
}

bool clear_dvc_uat(void) {
    bool ret = clear_key_space(iota_namespace, iota_uat_key);
    if(ret == true) {
        memset(user_access_token, '\0', sizeof(user_access_token));
    }
    return ret;
}

/***********FV FUNCTION ***********/
bool save_fv_version(char *fv_ver, size_t len) {
	if(fv_ver == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_fv_key, fv_ver);
	return ret;
}

bool load_fv_version(char *fv_ver, size_t len) {
	bool ret = false;
	if(len< MAX_FIRMWARE_LENGTH) {
		LOG_ERR("fv_ver load buf low");
    	return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_fv_key, fv_ver, len);
	return ret;
}

bool update_fv_version(char *fv_ver, size_t fv_len) {
    LOG_INF("updating fv");
    if(fv_ver == NULL) {
        return false;
    }

    if(fv_len>MAX_FIRMWARE_LENGTH) {
        return false;
    }

    if(!save_fv_version(fv_ver, fv_len)) {
        return false;
    }

    LOG_INF("new fv Version [%s] [%d]", fv_ver, fv_len);
    memset(iota_fv_version, '\0', sizeof(iota_fv_version));
    memcpy(iota_fv_version, fv_ver, fv_len);
    return true;
}

bool iota_check_home_id(void) {
    char temp_buffer[MAX_HOME_ID_LENGTH + 1] = {'\0'};
    bool ret = false;

    ret = load_home_id(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        return false;
    }

    memset(iota_home_id, '\0', sizeof(iota_home_id));
    memcpy(iota_home_id, temp_buffer, strlen(temp_buffer));
    LOG_INF("Home Id %s", iota_home_id);

    return true;
}

bool iota_check_broker_url(void) {
    char temp_buffer[MAX_BROKER_URL_LENGTH + 1] = {'\0'};
    bool ret = false;

    ret = load_broker_url(temp_buffer, sizeof(temp_buffer));
    if(ret == false) {
        LOG_INF("Load Brk Url Failed");
        return false;
    }
    
    memset(iota_broker_url, '\0', sizeof(iota_broker_url));
    memcpy(iota_broker_url, temp_buffer, strlen(temp_buffer));
    return true;
}

bool is_home_id_present(void) {
    if(strlen(iota_home_id) == 0) {
        return false;
    }
    return true;
}

bool is_broker_url_present(void) {
     if(strlen(iota_broker_url) == 0) {
        return false;
    }
    return true;
}

/***************HOME_ID FUNCTION ********************/
bool get_home_id(char *buf, uint16_t len) {
    if(len< MAX_HOME_ID_LENGTH) {
        LOG_ERR("Home Id Size Less");
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_home_id, strlen(iota_home_id));
    return true;
}

bool save_home_id(char *temp_hid, size_t len) {
    if(temp_hid == NULL || len == 0) {
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_home_id_key, temp_hid);
    return ret;
}

bool load_home_id(char  *temp_hid, size_t len) {
    bool ret = false;
    if(len< MAX_HOME_ID_LENGTH) {
        LOG_ERR("home load buf low");
        return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_home_id_key, temp_hid, len);
    return ret;
} 

bool clear_dvc_home_id(void) {
    bool ret = clear_key_space(iota_namespace, iota_home_id_key);
    if(ret == true) {
        memset(iota_home_id, '\0', sizeof(iota_home_id));
    }
    return ret;
}

bool update_dvc_home_id(char *hid, size_t hid_len) {
    LOG_INF("updating home id");
    if(hid == NULL) {
        return false;
    }

    if(hid_len> MAX_HOME_ID_LENGTH) {
        return false;
    }

    if(!save_home_id(hid, hid_len)) {
        return false;
    }

    LOG_INF("new home Id [%s] [%d]", hid, hid_len);
    memset(iota_home_id, '\0', sizeof(iota_home_id));
    memcpy(iota_home_id, hid, hid_len);
    return true;
}

/***************BROKER_URL FUNCTION *********************/
bool get_broker_url(char *buf, uint16_t len) {
    if(len< MAX_BROKER_URL_LENGTH) {
        return false;
    }

    memset(buf, '\0', len);
    memcpy(buf, iota_broker_url, strlen(iota_broker_url));
    return true;
}

bool save_broker_url(char *b_url, size_t len) {
    if(b_url == NULL || len == 0) {
        LOG_ERR("Broker URL NULL");
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_broker_url_key, b_url);
    return ret;
}

bool load_broker_url(char  *b_url, size_t len) {
    bool ret = false;
    if(len< MAX_BROKER_URL_LENGTH) {
        LOG_ERR("broker url load buf low");
        return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_broker_url_key, b_url, len);
    return ret;
}

bool clear_broker_url(void) {
    bool ret = clear_key_space(iota_namespace, iota_broker_url_key);
    if(ret == true) {
        memset(iota_broker_url, '\0', sizeof(iota_broker_url));
    }
    return ret;
}

bool update_broker_url(char *b_url, size_t b_len) {
    LOG_INF("updating broker url");
    if(b_url == NULL) {
        return false;
    }

    if(b_len> MAX_BROKER_URL_LENGTH) {
        return false;
    }

    if(!save_broker_url(b_url, b_len)) {
        return false;
    }

    LOG_INF("new broker url[%s] [%d]", b_url, b_len);
    memset(iota_broker_url, '\0', sizeof(iota_broker_url));
    memcpy(iota_broker_url, b_url, b_len);
    return true;
}

/***********GLOBAL CERTS FUNCTION **************/
bool free_app_certs(void) {
    bool gcrt_ret = false, gca_ret = false;
    gcrt_ret = clear_key_space(iota_namespace, iota_app_cert_key);
    gca_ret  = clear_key_space(iota_namespace, iota_app_pvt_key);
    if(gcrt_ret == false || gca_ret == false) {
        return false;
    }
    return true;
}

bool is_app_cert_available(void) {
    bool ret = false;
    size_t crt_len = MAX_CRT_CERT_LENGTH + 1;
    size_t pvt_len = MAX_PVT_KEY_LENGTH + 1;

    char *temp_global_cert_crt = (char*)calloc(crt_len, sizeof(char));
    char *temp_global_pvt_crt = (char*)calloc(pvt_len, sizeof(char));

    if(temp_global_cert_crt == NULL || temp_global_pvt_crt == NULL) {
        ret = false;
        goto last;
    }

    load_app_cert(temp_global_cert_crt, crt_len);
    if(temp_global_cert_crt == NULL) {
        ret = false;
        goto last;
    }

    load_app_pvt_key(temp_global_pvt_crt, pvt_len);
    if(temp_global_pvt_crt == NULL) {
        ret = false;
        goto last;
    }

    if((strlen(temp_global_cert_crt)!= 0) && (strlen(temp_global_pvt_crt)!= 0)) {
        ret = true;
    }

    last:
    if(temp_global_cert_crt!= NULL) {
        free(temp_global_cert_crt);
    }

    if(temp_global_pvt_crt!= NULL) {
        free(temp_global_pvt_crt);
    }
    return ret;
}

/*********** GLOBAL CRT CERT FUNCTION ***********/
bool save_app_cert(char *temp_crt, size_t len) {
    if(temp_crt == NULL || len == 0) {
        LOG_ERR("temp_crt NULL");
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_app_cert_key, temp_crt);
    return ret;
}

bool load_app_cert(char *temp_crt, size_t len) {
    bool ret = false;
    if(len< MAX_CRT_CERT_LENGTH) {
        LOG_ERR("global crt load buf low");
        return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_app_cert_key, temp_crt, len);
    return ret;
}

bool clear_app_cert(void) {
    return clear_key_space(iota_namespace, iota_app_cert_key);
}

/*********** GLOBAL PVT KEY CERT FUNCTION ***********/
bool save_app_pvt_key(char *temp_crt, size_t len) {
    if(temp_crt == NULL || len == 0) {
        LOG_ERR("temp_crt NULL");
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_app_pvt_key, temp_crt);
    return ret;
}

bool load_app_pvt_key(char *temp_crt, size_t len) {
    bool ret = false;
    if(len< MAX_PVT_KEY_LENGTH) {
        LOG_ERR("global pvt key load buf low");
        return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_app_pvt_key, temp_crt, len);
    return ret;
}

bool clear_app_pvt_key(void) {
    return clear_key_space(iota_namespace, iota_app_pvt_key);
}

/***********BATCH ID FUNCTION ******************/
bool save_batch_id(char * batch_id, size_t len) {
	if(batch_id == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_batch_key, batch_id);
	return ret;
}

bool load_batch_id(char * batch_id, size_t len) {
	bool ret = false;
	if(len< MAX_BATCH_ID_LEGTH) {
		LOG_ERR("batch_id load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_batch_key, batch_id, len);
	return ret;
}

/***********USER WIFI SSID FUNCTION ***********/
bool save_wifi_ssid(char *wifi_ssid, size_t len) {
	if(wifi_ssid == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_usr_wifi_ssid_key, wifi_ssid);
	return ret;
}

bool load_wifi_ssid(char *wifi_ssid, size_t len) {
	bool ret = false;
	if(len< MAX_WIFI_SSID_LENGTH) {
		LOG_ERR("wifi_ssid load buf low");
    	return ret;
    }
      
    ret = get_data_from_key_name(iota_namespace, iota_usr_wifi_ssid_key, wifi_ssid, len);
	return ret;
}

bool clear_wifi_ssid(void) {
    bool ret = clear_key_space(iota_namespace, iota_usr_wifi_ssid_key);
    if(ret == true) {
        memset(iota_wifi_ssid, '\0', sizeof(iota_wifi_ssid));
    }
    return ret;
}

/***********USER WIFI PSWD FUNCTION ***********/
bool save_wifi_pswd(char *wifi_pswd, size_t len) {
	if(wifi_pswd == NULL || len == 0) {
		return false;
	}

	bool ret = save_data_in_key_name(iota_namespace, iota_usr_wifi_pswd_key, wifi_pswd);
	return ret;
}

bool load_wifi_pswd(char *wifi_pswd, size_t len) {
	bool ret = false;
	if(len< MAX_WIFI_PSWD_LENGTH) {
		LOG_ERR("wifi_pswd load buf low");
    	return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_usr_wifi_pswd_key, wifi_pswd, len);
	return ret;
}

bool clear_wifi_pswd(void) {
    bool ret = clear_key_space(iota_namespace, iota_usr_wifi_pswd_key);
    if(ret == true) {
        memset(iota_wifi_pswd, '\0', sizeof(iota_wifi_pswd));
    }
    return ret;
}

/**************OTA FUNCTION *********************/
bool save_ota_status(char *ota_data, size_t len) {
    if(ota_data == NULL || len == 0) {
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_ota_key, ota_data);
    return ret;
}

bool load_ota_status(char *ota_data, size_t len) {
    bool ret = false;
    if(len< OTA_STATUS_LENGTH) {
        LOG_ERR("wifi_pswd load buf low");
        return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_ota_key, ota_data, len);
    return ret;
}

bool clear_ota_status(void) {
    return clear_key_space(iota_namespace, iota_ota_key);
}

/************************DYNAMIC TOPIC FUNCTION *********************/
bool save_dynamic_topic(char *topic_msg, size_t len) {
    if(topic_msg == NULL || len == 0) {
        return false;
    }

    bool ret = save_data_in_key_name(iota_namespace, iota_dynamic_topic_key, topic_msg);
    return ret;
}

bool load_dynamic_topic(char *topic_msg,  size_t len) {
    bool ret = false;

    if(len< MAX_DYNAMIC_TOPIC_SIZE) {
        LOG_ERR("topic load buf low");
        return ret;
    }
    
    ret = get_data_from_key_name(iota_namespace, iota_dynamic_topic_key, topic_msg, len);
    return ret;
}

bool clear_topic_file(void) {
    return clear_key_space(iota_namespace, iota_dynamic_topic_key);
}

/***********SAVE CUSTOM DATA FUNCTION ******************************/
bool save_custom_data(char *name_space, char *key_name, char *data) {
	if(name_space == NULL || key_name == NULL) {
		LOG_ERR("param null");
		return false;
	}

	if(strncmp(name_space, iota_namespace, strlen(iota_namespace)) == 0) {
		LOG_ERR("change name_space name");
		return false;
	}

	bool ret = save_data_in_key_name(name_space, key_name, data);
	return ret;
}

bool load_custom_data(char *name_space, char *key_name, char *data_buf, size_t len) {
	if(name_space == NULL || key_name == NULL) {
		LOG_ERR("param null");
		return false;
	}

	if(strncmp(name_space, iota_namespace, strlen(iota_namespace)) == 0) {
		LOG_ERR("change name_space name");
		return false;
	}
	
	bool ret = get_data_from_key_name(name_space, key_name, data_buf, len);
	return ret;
}
