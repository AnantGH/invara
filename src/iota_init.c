#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/net_if.h>
#include <zephyr/sys/mem_stats.h>
#include <sys_malloc.h>

#include "iota_ota.h"
#include "iota_udp.h"
#include "iota_init.h"
#include "iota_mqtt.h"
#include "iota_sntp.h"
#include "iota_http.h"
#include "iota_onboarding.h"
#include "iota_system_task.h"
#include "iota_data_manager.h"
#include "iota_wifi_manager.h"
#include "iota_provisioning.h"
#include "iota_application_data_manager.h"

#if defined(CONFIG_CLOUD_AZURE)
    // Dynamic topics are not supported in azure
#else
    #include "iota_dynamic_topic_manager.h"
#endif

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    // DO NOTHING
#else
    #include "iota_web_server.h"
#endif

LOG_MODULE_REGISTER(IOTA_INIT, LOG_LEVEL_INF);

bool is_blufi_scan_triggered = false;

#if defined(CONFIG_ENABLE_PROVISIONING)
    // DO NOTHING
#elif defined(CONFIF_CLOUD_AZURE)
char DEVICE_CERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "[REDACTED]\n"
    "-----END CERTIFICATE-----";

char DEVICE_PVT_KEY[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "[REDACTED]\n"
    "-----END PRIVATE KEY-----";

char ROOT_CA_CERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "[REDACTED]\n"
    "-----END CERTIFICATE-----";
#else
char DEVICE_CERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "[REDACTED]\n"
    "-----END CERTIFICATE-----";

char DEVICE_PVT_KEY[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "[REDACTED]\n"
    "-----END PRIVATE KEY-----";

char ROOT_CA_CERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "[REDACTED]\n"
    "-----END CERTIFICATE-----";
#endif

static void log_free_heap(const char *when) {
#if defined(CONFIG_SYS_HEAP_RUNTIME_STATS)
    struct sys_memory_stats stats;

    if(malloc_runtime_stats_get(&stats) == 0) {
        LOG_INF("free heap after %s %u", when, (unsigned int) stats.free_bytes);
    }
#else
    ARG_UNUSED(when);
#endif
}

#if defined(CONFIG_ENABLE_PROVISIONING)
    // DO NOTHING
#else
/* Not called today: the call in cradle_iota_init() is commented out. */
static void __maybe_unused provision_manually(void) {
    LOG_INF("Provisioning Device");

#if defined(CONFIG_CLOUD_AZURE) || defined(CONFIG_CLOUD_AWS)
    struct net_if *iface = net_if_get_wifi_sta();
    struct net_linkaddr *link = (iface != NULL) ? net_if_get_link_addr(iface) : NULL;

    if(link == NULL || link->len != 6) {
        LOG_ERR("No MAC address");
        return;
    }

    char mac_string[13];
    const uint8_t *mac = link->addr;
    snprintf(mac_string, sizeof(mac_string), "%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2],
                mac[3], mac[4], mac[5]
    );

    LOG_INF("UDID = %s", mac_string);

    char *SS1_apssid = "EnC-4SS-";
    char temp_dvc_apssid[MAX_AP_SSID_LENGTH];
    memset(temp_dvc_apssid, '\0', sizeof(temp_dvc_apssid));
    memcpy(temp_dvc_apssid, SS1_apssid, strlen(SS1_apssid));
    strcat(temp_dvc_apssid, mac_string);

    LOG_INF("SSID = %s", temp_dvc_apssid);

    char temp_dvc_appass[MAX_AP_PASSWORD_LENGTH];
    memset(temp_dvc_appass, '\0', sizeof(temp_dvc_appass));

    for (int i = 0; i < 8; i++) {
        temp_dvc_appass[i] = mac_string[i];
    }

    LOG_INF("Password = %s", temp_dvc_appass);

    save_udid(mac_string, strlen(mac_string));
    save_apssid(temp_dvc_apssid, strlen(temp_dvc_apssid));
    save_appswd(temp_dvc_appass, strlen(temp_dvc_appass));

    save_fv_version(CONFIG_APP_PROJECT_VER, strlen(CONFIG_APP_PROJECT_VER));

    save_ca_cert(ROOT_CA_CERT, strlen(ROOT_CA_CERT));

    save_default_cert(DEVICE_CERT, strlen(DEVICE_CERT));
    save_default_pvt_key(DEVICE_PVT_KEY, strlen(DEVICE_PVT_KEY));
#else
    save_fv_version(CONFIG_APP_PROJECT_VER, strlen(CONFIG_APP_PROJECT_VER));

    save_udid("488090001", 10);

    save_ca_cert(ROOT_CA_CERT, strlen(ROOT_CA_CERT));
    save_default_cert(DEVICE_CERT, strlen(DEVICE_CERT));
    save_default_pvt_key(DEVICE_PVT_KEY, strlen(DEVICE_PVT_KEY));
#endif
}
#endif

bool check_dvc_for_provisioning(void) {

    init_file_system();

    bool dv_info_ret = false, fv_ret = false, certs_ret = false;
    dv_info_ret = iota_check_dvc_info();
    fv_ret      = iota_check_dvc_fv_version();
    certs_ret   = iota_check_mqtt_certs();

    if ((dv_info_ret == false) || (fv_ret == false) || (certs_ret == false)) {
        return false;
    }
    return true;
}

iota_err_t cradle_iota_init(void) {

    init_file_system();
    save_fv_version(CONFIG_APP_PROJECT_VER, strlen(CONFIG_APP_PROJECT_VER));

    /* Zephyr has already started the network and the Wi-Fi driver before
     * main(). Only check that the board really has Wi-Fi. */
    if(net_if_get_wifi_sta() == NULL) {
        LOG_ERR("No Wi-Fi interface");
        return IOTA_ERROR;
    }

    if (iota_wifi_manager_register() != IOTA_OK) {
        LOG_ERR("iota_wifi_manager_register error");
        return IOTA_ERROR;
    }

    cradle_system_init();
    iota_wifi_init();
    iota_mqtt_init();

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    // DO NOTHING
#else
    iota_udp_init();
#endif

    if (!check_dvc_for_provisioning()) {
#if defined(CONFIG_ENABLE_PROVISIONING)
        start_provisioning();
        wait_for_provisioning_over();
#else
        // provision_manually();
#endif
    }

    /***************************************
     * Replace the NVS APSSID HERE
     * Replace the UDID With MAC HERE
     * Remove  the UAT HERE
     * To Be Removed After the OTA
    ****************************************/

    /*****************************************/

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    iota_blufi_init();
#else
    iota_webserver_init();
#endif

#if defined(CONFIG_CLOUD_AZURE) || defined(CONFIG_CLOUD_AWS)
    iota_http_init();
#endif

    bool certs_ret = load_mqtt_config();
    if(certs_ret == true) {
        LOG_INF("Certs Bit True");
        set_certs_bit();
    } else {
        reset_certs_bit();
        LOG_ERR("Certs Bit false");
    }

    iota_check_dvc_uat();
    iota_check_dvc_ota_status();

    iota_check_dvc_wifi_credentials();

#if defined(CONFIG_CLOUD_AZURE)
    // DO NOTHING
#else
    init_dynamic_topic();
#endif

    mqtt_runtime_init();

    log_free_heap("cradle init");

    return IOTA_OK;
}

void blufi_scan_trigger(void){
    is_blufi_scan_triggered = true;
}

void cradle_start(void) {

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    // DO NOTHING
#else
    if(!(is_uat_present())) {
        iota_wifi_create_closed_ap(true);
        return;
    }
#endif

    if(!(is_wifi_credentials_present())) {
#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
        // DO NOTHING
#else
        iota_wifi_create_closed_ap(false);
#endif
        return;
    }

    char temp_wifi_ssid[MAX_WIFI_SSID_LENGTH + 1] = {'\0'};
    char temp_wifi_pswd[MAX_WIFI_PSWD_LENGTH + 1] = {'\0'};
    memset(temp_wifi_ssid, '\0', sizeof(temp_wifi_ssid));
    memset(temp_wifi_pswd, '\0', sizeof(temp_wifi_pswd));

    get_wifi_ssid(temp_wifi_ssid, sizeof(temp_wifi_ssid));
    get_wifi_pswd(temp_wifi_pswd, sizeof(temp_wifi_pswd));

    if ((strlen(temp_wifi_ssid) == 0) || (strlen(temp_wifi_pswd) == 0)) {
        LOG_ERR("Can't obtain wifi credentials");
#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
        // DO NOTHING
#else
        iota_wifi_create_closed_ap(false);
#endif
        return;
    }

    blufi_scan_trigger();
    connect_to_wifi(temp_wifi_ssid, temp_wifi_pswd);

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    // DO NOTHING
#else
    iota_wifi_create_closed_ap(false);
#endif

    log_free_heap("cradle start");
}
