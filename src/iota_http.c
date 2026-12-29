#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/net/http/client.h>
#include <zephyr/net/http/parser_url.h>

#include <cJSON.h>

#include "iota_udp.h"
#include "iota_error.h"
#include "iota_encryption.h"
#include "iota_system_task.h"
#include "iota_data_manager.h"
#include "iota_wifi_manager.h"
#include "iota_application_data_manager.h"

LOG_MODULE_REGISTER(I_HTTP, LOG_LEVEL_INF);

/* Was an EventGroupHandle_t. Define it once with K_EVENT_DEFINE(system_event)
 * in the Zephyr version of iota_system_task.c. Needs CONFIG_EVENTS=y. */
extern struct k_event system_event;

#define HTTP_TASK_SIZE                  10240
#define HTTP_TASK_PRIORITY              K_PRIO_PREEMPT(7)
#define HTTP_TASK_DELAY                 2000

#define MAX_HTTP_ENCRYPTION_KEY_LENGTH  16
#define MAX_DATA_FROM_THE_HTTP_CALL     2600

#define HTTP_BUFFER_SIZE                1024
#define IOTA_HTTP_TIMEOUT               15000 // 15 Sec

#define SHA_BUFFER_LEN                  40
#define HTTP_PVT_CERT_KEY               "pvt"
#define HTTP_CERT_CRT_KEY               "cert"


#define IOTA_HTTP_CA_SEC_TAG            4201

static char iota_http_url[MAX_HTTP_URL_LENGTH]      = {'\0'};

static atomic_t http_busy;
K_SEM_DEFINE(http_start_sem, 0, 1);

static bool generate_decode_key(char *decode_key, uint16_t decode_key_len) {
    char temp_appswd[MAX_AP_PASSWORD_LENGTH + 1] = { '\0' };
    memset(temp_appswd, '\0', sizeof(temp_appswd));
    get_appswd(temp_appswd, sizeof(temp_appswd));

    if(strlen(temp_appswd) == 0) {
        LOG_ERR("appswd Is NULL");
        return false;
    }

    for(int i = 0; (i<(MAX_HTTP_ENCRYPTION_KEY_LENGTH)) && (i<strlen(temp_appswd)); i++) {
        decode_key[i] = temp_appswd[i];
    }

    LOG_INF("Key Generated %s", decode_key);
    return true;
}

struct iota_url {
    char host[MAX_HTTP_URL_LENGTH];
    char port[6];
    bool default_port;
    bool is_https;
    const char *path;       /* points into the original url */
};

static bool split_url(const char *url, struct iota_url *out) {
    struct http_parser_url u;

    http_parser_url_init(&u);
    if(http_parser_parse_url(url, strlen(url), 0, &u) != 0 ||
       !(u.field_set & BIT(UF_SCHEMA)) || !(u.field_set & BIT(UF_HOST))) {
        return false;
    }

    uint16_t schema_len = u.field_data[UF_SCHEMA].len;
    if(schema_len == 5 && strncasecmp(url, "https", 5) == 0) {
        out->is_https = true;
    } else if(schema_len == 4 && strncasecmp(url, "http", 4) == 0) {
        out->is_https = false;
    } else {
        return false;
    }

    uint16_t host_len = u.field_data[UF_HOST].len;
    if(host_len >= sizeof(out->host)) {
        return false;
    }
    memcpy(out->host, url + u.field_data[UF_HOST].off, host_len);
    out->host[host_len] = '\0';

    uint16_t default_port = out->is_https ? 443 : 80;
    uint16_t port = (u.field_set & BIT(UF_PORT)) ? u.port : default_port;
    out->default_port = (port == default_port);
    snprintf(out->port, sizeof(out->port), "%u", port);

    out->path = (u.field_set & BIT(UF_PATH)) ? url + u.field_data[UF_PATH].off : "/";
    return true;
}

/* Finds the server, connects and (for https) does the TLS handshake.
 * Returns the socket, or a negative number. */
static int open_connection(const struct iota_url *u) {
    struct zsock_addrinfo hints = {
        .ai_family = NET_AF_INET,
        .ai_socktype = NET_SOCK_STREAM,
    };
    struct zsock_addrinfo *addr = NULL;

    int err = zsock_getaddrinfo(u->host, u->port, &hints, &addr);
    if(err != 0 || addr == NULL) {
        LOG_ERR("DNS Failed for %s  err: %d", u->host, err);
        return -EHOSTUNREACH;
    }

    int sock = zsock_socket(addr->ai_family, NET_SOCK_STREAM,
                            u->is_https ? NET_IPPROTO_TLS_1_2 : NET_IPPROTO_TCP);
    if(sock < 0) {
        err = -errno;
        zsock_freeaddrinfo(addr);
        return err;
    }

    err = 0;
    if(u->is_https) {
        const sec_tag_t tags[] = { IOTA_HTTP_CA_SEC_TAG };
        const int verify = ZSOCK_TLS_PEER_VERIFY_REQUIRED;

        /* Which CA to trust, refuse a bad certificate, and check its name. */
        if(zsock_setsockopt(sock, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, tags, sizeof(tags)) != 0 ||
           zsock_setsockopt(sock, ZSOCK_SOL_TLS, ZSOCK_TLS_PEER_VERIFY, &verify, sizeof(verify)) != 0 ||
           zsock_setsockopt(sock, ZSOCK_SOL_TLS, ZSOCK_TLS_HOSTNAME, u->host, strlen(u->host) + 1) != 0) {
            err = -errno;
        }
    }

    if(err == 0 && zsock_connect(sock, addr->ai_addr, addr->ai_addrlen) != 0) {
        err = -errno;
    }

    zsock_freeaddrinfo(addr);
    if(err != 0) {
        zsock_close(sock);
        return err;
    }
    return sock;
}

/* Where http_reply_cb() puts the reply. */
struct http_rx {
    char *buf;
    uint16_t buf_len;
    int data_len;
    bool complete;
};

/* Zephyr calls this for every piece of the reply (was the esp_http_client_read() loop). */
static int http_reply_cb(struct http_response *rsp, enum http_final_call final_data, void *user_data) {
    struct http_rx *rx = user_data;

    ARG_UNUSED(final_data);

    for(int i = rx->data_len, j = 0;
        (j < (int) rsp->body_frag_len) && (i < rx->buf_len);
        i++, j++) {
        rx->buf[i] = rsp->body_frag_start[j];
    }
    rx->data_len += rsp->body_frag_len;

    if(rsp->message_complete) {
        LOG_INF("Http status %u", rsp->http_status_code);
        rx->complete = true;
    }
    return 0;
}

//Returns Lenth of the Data Rcvd From Http
static uint16_t http_call(char *url, char *encrypted_buf, uint16_t buffer_len) {
    if(url == NULL || buffer_len == 0) {
        LOG_ERR("http Call return");
        return 0;
    }

    if(strlen(url) == 0) {
        LOG_ERR("Url Is Zero");
        return 0;
    }

    LOG_INF("Http Url %s", url);

    struct iota_url parts;
    if(!split_url(url, &parts)) {
        LOG_ERR("Url not valid");
        return 0;
    }

    /******************** Device Mac ID ******************/
    char temp_id[MAX_AP_UDID_LENGTH + 1] = {'\0'};
    memset(temp_id, '\0', sizeof(temp_id));
    get_udid(temp_id, sizeof(temp_id));
    if(strlen(temp_id) == 0) {
        return 0;
    }

    /******************** GET CA CERT*********************/
    char *ca_cert = NULL;
    size_t crt_len = MAX_CA_CERT_LENGTH + 1;
    uint16_t ret_len = 0;
    int sock = -1;
    int err;

    ca_cert = (char*)calloc(crt_len, sizeof(char));
    if(ca_cert == NULL) {
        LOG_ERR("Ca Cert System Load Failed");
        return 0;
    }

    load_ca_cert(ca_cert, crt_len);
    if(strlen(ca_cert) == 0) {
        LOG_ERR("ca cert Len Null");
        free(ca_cert);
        return 0;
    }

    /* Zephyr keeps a pointer to ca_cert, not a copy: delete before free().
     * A PEM certificate must be given with its '\0'. */
    err = tls_credential_add(IOTA_HTTP_CA_SEC_TAG, TLS_CREDENTIAL_CA_CERTIFICATE,
                             ca_cert, strlen(ca_cert) + 1);
    if(err != 0) {
        LOG_ERR("CA cert add Failed %d", err);
        free(ca_cert);
        return 0;
    }

    sock = open_connection(&parts);
    if(sock < 0) {
        LOG_ERR("Failed to open HTTP connection: %d", sock);
        goto finish;
    }

    LOG_INF("mac %s", temp_id);
    char mac_header[sizeof("x-cradle-esp-sta-mac: \r\n") + MAX_AP_UDID_LENGTH];
    snprintf(mac_header, sizeof(mac_header), "x-cradle-esp-sta-mac: %s\r\n", temp_id);
    const char *headers[] = { mac_header, NULL };

    memset(encrypted_buf, '\0', buffer_len);
    uint8_t http_recv_data[HTTP_BUFFER_SIZE];
    struct http_rx rx = { .buf = encrypted_buf, .buf_len = buffer_len };
    struct http_request req = {
        .method = HTTP_GET,
        .url = parts.path,
        .host = parts.host,
        .port = parts.default_port ? NULL : parts.port,
        .protocol = "HTTP/1.1",
        .header_fields = headers,
        .response = http_reply_cb,
        .recv_buf = http_recv_data,
        .recv_buf_len = sizeof(http_recv_data),
    };

    err = http_client_req(sock, &req, IOTA_HTTP_TIMEOUT, &rx);
    if(err < 0 || !rx.complete) {
        LOG_ERR("Error: HTTP read error %d", err);
        goto finish;
    }

    LOG_INF("data Len %d", rx.data_len);
    ret_len = rx.data_len;

finish:
    if(sock >= 0) {
        zsock_close(sock);
    }
    tls_credential_delete(IOTA_HTTP_CA_SEC_TAG, TLS_CREDENTIAL_CA_CERTIFICATE);
    free(ca_cert);
    return ret_len;
}


static bool get_the_http_decrypted_buffer(char *encrypted_buf, uint16_t encrypted_buf_len,
                            char *decrypted_data, uint16_t decrypted_data_len){

    if(encrypted_buf == NULL || encrypted_buf_len == 0) {
        LOG_ERR("Blank encrypted_buf");
        return false;
    }
    /******************SHA HASH *************************/
    char sha_hash_buffer[SHA_BUFFER_LEN + 1] = {'\0'};
    memset(sha_hash_buffer, '\0', sizeof(sha_hash_buffer));

    for(int i = 0; i<SHA_BUFFER_LEN; i++) {
        sha_hash_buffer[i] = encrypted_buf[i];
    }

    int j = 0;
    for(int i = SHA_BUFFER_LEN; i<encrypted_buf_len; i++) {
        encrypted_buf[j] = encrypted_buf[i];
        j++;
    }

    for(int i = encrypted_buf_len - SHA_BUFFER_LEN; i<encrypted_buf_len; i++) {
        encrypted_buf[i] = '\0';
    }
    encrypted_buf_len = encrypted_buf_len - SHA_BUFFER_LEN;

    /*****************DECODE KEY ****************************/
    char decode_key[MAX_HTTP_ENCRYPTION_KEY_LENGTH + 1];
    memset(decode_key, '\0', sizeof(decode_key));

    if(!generate_decode_key(decode_key, sizeof(decode_key))) {
        LOG_ERR("decode Key Load Failed");
        return false;
    }

    /***************** DECRYPT DATA*************************/
    memset(decrypted_data, '\0', decrypted_data_len);
    int decoded_data_size = get_decrypted_message(
                decode_key, encrypted_buf, encrypted_buf_len,
                decrypted_data, decrypted_data_len
            );

    if (decoded_data_size == 0) {
        return false;
    }
    return true;
}


static bool get_and_save_http_pvt_key(char *encrypted_buf, uint16_t *encrypted_buf_len) {

    if((*encrypted_buf_len) <MAX_DATA_FROM_THE_HTTP_CALL) {
        LOG_ERR("buffer Size Too Low");
        return false;
    }

    char *pvt_key_append = "&type=1";
    char temp_url[MAX_HTTP_URL_LENGTH] ={'\0'};
    memset(temp_url, '\0', sizeof(temp_url));
    strncpy(temp_url, iota_http_url, strlen(iota_http_url));
    strcat(temp_url, pvt_key_append);

    int http_data_len = http_call(temp_url, encrypted_buf, MAX_DATA_FROM_THE_HTTP_CALL);

    if(http_data_len == 0) {
        LOG_ERR("Http Data Len NULL");
        return false;
    }

    (*encrypted_buf_len) = http_data_len;
    char *decrypted_data = NULL;
    uint16_t deccrypted_buf_len = MAX_DATA_FROM_THE_HTTP_CALL;

    decrypted_data = (char *)calloc(deccrypted_buf_len, sizeof(char));
    if (decrypted_data == NULL) {
        LOG_ERR("calloc Failed in decyprt buffer");
        return false;
    }

    memset(decrypted_data, '\0', deccrypted_buf_len);

    bool ret = get_the_http_decrypted_buffer(encrypted_buf, http_data_len,
                                        decrypted_data, deccrypted_buf_len);
    if(ret == false) {
        free(decrypted_data);
        LOG_ERR("decryption Failed");
        return false;
    }
    LOG_INF("decoded: %s", decrypted_data);
    cJSON *json_data = cJSON_Parse(decrypted_data);
    if (json_data == NULL) {
        free(decrypted_data);
        LOG_ERR("JSON Parsing Err '%s'", cJSON_GetErrorPtr());
        return false;
    }

    free(decrypted_data);
    //Parse Json Here.....
    if(cJSON_GetObjectItem(json_data, HTTP_PVT_CERT_KEY) == NULL) {
        LOG_ERR("PVT Key Miss NOT Present");
        cJSON_Delete(json_data);
        return false;
    }

    char *pvt_key  = cJSON_GetObjectItem(json_data, HTTP_PVT_CERT_KEY) -> valuestring;

    if(strlen(pvt_key) == 0) {
        LOG_ERR("certs Null");
        cJSON_Delete(json_data);
        return false;
    }

    bool pvt_ret = save_app_pvt_key(pvt_key, strlen(pvt_key));
    cJSON_Delete(json_data);

    if(!pvt_ret) {
        LOG_ERR("Certs Save Failed");
        return false;
    }

    return true;
}

static bool get_and_save_http_cert_key(char *encrypted_buf, uint16_t *encrypted_buf_len) {

    if((*encrypted_buf_len) <MAX_DATA_FROM_THE_HTTP_CALL) {
        LOG_ERR("buffer Size Too Low");
        return false;
    }

    char *cert_key_append = "&type=2";
    char temp_url[MAX_HTTP_URL_LENGTH] = {'\0'};
    memset(temp_url, '\0', sizeof(temp_url));
    strncpy(temp_url, iota_http_url, strlen(iota_http_url));
    strcat(temp_url, cert_key_append);

    int http_data_len = http_call(temp_url, encrypted_buf, MAX_DATA_FROM_THE_HTTP_CALL);

    if(http_data_len == 0) {
        LOG_ERR("HTTP DATA NULL");
        return false;
    }

    (*encrypted_buf_len) = http_data_len;

    char *decrypted_data = NULL;
    uint16_t deccrypted_buf_len = MAX_DATA_FROM_THE_HTTP_CALL;

    decrypted_data = (char *)calloc(deccrypted_buf_len, sizeof(char));
    if (decrypted_data == NULL) {
        LOG_ERR("calloc Failed in decyprt buffer");
        return false;
    }

    memset(decrypted_data, '\0', deccrypted_buf_len);

    bool ret = get_the_http_decrypted_buffer(encrypted_buf, http_data_len,
                                        decrypted_data, deccrypted_buf_len);

    if(ret == false) {
        free(decrypted_data);
        LOG_ERR("decryption Failed");
        return false;
    }
    LOG_INF("decoded: %s", decrypted_data);
    cJSON *json_data = cJSON_Parse(decrypted_data);
    if (json_data == NULL) {
        free(decrypted_data);
        LOG_ERR("JSON Parsing Err '%s'", cJSON_GetErrorPtr());
        return false;
    }

    free(decrypted_data);
    //Parse Json Here.....
    if(cJSON_GetObjectItem(json_data, HTTP_CERT_CRT_KEY) == NULL) {
        LOG_ERR("PVT Key Miss NOT Present");
        cJSON_Delete(json_data);
        return false;
    }

    char *crt_key  = cJSON_GetObjectItem(json_data, HTTP_CERT_CRT_KEY) -> valuestring;

    if(strlen(crt_key) == 0) {
        LOG_ERR("certs Null");
        return false;
    }

    bool crt_ret = save_app_cert(crt_key, strlen(crt_key));
    cJSON_Delete(json_data);

    if(!crt_ret) {
        LOG_ERR("CRT Certs Save Failed");
        return false;
    }
    return true;
}

/* The work of the old http_call_task() */
static void http_download_certs(void) {
    LOG_INF("http_call_task waiting for wifi connected bit");
    k_event_wait_all(&system_event, WIFI_CONNECTED_BIT, false, K_FOREVER);
    LOG_INF("Url Rcvd"); //Allocated Buffer For Certs and All .....

    char *http_encrypted_data = NULL;
    uint16_t encrypted_buf_len = MAX_DATA_FROM_THE_HTTP_CALL;
    bool pvt_ret = false;
    bool cert_ret = false;
    int  http_retry_count = 0;

    /******************** APPENDING HTTP URL *******************************/
    if(strlen(iota_http_url) == 0) {
        LOG_ERR("Url NULL");
        return;
    }

    http_encrypted_data = (char *)calloc(encrypted_buf_len, sizeof(char));
    if (http_encrypted_data == NULL) {
        LOG_ERR("calloc Failed in Encryption");
        return;
    }

    while(http_retry_count<2) {
        k_msleep(HTTP_TASK_DELAY);
        encrypted_buf_len  = MAX_DATA_FROM_THE_HTTP_CALL;

        memset(http_encrypted_data, '\0', encrypted_buf_len);
        pvt_ret = get_and_save_http_pvt_key(http_encrypted_data, &encrypted_buf_len);

        if(pvt_ret == true) {
            break;
        }
        http_retry_count++;
    }

    if(pvt_ret == false) {
        LOG_ERR("pvt Key Failed");
        goto http_last;
    }

    http_retry_count = 0;

    while(http_retry_count<2) {
        k_msleep(HTTP_TASK_DELAY);
        encrypted_buf_len  = MAX_DATA_FROM_THE_HTTP_CALL;

        memset(http_encrypted_data, '\0', encrypted_buf_len);
        cert_ret = get_and_save_http_cert_key(http_encrypted_data, &encrypted_buf_len);

        if(cert_ret == true) {
            break;
        }
        http_retry_count++;
    }

    if(pvt_ret == true && cert_ret == true) {
        LOG_INF("Mqtt Certs Saved");
        k_event_post(&system_event, SYSTEM_CERTS_BIT);
    }

http_last:
    free(http_encrypted_data);
}


static void http_call_thread(void *p1, void *p2, void *p3) {
    ARG_UNUSED(p1);
    ARG_UNUSED(p2);
    ARG_UNUSED(p3);

    while (1) {
        k_sem_take(&http_start_sem, K_FOREVER);
        http_download_certs();
        LOG_INF("http download finished");
        atomic_clear(&http_busy);
    }
}

K_THREAD_DEFINE(http_tsk, HTTP_TASK_SIZE, http_call_thread,
                NULL, NULL, NULL, HTTP_TASK_PRIORITY, 0, 0);

/* Replaces initiate_http_task(). broker_url may be NULL. */
static void start_http_download(const char *cert_url, char *broker_url) {
    /* Claim the thread before touching iota_http_url, which it reads. */
    if(!atomic_cas(&http_busy, 0, 1)) {
        LOG_ERR("Http Call In Progress");
        return;
    }

    if(broker_url != NULL) {
        update_broker_url(broker_url, strlen(broker_url));
    }
    memset(iota_http_url, '\0', sizeof(iota_http_url));
    memcpy(iota_http_url, cert_url, strlen(cert_url));
    k_sem_give(&http_start_sem);
}

#if defined(CONFIG_CLOUD_AZURE) || defined(CONFIG_CLOUD_AWS)
static void http_udp_data_receive_call_back(udp_wifi_evt_call_back_data_t *http_data) {

    LOG_INF("http_udp_data_receive_call_back");
    if(http_data == NULL) {
        LOG_ERR("Udp http Data Null");
        return;
    }

    cJSON *json_data = cJSON_Parse(http_data->udp_data);
    if(json_data == NULL) {
        LOG_ERR("Json Parse Failed");
        return;
    }

    if(cJSON_GetObjectItem(json_data, IOTFY_PARAM_UAT_KEY) == NULL) {
        LOG_ERR("UAT NOT Present");
        cJSON_Delete(json_data);
        return;
    }

    if(cJSON_GetObjectItem(json_data, IOTFY_PARAM_MESSAGE_UDID_KEY) == NULL) {
        LOG_ERR("UDID NOT Present");
        cJSON_Delete(json_data);
        return;
    }

    if(cJSON_GetObjectItem(json_data, IOTFY_PARAM_BROKER_URL_KEY) == NULL) {
        LOG_ERR("BRK URL NOT Present");
        cJSON_Delete(json_data);
        return;
    }

    if(cJSON_GetObjectItem(json_data, IOTFY_PARAM_CERTS_URL_KEY) == NULL) {
        LOG_ERR("HTTP URL NOT Present");
        cJSON_Delete(json_data);
        return;
    }

    char *uat        = NULL;
    char *broker_url = NULL;
    char *http_url   = NULL;
    char *udid       = NULL;

    uat        = cJSON_GetObjectItem(json_data, IOTFY_PARAM_UAT_KEY)->valuestring;
    udid       = cJSON_GetObjectItem(json_data, IOTFY_PARAM_MESSAGE_UDID_KEY)->valuestring;
    broker_url = cJSON_GetObjectItem(json_data, IOTFY_PARAM_BROKER_URL_KEY) -> valuestring;
    http_url   = cJSON_GetObjectItem(json_data, IOTFY_PARAM_CERTS_URL_KEY) -> valuestring;

    //Check UAT , MAC ID..
    char temp_uat[MAX_USER_TOKEN_LENGTH + 1] = {'\0'};
    memset(temp_uat, '\0', sizeof(temp_uat));
    get_user_access_token(temp_uat, sizeof(temp_uat));

    if(strlen(temp_uat) == 0) {
        LOG_ERR("Uat Is NULL");
        cJSON_Delete(json_data);
        return;
    }

    if(strncmp(temp_uat, uat, strlen(temp_uat))!= 0) {
        LOG_ERR("UAT Mis-Match");
        cJSON_Delete(json_data);
        return;
    }

    char temp_id[MAX_AP_UDID_LENGTH + 1] = {'\0'};
    memset(temp_id, '\0', sizeof(temp_id));
    get_udid(temp_id, sizeof(temp_id));
    if(strlen(temp_id) == 0) {
        cJSON_Delete(json_data);
        return;
    }

    if(strncmp(temp_id, udid, strlen(temp_id))!= 0) {
        LOG_ERR("udid Mismatch");
        cJSON_Delete(json_data);
        return;
    }

    if(strlen(broker_url) == 0 || strlen(http_url) == 0) {
        LOG_ERR("URL PARAMS NULL");
        return;
    }

    start_http_download(http_url, broker_url);

    cJSON_Delete(json_data);
}
#endif

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)   /* TODO: your Zephyr BLE Kconfig symbol */
static void http_blufi_data_receive_call_back(t_cnt_type *http_blufi_data){

    LOG_INF("Enter in http_blufi_data_receive_call_back function");
    if(http_blufi_data == NULL) {
        LOG_ERR("Blufi http Data Null");
        return;
    }

    if(strlen(http_blufi_data->cnt_brk_url) == 0 || strlen(http_blufi_data->cnt_cert_url) == 0) {
        LOG_ERR("BLUFI URL PARAMS NULL");
        return;
    }

    start_http_download(http_blufi_data->cnt_cert_url, http_blufi_data->cnt_brk_url);
}
#else
static void http_ws_data_receive_call_back(char *cert_url) {
    LOG_INF("http_ws_data_receive_call_back");

    if(cert_url == NULL) {
        return;
    }

    start_http_download(cert_url, NULL);
}
#endif

void iota_http_init(void) {
#if defined(CONFIG_CLOUD_AZURE) || defined(CONFIG_CLOUD_AWS)
    iota_udp_http_call_back_register(http_udp_data_receive_call_back);
#endif

#if defined(CONFIG_BT_NIMBLE_BLUFI_ENABLE)
    iota_blufi_http_call_back_register(http_blufi_data_receive_call_back);
#else
    iota_ws_http_call_back_register(http_ws_data_receive_call_back);
#endif
}

void set_certs_bit(void) {
    k_event_post(&system_event, SYSTEM_CERTS_BIT);
}

void reset_certs_bit(void) {
    k_event_clear(&system_event, SYSTEM_CERTS_BIT);
}
