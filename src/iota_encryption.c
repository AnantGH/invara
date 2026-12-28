#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>

#include <psa/crypto.h>
#include <mbedtls/base64.h>

#include "iota_encryption.h"

LOG_MODULE_REGISTER(iota_encryption, LOG_LEVEL_INF);

#define IOTA_AES_ALG    PSA_ALG_CBC_NO_PADDING

static psa_status_t load_aes_key(const char *key, psa_key_usage_t usage, psa_key_id_t *key_id) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, AES_KEY_SIZE_BYTES * 8);
    psa_set_key_algorithm(&attr, IOTA_AES_ALG);
    psa_set_key_usage_flags(&attr, usage);

    return psa_import_key(&attr, (const uint8_t *) key, AES_KEY_SIZE_BYTES, key_id);
}

uint8_t get_random_byte(void) {
    uint8_t random_byte = 0;

    if (sys_csrand_get(&random_byte, sizeof(random_byte)) != 0) {
        LOG_ERR("Random number generator failed");
    }
    return random_byte;
}

char* get_encrypted_message(char* key, char* input, size_t input_size, size_t *max_output_size) {
    psa_key_id_t key_id;
    size_t encrypted_len = 0;
    size_t encode_len;

    psa_status_t status = load_aes_key(key, PSA_KEY_USAGE_ENCRYPT, &key_id);
    if (status != PSA_SUCCESS) {
        LOG_ERR("Unable to set encryption key. Error = %d", (int) status);
        *max_output_size = 0;
        return NULL;
    }

    /* 16 bytes for the IV + the input, filled up with zeros to whole blocks */
    uint16_t corrected_size = ((input_size/16) + 2)* 16;

    char *data_for_encryption = NULL;
    data_for_encryption = (char*) calloc(corrected_size, sizeof(char));
    if(data_for_encryption == NULL) {
        LOG_ERR("memory alloc Failed at encrytion buffer");
        psa_destroy_key(key_id);
        *max_output_size = 0;
        return NULL;
    }

    for(uint16_t i = 16; i < (input_size+16); i++) {
        data_for_encryption[i] = input[i-16];
    }

    char *encrypted_buf =  NULL;
    encrypted_buf = (char*)calloc(corrected_size, sizeof(char));
    if(encrypted_buf == NULL) {
        LOG_ERR("memory alloc Failed at encrytion buffer");
        psa_destroy_key(key_id);
        *max_output_size = 0;
        return NULL;
    }

    /*
     * psa_cipher_encrypt() makes a random IV itself and writes it to the first
     * 16 bytes of the output. The original encrypted 16 zero bytes there, which
     * also gave 16 random-looking bytes that the receiver uses as the IV.
     * The receiver can't tell the difference.
     */
    status = psa_cipher_encrypt(key_id, IOTA_AES_ALG,
                                (const uint8_t *) data_for_encryption + 16, corrected_size - 16,
                                (uint8_t *) encrypted_buf, corrected_size, &encrypted_len);
    psa_destroy_key(key_id);

    free(data_for_encryption);

    if (status != PSA_SUCCESS) {
        LOG_ERR("Unable to perform encryption. Error = %d", (int) status);
        *max_output_size = 0;
        return NULL;
    }

    int ret = mbedtls_base64_encode(NULL, 0, &encode_len, (unsigned char*) encrypted_buf, corrected_size);
    if(encode_len == 0) {
        LOG_ERR("Unable to get input data. Error = %d", ret);
        *max_output_size = 0;
        return NULL;
    }

    size_t encode_buf_len = encode_len + 20;
    char *b64_encoded_buf = calloc(encode_buf_len, sizeof(uint8_t));
    if(b64_encoded_buf == NULL) {
        LOG_ERR("Allocation Buf Failed Error");
        *max_output_size = 0;
        return NULL;
    }

    size_t writtenBytes = 0;
    ret = mbedtls_base64_encode((unsigned char*) b64_encoded_buf, encode_len, &writtenBytes, (unsigned char*) encrypted_buf, corrected_size);

    free(encrypted_buf);

    if (ret != 0) {
        LOG_ERR("Unable to encode input data. Error = %d", ret);
        *max_output_size = 0;
        free(b64_encoded_buf);
        return NULL;
    }

    *max_output_size = writtenBytes;
    return b64_encoded_buf;
}

int get_decrypted_message(char* key, char* input, size_t input_size, char* output, size_t max_output_size) {

    if (input_size < 24) {
        LOG_ERR("Input size less than minimum expected");
        return 0;
    }

    if (input_size % 4 != 0) {
        LOG_ERR("Not a valid base64 encoded input");
        return 0;
    }

    psa_key_id_t key_id;
    size_t output_len = 0;
    size_t decoded_len;

    memset(output, '\0', max_output_size);

    int ret = mbedtls_base64_decode(NULL, 0, &decoded_len, (unsigned char*) input, input_size);
    if(decoded_len == 0) {
        LOG_ERR("Unable to get input data. Error = %d", ret);
        return 0;
    }

    size_t decode_buf_len = decoded_len + 20;
    LOG_INF("decoded_len %d", (int) decode_buf_len);

    char *b64_decoded_buf = calloc(decode_buf_len, sizeof(uint8_t));
    if(b64_decoded_buf == NULL) {
        LOG_ERR("calloc Failed");
        return 0;
    }

    ret = mbedtls_base64_decode((unsigned char*) b64_decoded_buf, decode_buf_len, &decoded_len, (unsigned char*) input, input_size);
    if (ret != 0) {
        LOG_ERR("Unable to decode input data. Error = %d", ret);
        return 0;
    }

    uint32_t cipher_size = decoded_len - 16;

    psa_status_t status = load_aes_key(key, PSA_KEY_USAGE_DECRYPT, &key_id);
    if (status != PSA_SUCCESS) {
        free(b64_decoded_buf);
        LOG_ERR("Unable to set decryption key. Error = %d", (int) status);
        return 0;
    }

    /* Takes the IV from the first 16 bytes by itself. Unlike the ESP32 call,
     * it returns an error if the result doesn't fit in max_output_size. */
    status = psa_cipher_decrypt(key_id, IOTA_AES_ALG,
                                (const uint8_t *) b64_decoded_buf, decoded_len,
                                (uint8_t *) output, max_output_size, &output_len);
    psa_destroy_key(key_id);
    free(b64_decoded_buf);

    if (status != PSA_SUCCESS) {
        LOG_ERR("Unable to decrypt data. Error = %d", (int) status);
        return 0;
    }

    // Check if padding exists
    bool padding_exists = true;
    uint8_t pad_value = (uint8_t) output[cipher_size - 1];
    for(uint32_t i = cipher_size-1; i>= cipher_size - pad_value; i--) {
        uint8_t raw_byte = (uint8_t) output[i];
        if (raw_byte!= pad_value) {
            padding_exists = false;
            break;
        }
    }

    if (!padding_exists) {
        pad_value = 0;
    }

    return cipher_size - pad_value;
}
