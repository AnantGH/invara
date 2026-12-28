#ifndef __IOTA_ENCRYPTION_H
#define __IOTA_ENCRYPTION_H

#include <stddef.h>
#include <stdint.h>

#define AES_KEY_SIZE_BYTES 16
uint8_t get_random_byte(void);
char* get_encrypted_message(char* key, char* input, size_t input_size, size_t *max_output_size);
int get_decrypted_message(char* key, char* input, size_t input_size, char* output, size_t max_output_size);

#endif
