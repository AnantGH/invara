#ifndef __IOTA_FILESYSTEM_H
#define __IOTA_FILESYSTEM_H

#include <stdbool.h>
#include <stddef.h>

/* These two return 0 on success and a negative number on failure. */
int iota_init_filesystem(void);
int clear_name_space(const char *name_space);
bool clear_key_space(const char *name_space, const char *key_name);
bool save_data_in_key_name(const char *name_space, const char *key_name, char *data);
bool get_data_from_key_name(const char *name_space, const char *key_name, char *data_buf, size_t len);

#endif
