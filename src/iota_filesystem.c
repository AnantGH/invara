#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>

#include "iota_filesystem.h"

LOG_MODULE_REGISTER(IOTA_FS, LOG_LEVEL_INF);

#define IOTA_KEY_NAME_MAX_SIZE  16

#define IOTA_FULL_NAME_SIZE     (2 * IOTA_KEY_NAME_MAX_SIZE)


static int make_full_name(char full_name[IOTA_FULL_NAME_SIZE], const char *name_space, const char *key_name) {
    if(name_space == NULL || name_space[0] == '\0' || strlen(name_space) >= IOTA_KEY_NAME_MAX_SIZE ||
       key_name[0] == '\0' || strlen(key_name) >= IOTA_KEY_NAME_MAX_SIZE) {
        return -EINVAL;
    }

    snprintf(full_name, IOTA_FULL_NAME_SIZE, "%s/%s", name_space, key_name);
    return 0;
}

static int storage_set_str(const char *name_space, const char *key_name, const char *data) {
    char full_name[IOTA_FULL_NAME_SIZE];
    int err = make_full_name(full_name, name_space, key_name);

    if(err != 0) {
        return err;
    }
    return settings_save_one(full_name, data, strlen(data) + 1);
}

static int storage_get_str(const char *name_space, const char *key_name, char *data_buf, size_t len) {
    char full_name[IOTA_FULL_NAME_SIZE];
    int err = make_full_name(full_name, name_space, key_name);

    if(err != 0) {
        return err;
    }

    ssize_t stored_len = settings_get_val_len(full_name);
    if(stored_len <= 0) {
        return -ENOENT;
    }

    /* settings_load_one() would silently cut the value off, so check first. */
    if((size_t) stored_len > len) {
        return -ENOSPC;
    }

    ssize_t read_len = settings_load_one(full_name, data_buf, len);
    return (read_len == stored_len) ? 0 : -EIO;
}


int iota_init_filesystem(void) {
    return settings_subsys_init();
}

bool clear_key_space(const char *name_space, const char *key_name) {
    int err;
    if(key_name == NULL) {
        LOG_ERR("key_name NULL");
        return false;
    }

    char data[20];
    memset(data, '\0', sizeof(data));
    err = storage_set_str(name_space, key_name, data);
    if(err != 0) {
        LOG_ERR("clear Failed %s  err: %d", key_name, err);
        return false;
    }

    char bkey_name[20];
    memset(bkey_name, '\0', sizeof(bkey_name));
    memcpy(bkey_name, "b_", strlen("b_"));
    memcpy(bkey_name, key_name, strlen(key_name));

    err = storage_set_str(name_space, key_name, data);
    if(err != 0) {
        LOG_ERR("clear Failed %s  err: %d", bkey_name, err);
        return false;
    }

    return true;
}

bool save_data_in_key_name(const char *name_space, const char *key_name, char *data) {
    int err;
    if(key_name == NULL) {
        LOG_ERR("key_name NULL");
        return false;
    }

    err = storage_set_str(name_space, key_name, data); //Write in key
    if(err != 0) {
        LOG_ERR("key Open Failed [%s]len[%d] err: %d", key_name, (int) strlen(data), err);
        return false;
    }

    char bkey_name[20];
    memset(bkey_name, '\0', sizeof(bkey_name));
    memcpy(bkey_name, "b_", strlen("b_"));
    memcpy(bkey_name, key_name, strlen(key_name));

    err = storage_set_str(name_space, bkey_name, data);
    if(err != 0) {
        LOG_ERR("key Open Failed [%s]len[%d] err: %d", key_name, (int) strlen(data), err);
        return false;
    }

    return true;
}

bool get_data_from_key_name(const char *name_space, const char *key_name, char *data_buf, size_t len) {
    if(key_name == NULL) {
        LOG_ERR("key_name NULL");
        return false;
    }

    if(strlen(key_name)>(IOTA_KEY_NAME_MAX_SIZE - 1)) {
        LOG_ERR("key_name length is too high");
        return false;
    }

    int err;

    err = storage_get_str(name_space, key_name, data_buf, len);
    if (err == 0) {
        return true;
    }

    char bkey_name[IOTA_KEY_NAME_MAX_SIZE + 1]; //Open BackUp File
    memset(bkey_name, '\0', sizeof(bkey_name));
    memcpy(bkey_name, "b_", strlen("b_"));
    memcpy(bkey_name, key_name, strlen(bkey_name));

    err = storage_get_str(name_space, bkey_name, data_buf, len);
    if (err != 0) {
        return false;
    }

    err = storage_set_str(name_space, key_name, data_buf);
    if(err != 0) {
        LOG_ERR("restore Failed %s  err: %d", key_name, err);
        return false;
    }

    return true;
}

struct first_key {
    char name[SETTINGS_MAX_NAME_LEN + 1];
    bool found;
};

static int find_first_key_cb(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg, void *param) {
    struct first_key *first = param;

    ARG_UNUSED(len);
    ARG_UNUSED(read_cb);
    ARG_UNUSED(cb_arg);

    if(!first->found && key != NULL) {
        snprintf(first->name, sizeof(first->name), "%s", key);
        first->found = true;
    }
    return 0;
}


int clear_name_space(const char *name_space) {
    if(name_space == NULL || name_space[0] == '\0' || strlen(name_space) >= IOTA_KEY_NAME_MAX_SIZE) {
        LOG_ERR("namespace name not valid");
        return -EINVAL;
    }

    while (1) {
        struct first_key first = {0};
        char full_name[IOTA_KEY_NAME_MAX_SIZE + sizeof(first.name)];

        int err = settings_load_subtree_direct(name_space, find_first_key_cb, &first);
        if(err != 0) {
            LOG_ERR("namespace open Failed %s  err: %d", name_space, err);
            return err;
        }

        if(!first.found) {
            return 0;
        }

        snprintf(full_name, sizeof(full_name), "%s/%s", name_space, first.name);
        err = settings_delete(full_name);
        if(err != 0) {
            LOG_ERR("erase Failed %s  err: %d", full_name, err);
            return err;
        }
    }
}
