#ifndef __IOTA_INIT_H
#define __IOTA_INIT_H

#include <stdbool.h>

#include "iota_error.h"

void	   cradle_start(void);
bool check_dvc_for_provisioning(void);
iota_err_t cradle_iota_init(void);

#endif
