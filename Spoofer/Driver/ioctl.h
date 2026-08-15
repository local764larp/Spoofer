#pragma once
#include "common.h"

NTSTATUS spoofer_create_device(PDRIVER_OBJECT driver);
VOID spoofer_delete_device(void);
NTSTATUS spoofer_dispatch_control(PDEVICE_OBJECT device, PIRP irp);