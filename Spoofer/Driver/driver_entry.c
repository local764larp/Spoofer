#include "common.h"
#include "ioctl.h"

SPOOF_CONFIG g_cfg = {0};
PFLT_FILTER g_filter = NULL;
PDEVICE_OBJECT g_control_device = NULL;
LARGE_INTEGER g_cookie_registry = {0};

VOID driver_unload(PDRIVER_OBJECT driver) {
    (void)driver;
    spoofer_unregister_registry();
    spoofer_unregister_minifilter();
    spoofer_delete_device();
}

NTSTATUS driver_entry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    (void)registry_path;

    NTSTATUS status = spoofer_generate_defaults(&g_cfg);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = spoofer_create_device(driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = spoofer_register_minifilter(driver);
    if (!NT_SUCCESS(status)) {
        spoofer_delete_device();
        return status;
    }

    status = spoofer_register_registry(driver);
    if (!NT_SUCCESS(status)) {
        spoofer_unregister_minifilter();
        spoofer_delete_device();
        return status;
    }

    driver->DriverUnload = driver_unload;
    return STATUS_SUCCESS;
}