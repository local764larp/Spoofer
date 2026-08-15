#include "common.h"

NTSTATUS registry_callback(PVOID context, PVOID arg1, PVOID arg2) {
    (void)context;
    (void)arg2;

    REG_NOTIFY_CLASS notify_class = (REG_NOTIFY_CLASS)(ULONG_PTR)arg1;
    if (notify_class == RegNtPreQueryValueKey || notify_class == RegNtPreQueryMultipleValueKey) {
        return STATUS_SUCCESS;
    }
    return STATUS_SUCCESS;
}

NTSTATUS spoofer_register_registry(PDRIVER_OBJECT driver) {
    (void)driver;
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"360000.001");
    return CmRegisterCallbackEx(registry_callback, &altitude, driver, NULL, &g_cookie_registry, NULL);
}

NTSTATUS spoofer_unregister_registry(void) {
    if (g_cookie_registry.QuadPart != 0) {
        CmUnRegisterCallback(g_cookie_registry);
        g_cookie_registry.QuadPart = 0;
    }
    return STATUS_SUCCESS;
}