#include "common.h"
#include "ioctl.h"

NTSTATUS spoofer_generate_defaults(PSPOOF_CONFIG cfg) {
    if (cfg == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(cfg, sizeof(*cfg));

    LARGE_INTEGER seed;
    KeQuerySystemTime(&seed);
    ULONG seed32 = (ULONG)(seed.LowPart ^ seed.HighPart);
    RtlRandomEx(&seed32);

    RtlStringCchPrintfW(cfg->disk_serial, ARRAYSIZE(cfg->disk_serial), L"WD-WMATV%08u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->machine_guid, ARRAYSIZE(cfg->machine_guid), L"%08x-%04x-%04x-%04x-%08x%08x",
                        RtlRandomEx(&seed32), RtlRandomEx(&seed32) & 0xFFFF,
                        RtlRandomEx(&seed32) & 0xFFFF, RtlRandomEx(&seed32) & 0xFFFF,
                        RtlRandomEx(&seed32), RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->system_uuid, ARRAYSIZE(cfg->system_uuid), L"%08X-%04X-%04X-%04X-%08X%08X",
                        RtlRandomEx(&seed32), RtlRandomEx(&seed32) & 0xFFFF,
                        RtlRandomEx(&seed32) & 0xFFFF, RtlRandomEx(&seed32) & 0xFFFF,
                        RtlRandomEx(&seed32), RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->system_serial, ARRAYSIZE(cfg->system_serial), L"SN%016u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->baseboard_serial, ARRAYSIZE(cfg->baseboard_serial), L"BBS%016u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->bios_serial, ARRAYSIZE(cfg->bios_serial), L"BIOS%016u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->chassis_serial, ARRAYSIZE(cfg->chassis_serial), L"CHS%016u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->asset_tag, ARRAYSIZE(cfg->asset_tag), L"AST%016u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->system_manufacturer, ARRAYSIZE(cfg->system_manufacturer), L"Chronos Industries");
    RtlStringCchPrintfW(cfg->system_product, ARRAYSIZE(cfg->system_product), L"Titan X9000");
    RtlStringCchPrintfW(cfg->processor_id, ARRAYSIZE(cfg->processor_id), L"178BFBFF%08X", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->processor_name, ARRAYSIZE(cfg->processor_name), L"Chronos Ryzen 9999X 24-Core");
    RtlStringCchPrintfW(cfg->ram_part, ARRAYSIZE(cfg->ram_part), L"CRONOS_DDR5_%08u", RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->gpu_id, ARRAYSIZE(cfg->gpu_id), L"PCI\\VEN_1002&DEV_%04X&SUBSYS_%08X", RtlRandomEx(&seed32) & 0xFFFF, RtlRandomEx(&seed32));
    RtlStringCchPrintfW(cfg->monitor_serial, ARRAYSIZE(cfg->monitor_serial), L"MON%016u", RtlRandomEx(&seed32));
    cfg->volume_serial = RtlRandomEx(&seed32) | 0x80000000;
    cfg->mac[0] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[1] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[2] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[3] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[4] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[5] = (UCHAR)(RtlRandomEx(&seed32) & 0xFF);
    cfg->mac[0] = (UCHAR)(cfg->mac[0] & 0xFE);

    return STATUS_SUCCESS;
}

NTSTATUS spoofer_create_device(PDRIVER_OBJECT driver) {
    UNICODE_STRING dev_name = RTL_CONSTANT_STRING(SPOOF_DEVICE_NAME);
    UNICODE_STRING dos_name = RTL_CONSTANT_STRING(SPOOF_DOS_NAME);

    NTSTATUS status = IoCreateDevice(driver, 0, &dev_name, FILE_DEVICE_UNKNOWN,
                                     FILE_DEVICE_SECURE_OPEN, FALSE, &g_control_device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&dos_name, &dev_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_control_device);
        g_control_device = NULL;
        return status;
    }

    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
        driver->MajorFunction[i] = spoofer_dispatch_control;
    }

    return STATUS_SUCCESS;
}

VOID spoofer_delete_device(void) {
    if (g_control_device != NULL) {
        UNICODE_STRING dos_name = RTL_CONSTANT_STRING(SPOOF_DOS_NAME);
        IoDeleteSymbolicLink(&dos_name);
        IoDeleteDevice(g_control_device);
        g_control_device = NULL;
    }
}

NTSTATUS spoofer_dispatch_control(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR bytes = 0;

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_SPOOF_SET_CONFIG: {
            if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(SPOOF_CONFIG)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            PSPOOF_CONFIG cfg = (PSPOOF_CONFIG)irp->AssociatedIrp.SystemBuffer;
            if (cfg == NULL) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            RtlCopyMemory(&g_cfg, cfg, sizeof(g_cfg));
            bytes = sizeof(g_cfg);
            break;
        }
        case IOCTL_SPOOF_CLEAR_CONFIG: {
            spoofer_generate_defaults(&g_cfg);
            bytes = sizeof(g_cfg);
            break;
        }
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}