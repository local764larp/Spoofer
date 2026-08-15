#pragma once
#include <ntddk.h>
#include <fltKernel.h>
#include <ntstrsafe.h>
#include <ntdddisk.h>
#include <ntddvol.h>
#include <devioctl.h>
#include <ntddndis.h>
#include <mountdev.h>
#include <wdmguid.h>
#include <initguid.h>

#define SPOOF_TAG 'sprC'
#define SPOOF_DEVICE_NAME L"\\Device\\CronusSpoofer"
#define SPOOF_DOS_NAME L"\\DosDevices\\CronusSpoofer"

#define IOCTL_SPOOF_SET_CONFIG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_CLEAR_CONFIG CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _SPOOF_CONFIG {
    WCHAR disk_serial[256];
    ULONG volume_serial;
    UCHAR mac[6];
    WCHAR machine_guid[64];
    WCHAR system_uuid[128];
    WCHAR system_serial[128];
    WCHAR baseboard_serial[128];
    WCHAR bios_serial[128];
    WCHAR chassis_serial[128];
    WCHAR asset_tag[128];
    WCHAR system_manufacturer[128];
    WCHAR system_product[128];
    WCHAR processor_id[64];
    WCHAR processor_name[128];
    WCHAR ram_part[128];
    WCHAR gpu_id[128];
    WCHAR monitor_serial[128];
} SPOOF_CONFIG, *PSPOOF_CONFIG;

extern SPOOF_CONFIG g_cfg;
extern PFLT_FILTER g_filter;
extern PDEVICE_OBJECT g_control_device;

NTSTATUS spoofer_generate_defaults(PSPOOF_CONFIG cfg);
NTSTATUS spoofer_register_minifilter(PDRIVER_OBJECT driver);
NTSTATUS spoofer_unregister_minifilter(void);
NTSTATUS spoofer_register_registry(PDRIVER_OBJECT driver);
NTSTATUS spoofer_unregister_registry(void);