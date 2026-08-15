#include "common.h"

NTSTATUS instance_setup(PCFLT_RELATED_OBJECTS objects, FLT_INSTANCE_SETUP_FLAGS flags,
                        DEVICE_TYPE volume_type, FLT_FILESYSTEM_TYPE fs_type) {
    (void)objects;
    (void)flags;
    (void)volume_type;
    (void)fs_type;
    return STATUS_SUCCESS;
}

NTSTATUS instance_query_teardown(PCFLT_RELATED_OBJECTS objects, FLT_INSTANCE_QUERY_TEARDOWN_FLAGS flags) {
    (void)objects;
    (void)flags;
    return STATUS_SUCCESS;
}

VOID filter_unload(FLT_FILTER_UNLOAD_FLAGS flags) {
    (void)flags;
}

void patch_storage_descriptor(PUCHAR buffer, ULONG length) {
    if (length < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        return;
    }

    PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buffer;
    if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset + 2 > length) {
        return;
    }

    PWCHAR target = (PWCHAR)(buffer + desc->SerialNumberOffset);
    ULONG remaining = (ULONG)(length - desc->SerialNumberOffset);

    if (remaining >= wcslen(g_cfg.disk_serial) * sizeof(WCHAR) + sizeof(WCHAR)) {
        RtlStringCchCopyW(target, remaining / sizeof(WCHAR), g_cfg.disk_serial);
    }
}

void patch_volume_serial(PUCHAR buffer, ULONG length) {
    if (length < sizeof(FILE_FS_VOLUME_INFORMATION)) {
        return;
    }

    PFILE_FS_VOLUME_INFORMATION info = (PFILE_FS_VOLUME_INFORMATION)buffer;
    info->VolumeSerialNumber = g_cfg.volume_serial;
}

FLT_POSTOP_CALLBACK_STATUS device_control_postop(PFLT_CALLBACK_DATA data,
                                                 PCFLT_RELATED_OBJECTS objects,
                                                 PVOID completion_context,
                                                 FLT_POST_OPERATION_FLAGS flags) {
    (void)objects;
    (void)completion_context;
    (void)flags;

    if (data->Iopb->MajorFunction != IRP_MJ_DEVICE_CONTROL &&
        data->Iopb->MajorFunction != IRP_MJ_INTERNAL_DEVICE_CONTROL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    ULONG code = data->Iopb->Parameters.DeviceIoControl.IoControlCode;
    if (code != IOCTL_STORAGE_QUERY_PROPERTY && code != SMART_RCV_DRIVE_DATA) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    NTSTATUS lock_status = FltLockUserBuffer(data);
    if (!NT_SUCCESS(lock_status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    PMDL mdl = data->Iopb->MdlAddress;
    if (mdl != NULL) {
        PVOID sys_addr = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        if (sys_addr != NULL) {
            if (code == IOCTL_STORAGE_QUERY_PROPERTY) {
                patch_storage_descriptor((PUCHAR)sys_addr, data->Iopb->Parameters.DeviceIoControl.OutputBufferLength);
            }
        }
    }

    FltUnlockUserBuffer(data);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS volume_info_postop(PFLT_CALLBACK_DATA data,
                                              PCFLT_RELATED_OBJECTS objects,
                                              PVOID completion_context,
                                              FLT_POST_OPERATION_FLAGS flags) {
    (void)objects;
    (void)completion_context;
    (void)flags;

    if (data->Iopb->MajorFunction != IRP_MJ_QUERY_VOLUME_INFORMATION) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (data->Iopb->Parameters.QueryVolumeInformation.FsInformationClass != FileFsVolumeInformation) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    NTSTATUS lock_status = FltLockUserBuffer(data);
    if (!NT_SUCCESS(lock_status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    PMDL mdl = data->Iopb->MdlAddress;
    if (mdl != NULL) {
        PVOID sys_addr = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        if (sys_addr != NULL) {
            patch_volume_serial((PUCHAR)sys_addr, data->Iopb->Parameters.QueryVolumeInformation.Length);
        }
    }

    FltUnlockUserBuffer(data);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

CONST FLT_OPERATION_REGISTRATION callbacks[] = {
    { IRP_MJ_DEVICE_CONTROL, 0, NULL, device_control_postop },
    { IRP_MJ_INTERNAL_DEVICE_CONTROL, 0, NULL, device_control_postop },
    { IRP_MJ_QUERY_VOLUME_INFORMATION, 0, NULL, volume_info_postop },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION filter_registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    callbacks,
    filter_unload,
    instance_setup,
    instance_query_teardown,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS spoofer_register_minifilter(PDRIVER_OBJECT driver) {
    (void)driver;
    return FltRegisterFilter(driver, &filter_registration, &g_filter);
}

NTSTATUS spoofer_unregister_minifilter(void) {
    if (g_filter != NULL) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
    }
    return STATUS_SUCCESS;
}