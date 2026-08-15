#include "hook.h"
#include <stdio.h>
#include <string.h>

static BYTE s_disk_serial[256];
static DWORD s_volume_serial = 0x12345678;
static BYTE s_mac[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
static WCHAR s_machine_guid[64] = L"00000000-0000-0000-0000-000000000000";
static WCHAR s_system_uuid[128] = L"00000000-0000-0000-0000-000000000000";
static WCHAR s_system_serial[128] = L"SN0000000000000000";
static WCHAR s_baseboard_serial[128] = L"BB0000000000000000";
static WCHAR s_bios_serial[128] = L"BIOS00000000000000";
static WCHAR s_chassis_serial[128] = L"CH0000000000000000";
static WCHAR s_asset_tag[128] = L"AST00000000000000";
static WCHAR s_manufacturer[128] = L"Chronos Industries";
static WCHAR s_product[128] = L"Titan X9000";
static WCHAR s_processor_id[64] = L"178BFBFF00000000";
static WCHAR s_processor_name[128] = L"Chronos Ryzen 9999X 24-Core";
static WCHAR s_ram_part[128] = L"CRONOS_DDR5_00000000";
static WCHAR s_gpu_id[128] = L"PCI\\VEN_1002&DEV_0000&SUBSYS_00000000";
static WCHAR s_monitor_serial[128] = L"MON00000000000000";

static void* original_GetVolumeInformationA;
static void* original_GetVolumeInformationW;
static void* original_GetAdaptersAddresses;
static void* original_GetAdaptersInfo;
static void* original_RegQueryValueExA;
static void* original_RegQueryValueExW;
static void* original_GetSystemFirmwareTable;
static void* original_EnumSystemFirmwareTables;
static void* original_SetupDiGetDeviceRegistryPropertyA;
static void* original_SetupDiGetDeviceRegistryPropertyW;
static void* original_EnumDisplayDevicesA;
static void* original_EnumDisplayDevicesW;
static void* original_NtQueryValueKey;
static void* original_NtQuerySystemInformation;
static void* original_GetSystemInfo;
static void* original_GetNativeSystemInfo;
static void* original_DeviceIoControl;

static BOOL write_jmp(PVOID target, PVOID detour, PVOID* original_out) {
    BYTE stub[16 + 14];
    DWORD old_protect;
    HANDLE process = GetCurrentProcess();

    if (!VirtualProtect(target, 16, PAGE_EXECUTE_READWRITE, &old_protect)) {
        return FALSE;
    }

    if (original_out != NULL) {
        memcpy(stub, target, 16);
        BYTE* tail = stub + 16;
        tail[0] = 0x48;
        tail[1] = 0xB8;
        *(UINT64*)(tail + 2) = (UINT64)((BYTE*)target + 16);
        tail[10] = 0xFF;
        tail[11] = 0xE0;

        void* tramp = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (tramp == NULL) {
            VirtualProtect(target, 16, old_protect, &old_protect);
            return FALSE;
        }
        memcpy(tramp, stub, sizeof(stub));
        *original_out = tramp;
    }

    BYTE patch[14];
    patch[0] = 0x48;
    patch[1] = 0xB8;
    *(UINT64*)(patch + 2) = (UINT64)detour;
    patch[10] = 0xFF;
    patch[11] = 0xE0;
    patch[12] = 0x90;
    patch[13] = 0x90;
    memcpy(target, patch, sizeof(patch));

    FlushInstructionCache(process, target, sizeof(patch));
    VirtualProtect(target, 16, old_protect, &old_protect);
    return TRUE;
}

static BOOL patch_wstring(PWSTR field, const WCHAR* value, SIZE_T field_chars) {
    if (field == NULL || value == NULL) {
        return FALSE;
    }
    wcsncpy_s(field, field_chars, value, _TRUNCATE);
    return TRUE;
}

static BOOL is_spoof_key(const char* value_name) {
    if (_stricmp(value_name, "MachineGuid") == 0 ||
        _stricmp(value_name, "SystemSerialNumber") == 0 ||
        _stricmp(value_name, "SystemProductName") == 0 ||
        _stricmp(value_name, "BaseBoardSerialNumber") == 0 ||
        _stricmp(value_name, "BIOSSerialNumber") == 0 ||
        _stricmp(value_name, "ChassisSerialNumber") == 0 ||
        _stricmp(value_name, "AssetTag") == 0 ||
        _stricmp(value_name, "ProcessorNameString") == 0 ||
        _stricmp(value_name, "ProcessorId") == 0 ||
        _stricmp(value_name, "SerialNumber") == 0) {
        return TRUE;
    }
    return FALSE;
}

static BOOL is_spoof_keyW(const WCHAR* value_name) {
    if (_wcsicmp(value_name, L"MachineGuid") == 0 ||
        _wcsicmp(value_name, L"SystemSerialNumber") == 0 ||
        _wcsicmp(value_name, L"SystemProductName") == 0 ||
        _wcsicmp(value_name, L"BaseBoardSerialNumber") == 0 ||
        _wcsicmp(value_name, L"BIOSSerialNumber") == 0 ||
        _wcsicmp(value_name, L"ChassisSerialNumber") == 0 ||
        _wcsicmp(value_name, L"AssetTag") == 0 ||
        _wcsicmp(value_name, L"ProcessorNameString") == 0 ||
        _wcsicmp(value_name, L"ProcessorId") == 0 ||
        _wcsicmp(value_name, L"SerialNumber") == 0) {
        return TRUE;
    }
    return FALSE;
}

BOOL WINAPI hook_GetVolumeInformationA(
    LPCSTR root, LPSTR name, DWORD name_len, LPDWORD serial,
    LPDWORD max_component, LPDWORD flags, LPSTR fs_name, DWORD fs_len) {
    BOOL ret = ((decltype(&GetVolumeInformationA))original_GetVolumeInformationA)(
        root, name, name_len, serial, max_component, flags, fs_name, fs_len);
    if (ret && serial != NULL) {
        *serial = s_volume_serial;
    }
    return ret;
}

BOOL WINAPI hook_GetVolumeInformationW(
    LPCWSTR root, LPWSTR name, DWORD name_len, LPDWORD serial,
    LPDWORD max_component, LPDWORD flags, LPWSTR fs_name, DWORD fs_len) {
    BOOL ret = ((decltype(&GetVolumeInformationW))original_GetVolumeInformationW)(
        root, name, name_len, serial, max_component, flags, fs_name, fs_len);
    if (ret && serial != NULL) {
        *serial = s_volume_serial;
    }
    return ret;
}

ULONG WINAPI hook_GetAdaptersAddresses(
    ULONG family, ULONG flags, PVOID reserved,
    PIP_ADAPTER_ADDRESSES addresses, PULONG size) {
    ULONG ret = ((decltype(&GetAdaptersAddresses))original_GetAdaptersAddresses)(
        family, flags, reserved, addresses, size);
    if (ret == NO_ERROR && addresses != NULL) {
        for (PIP_ADAPTER_ADDRESSES a = addresses; a != NULL; a = a->Next) {
            a->PhysicalAddressLength = 6;
            memcpy(a->PhysicalAddress, s_mac, 6);
        }
    }
    return ret;
}

DWORD WINAPI hook_GetAdaptersInfo(PIP_ADAPTER_INFO info, PULONG size) {
    DWORD ret = ((decltype(&GetAdaptersInfo))original_GetAdaptersInfo)(info, size);
    if (ret == NO_ERROR && info != NULL) {
        for (PIP_ADAPTER_INFO a = info; a != NULL; a = a->Next) {
            a->AddressLength = 6;
            memcpy(a->Address, s_mac, 6);
        }
    }
    return ret;
}

LSTATUS WINAPI hook_RegQueryValueExA(
    HKEY key, LPCSTR value, LPDWORD reserved, LPDWORD type,
    LPBYTE data, LPDWORD data_size) {
    LSTATUS ret = ((decltype(&RegQueryValueExA))original_RegQueryValueExA)(
        key, value, reserved, type, data, data_size);
    if (ret == ERROR_SUCCESS && value != NULL && is_spoof_key(value) && data != NULL && data_size != NULL) {
        const char* spoof = NULL;
        if (_stricmp(value, "MachineGuid") == 0) {
            char tmp[64];
            WideCharToMultiByte(CP_ACP, 0, s_machine_guid, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "SystemSerialNumber") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_system_serial, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "BaseBoardSerialNumber") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_baseboard_serial, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "BIOSSerialNumber") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_bios_serial, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "ChassisSerialNumber") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_chassis_serial, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "ProcessorNameString") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_processor_name, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "ProcessorId") == 0) {
            char tmp[64];
            WideCharToMultiByte(CP_ACP, 0, s_processor_id, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        } else if (_stricmp(value, "SerialNumber") == 0) {
            char tmp[128];
            WideCharToMultiByte(CP_ACP, 0, s_system_serial, -1, tmp, sizeof(tmp), NULL, NULL);
            spoof = tmp;
        }

        if (spoof != NULL) {
            SIZE_T needed = strlen(spoof) + 1;
            if (*data_size >= needed) {
                memcpy(data, spoof, needed);
            } else {
                *data_size = (DWORD)needed;
                ret = ERROR_MORE_DATA;
            }
        }
    }
    return ret;
}

LSTATUS WINAPI hook_RegQueryValueExW(
    HKEY key, LPCWSTR value, LPDWORD reserved, LPDWORD type,
    LPBYTE data, LPDWORD data_size) {
    LSTATUS ret = ((decltype(&RegQueryValueExW))original_RegQueryValueExW)(
        key, value, reserved, type, data, data_size);
    if (ret == ERROR_SUCCESS && value != NULL && is_spoof_keyW(value) && data != NULL && data_size != NULL) {
        const WCHAR* spoof = NULL;
        if (_wcsicmp(value, L"MachineGuid") == 0) {
            spoof = s_machine_guid;
        } else if (_wcsicmp(value, L"SystemSerialNumber") == 0) {
            spoof = s_system_serial;
        } else if (_wcsicmp(value, L"BaseBoardSerialNumber") == 0) {
            spoof = s_baseboard_serial;
        } else if (_wcsicmp(value, L"BIOSSerialNumber") == 0) {
            spoof = s_bios_serial;
        } else if (_wcsicmp(value, L"ChassisSerialNumber") == 0) {
            spoof = s_chassis_serial;
        } else if (_wcsicmp(value, L"ProcessorNameString") == 0) {
            spoof = s_processor_name;
        } else if (_wcsicmp(value, L"ProcessorId") == 0) {
            spoof = s_processor_id;
        } else if (_wcsicmp(value, L"SerialNumber") == 0) {
            spoof = s_system_serial;
        }

        if (spoof != NULL) {
            SIZE_T needed = (wcslen(spoof) + 1) * sizeof(WCHAR);
            if (*data_size >= needed) {
                memcpy(data, spoof, needed);
            } else {
                *data_size = (DWORD)needed;
                ret = ERROR_MORE_DATA;
            }
        }
    }
    return ret;
}

UINT WINAPI hook_GetSystemFirmwareTable(
    DWORD provider, DWORD id, PVOID table, DWORD size) {
    UINT ret = ((decltype(&GetSystemFirmwareTable))original_GetSystemFirmwareTable)(
        provider, id, table, size);
    if (ret != 0 && provider == 'RSMB' && table != NULL && size >= ret) {
        PBYTE buf = (PBYTE)table;
        DWORD len = ret;
        BYTE* end = buf + len;
        for (BYTE* p = buf; p + 4 < end;) {
            BYTE type = p[0];
            BYTE struct_len = p[1];
            if (struct_len < 4 || p + struct_len > end) break;
            BYTE* strings = p + struct_len;
            BYTE* next = strings;
            while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) next++;
            if (next + 2 >= end) break;
            next += 2;

            if (type == 1 && struct_len >= 0x19) {
                patch_wstring((PWSTR)(p + 0x08), s_system_uuid, 64);
            } else if (type == 2 && struct_len >= 0x0F) {
                patch_wstring((PWSTR)(p + 0x08), s_baseboard_serial, 64);
            } else if (type == 3 && struct_len >= 0x15) {
                patch_wstring((PWSTR)(p + 0x08), s_chassis_serial, 64);
            } else if (type == 4 && struct_len >= 0x2A) {
                patch_wstring((PWSTR)(p + 0x18), s_processor_name, 64);
            }
            p = next;
        }
    }
    return ret;
}

BOOL WINAPI hook_SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO info, PSP_DEVINFO_DATA dev_data, DWORD prop,
    PDWORD type, PBYTE buffer, DWORD size, PDWORD required) {
    BOOL ret = ((decltype(&SetupDiGetDeviceRegistryPropertyW))original_SetupDiGetDeviceRegistryPropertyW)(
        info, dev_data, prop, type, buffer, size, required);
    if (ret && buffer != NULL && prop == SPDRP_HARDWAREID) {
        if (wcsstr((WCHAR*)buffer, L"PCI\\VEN_") != NULL && wcsstr((WCHAR*)buffer, L"DISPLAY") != NULL) {
            patch_wstring((PWSTR)buffer, s_gpu_id, size / sizeof(WCHAR));
        }
    }
    return ret;
}

BOOL WINAPI hook_EnumDisplayDevicesW(
    LPCWSTR device, DWORD index, PDISPLAY_DEVICEW info, DWORD flags) {
    BOOL ret = ((decltype(&EnumDisplayDevicesW))original_EnumDisplayDevicesW)(
        device, index, info, flags);
    if (ret && info != NULL) {
        patch_wstring(info->DeviceID, s_monitor_serial, 128);
        patch_wstring(info->DeviceName, L"\\\\.\\DISPLAY1", 32);
        patch_wstring(info->DeviceString, L"Chronos Panel", 128);
    }
    return ret;
}

void install_hooks(void) {
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    HMODULE advapi32 = GetModuleHandleA("advapi32.dll");
    HMODULE iphlpapi = GetModuleHandleA("iphlpapi.dll");
    HMODULE setupapi = GetModuleHandleA("setupapi.dll");
    HMODULE user32 = GetModuleHandleA("user32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    original_GetVolumeInformationA = GetProcAddress(kernel32, "GetVolumeInformationA");
    original_GetVolumeInformationW = GetProcAddress(kernel32, "GetVolumeInformationW");
    original_GetAdaptersAddresses = GetProcAddress(iphlpapi, "GetAdaptersAddresses");
    original_GetAdaptersInfo = GetProcAddress(iphlpapi, "GetAdaptersInfo");
    original_RegQueryValueExA = GetProcAddress(advapi32, "RegQueryValueExA");
    original_RegQueryValueExW = GetProcAddress(advapi32, "RegQueryValueExW");
    original_GetSystemFirmwareTable = GetProcAddress(kernel32, "GetSystemFirmwareTable");
    original_SetupDiGetDeviceRegistryPropertyW = GetProcAddress(setupapi, "SetupDiGetDeviceRegistryPropertyW");
    original_EnumDisplayDevicesW = GetProcAddress(user32, "EnumDisplayDevicesW");

    if (original_GetVolumeInformationA) write_jmp(original_GetVolumeInformationA, hook_GetVolumeInformationA, &original_GetVolumeInformationA);
    if (original_GetVolumeInformationW) write_jmp(original_GetVolumeInformationW, hook_GetVolumeInformationW, &original_GetVolumeInformationW);
    if (original_GetAdaptersAddresses) write_jmp(original_GetAdaptersAddresses, hook_GetAdaptersAddresses, &original_GetAdaptersAddresses);
    if (original_GetAdaptersInfo) write_jmp(original_GetAdaptersInfo, hook_GetAdaptersInfo, &original_GetAdaptersInfo);
    if (original_RegQueryValueExA) write_jmp(original_RegQueryValueExA, hook_RegQueryValueExA, &original_RegQueryValueExA);
    if (original_RegQueryValueExW) write_jmp(original_RegQueryValueExW, hook_RegQueryValueExW, &original_RegQueryValueExW);
    if (original_GetSystemFirmwareTable) write_jmp(original_GetSystemFirmwareTable, hook_GetSystemFirmwareTable, &original_GetSystemFirmwareTable);
    if (original_SetupDiGetDeviceRegistryPropertyW) write_jmp(original_SetupDiGetDeviceRegistryPropertyW, hook_SetupDiGetDeviceRegistryPropertyW, &original_SetupDiGetDeviceRegistryPropertyW);
    if (original_EnumDisplayDevicesW) write_jmp(original_EnumDisplayDevicesW, hook_EnumDisplayDevicesW, &original_EnumDisplayDevicesW);
}

void remove_hooks(void) {
    if (original_GetVolumeInformationA) write_jmp(original_GetVolumeInformationA, original_GetVolumeInformationA, NULL);
    if (original_GetVolumeInformationW) write_jmp(original_GetVolumeInformationW, original_GetVolumeInformationW, NULL);
    if (original_GetAdaptersAddresses) write_jmp(original_GetAdaptersAddresses, original_GetAdaptersAddresses, NULL);
    if (original_GetAdaptersInfo) write_jmp(original_GetAdaptersInfo, original_GetAdaptersInfo, NULL);
    if (original_RegQueryValueExA) write_jmp(original_RegQueryValueExA, original_RegQueryValueExA, NULL);
    if (original_RegQueryValueExW) write_jmp(original_RegQueryValueExW, original_RegQueryValueExW, NULL);
    if (original_GetSystemFirmwareTable) write_jmp(original_GetSystemFirmwareTable, original_GetSystemFirmwareTable, NULL);
    if (original_SetupDiGetDeviceRegistryPropertyW) write_jmp(original_SetupDiGetDeviceRegistryPropertyW, original_SetupDiGetDeviceRegistryPropertyW, NULL);
    if (original_EnumDisplayDevicesW) write_jmp(original_EnumDisplayDevicesW, original_EnumDisplayDevicesW, NULL);
}