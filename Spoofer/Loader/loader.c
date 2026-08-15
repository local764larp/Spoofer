#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI* pNtCreateThreadEx_t)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, PVOID,
    PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID
);

void inject(HANDLE process, const char* dll_path) {
    SIZE_T path_size = strlen(dll_path) + 1;
    void* remote = VirtualAllocEx(process, NULL, path_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == NULL) return;

    WriteProcessMemory(process, remote, dll_path, path_size, NULL);

    pNtCreateThreadEx_t nt_create_thread_ex =
        (pNtCreateThreadEx_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateThreadEx");

    void* load_library = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");

    HANDLE thread = NULL;
    if (nt_create_thread_ex != NULL) {
        nt_create_thread_ex(&thread, 0x1FFFFF, NULL, process, load_library, remote, 0, 0, 0, 0, NULL);
    } else {
        CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)load_library, remote, 0, NULL);
    }

    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        return 1;
    }

    DWORD pid = _wtoi(argv[1]);
    char dll_path[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, argv[2], -1, dll_path, MAX_PATH, NULL, NULL);

    if (pid == 0) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W entry = {0};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snap, &entry)) {
            do {
                if (_wcsicmp(entry.szExeFile, L"game.exe") == 0) {
                    pid = entry.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snap, &entry));
        }
        CloseHandle(snap);
    }

    if (pid == 0) return 1;

    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
    if (process == NULL) return 1;

    inject(process, dll_path);
    CloseHandle(process);
    return 0;
}