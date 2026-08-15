#pragma once
#include <windows.h>
#include <iphlpapi.h>
#include <winreg.h>
#include <setupapi.h>
#include <devguid.h>
#include <winternl.h>

void install_hooks(void);
void remove_hooks(void);
void set_spoof_config(void);