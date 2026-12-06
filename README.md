# KernelHelper

A Windows kernel-mode WDM driver (`KernelHelper.sys`) paired with a PowerShell user-mode client wrapper (`Helper.ps1`) for low-level system diagnostics, memory inspection, hardware I/O, and kernel research on x64 Windows.

> **Disclaimer:** This driver exposes unrestricted Ring-0 primitives (arbitrary physical/virtual memory read/write, MSR access, port I/O, and arbitrary kernel function invocation) without ACL restrictions (`FILE_ANY_ACCESS`). 
Use strictly in isolated test environments, virtual machines, or kernel debugging setups with Test Signing enabled.

---

## Architecture & Repository Structure

* **`Shared.h`** — Shared C/C++ header defining the device names (`\Device\KernelHelper`, `\\.\KernelHelper`), 19 `METHOD_BUFFERED` IOCTL control codes (`0x801`–`0x813`), and 8-byte aligned request/response structures.
* **`Driver.cpp`** — Kernel-mode WDM driver implementation featuring MDL-based memory mapping, 4-level x64 hardware page table walking, `MmCopyMemory` / `MmMapIoSpace` physical memory access, processor core-pinned MSR operations, and dynamic kernel routine resolution.
* **`Helper.ps1`** — User-mode PowerShell wrapper module exposing typed functions for all 19 IOCTLs with automatic `IntPtr` marshaling and hex-dump helpers.

---

## Features & IOCTL Reference

All IOCTLs use `FILE_DEVICE_UNKNOWN` (`0x00000022`), `METHOD_BUFFERED`, and `FILE_ANY_ACCESS`.

### Virtual & Cross-Process Memory
| IOCTL | Function Code | Hex Code | Request Struct | Description |
| :--- | :---: | :---: | :--- | :--- |
| `IOCTL_READ_AND_ALLOC_VA` | `0x801` | `0x222004` | `READ_VA_REQUEST` | Locks kernel VA via MDL, allocates `PAGE_READWRITE` memory in the caller via `ZwAllocateVirtualMemory`, and copies data. |
| `IOCTL_WRITE_KERNEL_VA` | `0x802` | `0x222008` | `WRITE_VA_REQUEST` | Maps target kernel VA via MDL with `MmProtectMdlSystemAddress(..., PAGE_READWRITE)` to write even read-only (`.text`) pages. |
| `IOCTL_READ_PROCESS_MEM` | `0x806` | `0x222018` | `READ_PROC_MEM_REQUEST` | Cross-process virtual memory read using dynamically resolved `MmCopyVirtualMemory`. |

### Physical Memory & I/O Space Mapping
| IOCTL | Function Code | Hex Code | Request Struct | Description |
| :--- | :---: | :---: | :--- | :--- |
| `IOCTL_MAP_PHYSICAL_MEM` | `0x803` | `0x22200C` | `MAP_PHYS_REQUEST` | Maps `\Device\PhysicalMemory` into the calling process with automatic 4 KB page alignment and intra-page offset adjustment. |
| `IOCTL_UNMAP_PHYSICAL_MEM` | `0x804` | `0x222010` | `UNMAP_PHYS_REQUEST` | Unmaps a user-mode view created by `IOCTL_MAP_PHYSICAL_MEM` via `ZwUnmapViewOfSection`. |
| `IOCTL_MAP_IO_SPACE` | `0x810` | `0x222040` | `MAP_IOSPACE_REQUEST` | Maps or atomically re-maps physical memory via `MmMapIoSpace` + `MmMapLockedPagesSpecifyCache` (`NonCached`, `Cached`, `WriteCombined`). |
| `IOCTL_UNMAP_IO_SPACE` | `0x811` | `0x222044` | `UNMAP_IOSPACE_REQUEST` | Tears down tracked `MmMapIoSpace` user-mode mappings and frees associated MDLs. |
| `IOCTL_READ_PHYSICAL_MEM` | `0x812` | `0x222048` | `PHYS_MEM_IO_REQUEST` | Reads arbitrary physical memory (auto page-aligned) using `MmCopyMemory` (RAM) with automatic fallback to `MmMapIoSpace` (MMIO). |
| `IOCTL_WRITE_PHYSICAL_MEM` | `0x813` | `0x22204C` | `PHYS_MEM_IO_REQUEST` | Writes arbitrary physical memory via page-aligned `MmMapIoSpace` with selectable caching attributes. |

### Address Translation & Page Table Walking
| IOCTL | Function Code | Hex Code | Request Struct | Description |
| :--- | :---: | :---: | :--- | :--- |
| `IOCTL_VA_TO_PA` | `0x809` | `0x222024` | `VA_TO_PA_REQUEST` | Translates a kernel VA (`ProcessId = 0`) or target process VA (`KeStackAttachProcess`) to a physical address, with optional page locking. |
| `IOCTL_WALK_PAGE_TABLES` | `0x80F` | `0x22203C` | `WALK_PAGE_TABLES_REQUEST` | Performs a manual 4-level x64 hardware page table walk (`CR3` → `PML4E` → `PDPTE` → `PDE` → `PTE`), supporting 4 KB, 2 MB, and 1 GB pages. |

### Hardware I/O & CPU Registers (x86 / x64)
| IOCTL | Function Code | Hex Code | Request Struct | Description |
| :--- | :---: | :---: | :--- | :--- |
| `IOCTL_PORT_READ` | `0x807` | `0x22201C` | `PORT_IO_REQUEST` | Reads 1, 2, or 4 bytes from a hardware I/O port (`__inbyte`, `__inword`, `__indword`). |
| `IOCTL_PORT_WRITE` | `0x808` | `0x222020` | `PORT_IO_REQUEST` | Writes 1, 2, or 4 bytes to a hardware I/O port (`__outbyte`, `__outword`, `__outdword`). |
| `IOCTL_MSR_READ` | `0x80A` | `0x222028` | `MSR_IO_REQUEST` | Reads a Model-Specific Register (`__readmsr`) on the current core (`0xFFFFFFFF`) or pinned to a specific logical processor index. |
| `IOCTL_MSR_WRITE` | `0x80B` | `0x22202C` | `MSR_IO_REQUEST` | Writes a 64-bit value to an MSR (`__writemsr`) with optional core affinity pinning. |

### Kernel Internals & Process Control
| IOCTL | Function Code | Hex Code | Request Struct | Description |
| :--- | :---: | :---: | :--- | :--- |
| `IOCTL_GET_KERNEL_MODULE` | `0x80C` | `0x222030` | `KERNEL_MODULE_REQUEST` | Queries `ZwQuerySystemInformation(SystemModuleInformation)` for any loaded driver's `ImageBase` and `ImageSize` (pass `""` for `ntoskrnl.exe`). |
| `IOCTL_CALL_KERNEL_VA` | `0x80D` | `0x222034` | `KERNEL_CALL_REQUEST` | Invokes an arbitrary kernel-space function pointer (`>= MmSystemRangeStart`) with 0 to 12 `ULONGLONG` arguments and returns `RAX`. |
| `IOCTL_GET_EPROCESS` | `0x80E` | `0x222038` | `GET_EPROCESS_REQUEST` | Resolves the kernel `EPROCESS` pointer for a given PID via `PsLookupProcessByProcessId`. |
| `IOCTL_TERMINATE_PROCESS` | `0x805` | `0x222014` | `TERMINATE_PROC_REQUEST` | Terminates a user-mode process (`PID > 4`) by opening a kernel handle (`ObOpenObjectByPointer`) and calling `ZwTerminateProcess`. |

---

## Building the Driver

### Prerequisites
* **Visual Studio 2022** with **Desktop development with C++**
* **Windows SDK** and **Windows Driver Kit (WDK)** (tested with WDK `10.0.28000`)

### Build Steps
1. Open the solution in Visual Studio and select **Release | x64**.
2. Ensure `Shared.h` and `Driver.cpp` are included in the WDM driver project.
3. Build the solution (`Ctrl + Shift + B`) to produce `KernelHelper.sys`.

---

## Loading & Usage

### 1. Enable Test Signing & Load Service
Run an elevated Command Prompt on the target test machine:
```cmd
bcdedit /set testsigning on
:: Reboot required if not already enabled

sc create KernelHelper type= kernel binPath= "C:\Path\To\KernelHelper.sys"
sc start KernelHelper
```

### 2. PowerShell Client Examples (`Helper.ps1`)
Open a handle to `\\.\KernelHelper` and invoke the wrapper functions:

```powershell
Clear-Host
Write-Host

# ---------------------------------------------------------------------------
# Configuration & Handle Validation
# ---------------------------------------------------------------------------

# Case Windows 11, Disable HVCI
# Invoke-Driver -DriverPath 'D:\Working Project\KernelHelper.sys' -DeviceName KernelHelper
# $hFile = Session get from printOut
# Assert-KernelHandle -Handle $hFile

# Case Windows 10 .. 
Invoke-SeValidateImageHeaderHook -Install
$hFile = Get-FileHandle KernelHelper
Invoke-SeValidateImageHeaderHook -Remove
Assert-KernelHandle -Handle $hFile
Write-Host

$psTerminate  = 7373820 # From PDB, Windows 10.0.19044.7846
$ntMod = Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe'
$ntVA  = [Int64]$ntMod.ImageBase

Write-Host ("  [+] ntoskrnl.exe   : VA 0x{0:X16} (Size: 0x{1:X})" -f $ntVA, $ntMod.ImageSize)

# ---------------------------------------------------------------------------
# Read first 8 bytes from kernel VA using Read-KernelVaToUserAlloc
# ---------------------------------------------------------------------------

$vaRead = Read-KernelVaToUserAlloc -Handle $hFile -TargetVA $ntVA -Size 8
if ($vaRead.AllocatedUserPtr -ne [IntPtr]::Zero) {
    try {
        $bytesFromVA = New-Object Byte[] 8
        [Marshal]::Copy($vaRead.AllocatedUserPtr, $bytesFromVA, 0, 8)
        $sigVA = [System.Text.Encoding]::ASCII.GetString($bytesFromVA, 0, 2)

        Write-Host ("  [+] VA Read        : Sig '{0}' | Bytes [{1}]" -f $sigVA, ($bytesFromVA -join ', '))
    } finally { }
}

# ---------------------------------------------------------------------------
# Translate kernel VA to physical address and map into user space
# ---------------------------------------------------------------------------

$paInfo = Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $ntVA
if ($paInfo.PhysicalAddress -ne 0) {
    $mapRes = Map-PhysicalMemoryView `
        -Handle          $hFile `
        -PhysicalAddress ([Int64]$paInfo.PhysicalAddress) `
        -Size            4096

    Write-Host ("  [+] Map PA->UserVA : PA 0x{0:X} -> VA 0x{1:X16} | {2}" -f `
        $paInfo.PhysicalAddress, $mapRes.MappedUserAddress.ToInt64(), $mapRes.Status.NTSTATUS)

    if ($mapRes.MappedUserAddress -ne [IntPtr]::Zero) {
        try {
            $sigMap = [Marshal]::PtrToStringAnsi($mapRes.MappedUserAddress, 2)
            $magic  = [Marshal]::ReadInt16($mapRes.MappedUserAddress)

            Write-Host ("  [+] Mapped View    : Sig '{0}' | Magic 0x{1:X4}" -f $sigMap, $magic)
        }
        finally {
            # 3. Always unmap the user view when finished
            $unmapRes = Unmap-PhysicalMemoryView -Handle $hFile -MappedUserAddress $mapRes.MappedUserAddress
            Write-Host ("  [-] Unmapped View  : {0}" -f $unmapRes.Status.NTSTATUS)
        }
    }
}

# ---------------------------------------------------------------------------
# Resolve EPROCESS and invoke PsTerminateProcess on a test Notepad process
# ---------------------------------------------------------------------------

$ntBase = (Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe').ImageBase
$proc   = Start-Process -FilePath Notepad -WindowStyle Normal -PassThru
$eProc  = (Get-ProcessEprocess -Handle $hFile -ProcessId $proc.Id).EprocessAddress

if ($ntBase -ne 0 -and $eProc -ne 0) {
    $funcVA  = [Int64]$ntBase + [Int64]$psTerminate
    $callRes = Invoke-KernelFunctionAtVa -Handle $hFile -FunctionVA $funcVA -Args @([Int64]$eProc, 0L)
    Write-Host ("  [+] Call VA        : Ret 0x{0:X} | {1}" -f $callRes.ReturnValue, $callRes.Status.NTSTATUS)
}

# ---------------------------------------------------------------------------
# Read Process Memory using API & PA Mapper
# ---------------------------------------------------------------------------

$testVal  = New-IntPtr -Size 8 -InitialValue 8 -ValueType long
$va       = [Int64]$testVal.ToInt64()

# 1. Read via process memory walker
$procBytes = (Read-ProcessMemory -Handle $hFile -ProcessId $PID -TargetAddress $va -Size 8).Bytes
$vaValue   = [System.BitConverter]::ToInt64($procBytes, 0)

# 2. Translate VA -> PA and read physical memory
$paInfo    = Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $va -ProcessId $PID
$paBytes   = (Read-PhysicalMemory -Handle $hFile -PhysicalAddress ([Int64]$paInfo.PhysicalAddress) -Size 8 -CacheType Cached).Bytes
$paValue   = [System.BitConverter]::ToInt64($paBytes, 0)

# 3. Walk page tables and read value from resolved PA
$ptInfo    = Resolve-PageTableWalk -Handle $hFile -VA64 $va -ProcessID $PID
$ptBytes   = (Read-PhysicalMemory -Handle $hFile -PhysicalAddress ([Int64]$ptInfo.PhysicalAddress) -Size 8 -CacheType Cached).Bytes
$ptValue   = [System.BitConverter]::ToInt64($ptBytes, 0)

Write-Host ("  [+] Read VA / PA   : VA 0x{0:X16} = {1} | PA 0x{2:X} = {3}" -f $va, $vaValue, $paInfo.PhysicalAddress, $paValue)
Write-Host ("  [+] Page Walk      : CR3 0x{0:X} | Page {1} | PA 0x{2:X} = {3}" -f $ptInfo.CR3, $ptInfo.PageSize, $ptInfo.PhysicalAddress, $ptValue)
Write-Host

Free-IntPtr $hFile -Method NtHandle
```

### 3. Unloading the Driver
Always unmap any active physical/I/O space views before closing the device handle or stopping the driver:
```cmd
sc stop KernelHelper
sc delete KernelHelper
```

---

## Notes & Compatibility
* **EPROCESS `DirectoryTableBase` Offset:** `WalkPageTablesForProcess` reads `KPROCESS.DirectoryTableBase` at offset `0x28` (standard across x64 Windows 10/11 builds).
* **Struct Alignment:** `Shared.h` enforces `#pragma pack(push, 8)` across all IOCTL structures—ensure any custom C/C++ or C# user-mode clients match these exact byte offsets and sizes.
