# KernelHelper

Windows kernel-mode WDM driver with a PowerShell client for low-level system research on x64 Windows.

> **⚠ Lab use only.** This driver exposes unrestricted Ring-0 primitives — arbitrary memory R/W, MSR, port I/O, kernel function calls — with `FILE_ANY_ACCESS`. Run in VMs or test machines with Test Signing enabled.

---

## Repository

| File | Role |
|:--|:--|
| `Shared.h` | Device names, 25 IOCTL codes (`0x801`–`0x819`), packed request structs (`#pragma pack(push, 8)`) |
| `Driver.cpp` | Kernel driver — MDL mapping, page table walker, MmCopyMemory, core-pinned MSR, pool tracker, PE mapper |
| `Helper.ps1` | PowerShell client — typed wrappers for every IOCTL + pure-PS process protection via EPROCESS patching |

---

## IOCTL Reference

All IOCTLs: `FILE_DEVICE_UNKNOWN` · `METHOD_BUFFERED` · `FILE_ANY_ACCESS`

### Memory — Virtual & Cross-Process

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x801` | `IOCTL_READ_AND_ALLOC_VA` | `Read-KernelVaToUserAlloc` | Lock kernel VA via MDL → allocate user buffer → copy. Caller frees with `Free-IntPtr -Method NtHandle` |
| `0x802` | `IOCTL_WRITE_KERNEL_VA` | `Write-KernelVaMemory` | Write to any kernel VA including read-only `.text` pages (MDL + `PAGE_READWRITE`) |
| `0x806` | `IOCTL_READ_PROCESS_MEM` | `Read-ProcessMemory` | Cross-process read via `MmCopyVirtualMemory` |
| `0x814` | `IOCTL_WRITE_PROCESS_MEM` | `Write-ProcessMemory` | Cross-process write via `MmCopyVirtualMemory` |

### Memory — Physical & I/O Space

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x803` | `IOCTL_MAP_PHYSICAL_MEM` | `Map-PhysicalMemoryView` | Map `\Device\PhysicalMemory` section into caller with page-aligned offset adjustment |
| `0x804` | `IOCTL_UNMAP_PHYSICAL_MEM` | `Unmap-PhysicalMemoryView` | Unmap via `ZwUnmapViewOfSection` |
| `0x810` | `IOCTL_MAP_IO_SPACE` | `Map-IoSpaceView` | `MmMapIoSpace` + MDL user mapping with selectable cache (NonCached / Cached / WriteCombined) |
| `0x811` | `IOCTL_UNMAP_IO_SPACE` | `Unmap-IoSpaceView` | Tear down tracked I/O space mapping and free MDL |
| `0x812` | `IOCTL_READ_PHYSICAL_MEM` | `Read-PhysicalMemory` | Read physical memory — `MmCopyMemory` for RAM, auto-fallback to `MmMapIoSpace` for MMIO |
| `0x813` | `IOCTL_WRITE_PHYSICAL_MEM` | `Write-PhysicalMemory` | Write physical memory via page-aligned `MmMapIoSpace` |

### Address Translation

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x809` | `IOCTL_VA_TO_PA` | `Convert-VirtualToPhysicalAddress` | VA → PA translation for kernel or process VA (`KeStackAttachProcess`), optional page lock |
| `0x80F` | `IOCTL_WALK_PAGE_TABLES` | `Resolve-PageTableWalk` | Manual 4-level x64 page walk: CR3 → PML4E → PDPTE → PDE → PTE. Reports 4KB / 2MB / 1GB pages |
| — | — | `Resolve-KernelPhysicalAddress` | PFN database scan using `MiSystemPartition` page runs and `MiIdentifyPfn` to match target page |
| — | — | `Resolve-VaToPa` | Self-mapped PTE walk extracting `PteBase` and mask from `MiGetPteAddress`, checking 4KB / 2MB / 1GB pages |

### Hardware I/O

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x807` | `IOCTL_PORT_READ` | `Read-IoPort` | Read 1 / 2 / 4 bytes from I/O port |
| `0x808` | `IOCTL_PORT_WRITE` | `Write-IoPort` | Write 1 / 2 / 4 bytes to I/O port |
| `0x80A` | `IOCTL_MSR_READ` | `Read-CpuMsr` | `__readmsr` — current core or pinned to a logical processor |
| `0x80B` | `IOCTL_MSR_WRITE` | `Write-CpuMsr` | `__writemsr` with optional core affinity |
| `0x817` | `IOCTL_CPUID` | `Invoke-Cpuid` | Execute `CPUID` with function + sub-function, returns EAX/EBX/ECX/EDX |

### Process & Kernel

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x80C` | `IOCTL_GET_KERNEL_MODULE` | `Get-KernelModuleInfo` | Query any loaded module's `ImageBase` + `ImageSize` via `SystemModuleInformation` |
| `0x80D` | `IOCTL_CALL_KERNEL_VA` | `Invoke-KernelFunctionAtVa` | Call any kernel function pointer with up to 12 args, returns RAX |
| `0x80E` | `IOCTL_GET_EPROCESS` | `Get-ProcessEprocess` | Resolve PID → `EPROCESS` pointer via `PsLookupProcessByProcessId` |
| `0x805` | `IOCTL_TERMINATE_PROCESS` | `Stop-TargetProcess` | Kernel-level process kill via `ObOpenObjectByPointer` → `ZwTerminateProcess` |

### Kernel Pool

| Code | IOCTL | PowerShell | What it does |
|:---:|:--|:--|:--|
| `0x818` | `IOCTL_ALLOC_POOL` | `New-KernelPoolAlloc` | Allocate NonPaged pool (64 MB max) with custom tag, tracked for cleanup on unload |
| `0x819` | `IOCTL_FREE_POOL` | `Free-KernelPoolAlloc` | Free a tracked pool allocation by address + tag |

---

## PowerShell-Only

These helpers don't use a dedicated IOCTL — they compose existing IOCTL wrappers for:
- **Process protection:** `PS_PROTECTION` read/write in `EPROCESS`
- **Process Token:** Copy Process Token to Another Process Token
- **Process List:** Enum Process list based on 3 Internal Table's
- **Eprocess Info:** Get Eproc Information from Pid / Eproc Pointer
- **Driver mapping:** manual PE/IAT/relocation mapping into kernel space
- **Callbacks:** enumeration and removal/disabling across notify & object lists
- **PTE binding:** mapping kernel VAs into user space via PTE/TLB manipulation
- **Object directory:** recursive NT object namespace traversal and driver/symlink resolution[cite: 5]

| Function | Description |
|:--|:--|
| `Enum-Callback` | Enumerates or disables/removes kernel callbacks (`Process`, `Thread`, `ImageLoad`, `Registry`, `ObProcess`, `ObThread`) via PDB RVAs, exports, or `OB_CALLBACK_ENTRY` patching |
| `Find-PsProtectionOffset` | Build-number lookup table for the `PS_PROTECTION` offset in `EPROCESS` (supports 10240 → 26100+) |
| `Get-EprocessInfo` | Resolves `EPROCESS` information from `-ProcessId` or `-Eprocess` |
| `Get-ProcessList` | Enumerates processes across internal sources (`CsrList`, `ActiveProcessLinks`, `HandleTable`) |
| `Get-ProcessProtection` | Read current protection — returns Signer name, Type (None / PPL / PP), raw byte |
| `Invoke-VARead` | Safe kernel VA reader with bounds check, `NtHandle` cleanup, and optional `Int64` output |
| `Map-Driver` | Maps an unsigned driver into kernel, based on origional idea from kdmapper.cpp & use modern logic |
| `Map-KernelAddress` | Remaps a kernel VA into a user-mode `VirtualAlloc` buffer by resolving its PA/PFN, patching the user PTE (`Present \| RW \| User \| NX`), and flushing TLB via `KeFlushSingleTb` |
| `Parse-DriverFromDevice` | Resolves owning driver name/path from a device body or symlink with `DriverCache` |
| `Parse-ObjectDirectory` | Walks the NT object directory tree starting at `ObpRootDirectoryObject` with loop detection and `-FilterPath` / `-AsObject` |
| `Set-ProcessProtection` | Write new protection — ValidateSet tab-completion for Signer and Type, blocks PID ≤ 4 |
| `Set-ProcessToken` | Copies process token from `-SourcePid` to `-TargetPid` |
| `UnMap-KernelAddress` | Restores `OriginalPTE`, flushes TLB via `KeFlushSingleTb`, and frees the user buffer via `VirtualFree` |

**Supported Signers:** `None` · `Authenticode` · `CodeGen` · `Antimalware` · `Lsa` · `Windows` · `WinTcb` · `WinSystem` · `App`

**Offset table:**

| Build | Offset | Windows Version |
|:---:|:---:|:--|
| ≥ 26100 | `0x5FA` | Windows 11 24H2+ |
| ≥ 19041 | `0x87A` | Windows 10 20H1 → 22H2 |
| ≥ 18362 | `0x6FA` | Windows 10 19H1 / 19H2 |
| ≥ 17134 | `0x6CA` | Windows 10 1803 / 1809 |
| ≥ 14393 | `0x6C2` | Windows 10 1607 / 1703 |
| ≥ 10240 | `0x6AA` | Windows 10 1507 / 1511 |

---

## Quick Start

### Build
1. Visual Studio 2022 + **Desktop C++** + **WDK** (tested: `10.0.28000`)
2. Open solution → **Release | x64** → Build (`Ctrl+Shift+B`) → `KernelHelper.sys`

### Load
```cmd
bcdedit /set testsigning on
:: reboot if first time

sc create KernelHelper type= kernel binPath= "C:\Path\To\KernelHelper.sys"
sc start KernelHelper
```

### Use
```powershell
Clear-Host
Write-Host

if (-not (Test-Path Function:\Invoke-SeValidateImageHeaderHook)) {
  Write-Error "Load PPLcontrol.ps1 for missing exports"
  return
}

# Windows 11 Case, Must Disable HVCI
# Invoke-Driver, export from PPLcontrol.ps1
# Invoke-Driver -DriverPath 'D:\Working Project\KernelHelper.sys' -DeviceName KernelHelper
# $hFile = Session get from printOut

# Windows 10 Case, HVCI is off by design
# SeValidateImageHeaderHook, export from PPLcontrol.ps1
Invoke-SeValidateImageHeaderHook -Install
$hFile = Get-DriverHandle KernelHelper -LoadService
Invoke-SeValidateImageHeaderHook -Remove

Assert-KernelHandle -Handle $hFile
Write-Host

try {
    
    # Job here

    # Read Firmware tables
    #Format-FirmwareTables -Handle $hFile
    
    # Enum Callbacks
    #Enum-Callback -Handle $hFile -Type Process

    # VA-PA Helpers
    $ntMod  = Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe'
    $ntBase = [Int64]$ntMod.ImageBase

    # self-mapped PTE walk
    Resolve-VaToPa -Handle $hFile -Va $ntBase #-Log
    # SuperFetch Reverse walk
    Resolve-KernelPhysicalAddress -Handle $hFile -TargetVA $ntBase #-Mode Kernel
    # Cr3 Page Table Walk
    Resolve-PageTableWalk -Handle $hFile -VA64 ([Int64]$ntBase) -ProcessID 4 | select -ExpandProperty PhysicalAddress
    # MmGetPhysicalAddress Api
    Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $ntBase  | select -ExpandProperty PhysicalAddress

    #Get-ProcessList -Handle $hFile -Source CsrList | select -ExpandProperty Processes
    #Get-EprocessInfo -Handle $hFile -ProcessId $PID

    #Set-ProcessToken -Handle $hFile -SourcePid 4 -TargetPid $PID
    #Set-ProcessProtection -Handle $hFile -ProcessId $PID -Signer WinTcb -Type PP

    # Bind Kernel Address to user
    #[Int64]$TargetVA = (Get-NtBuildNumber).VA
    #$BindRet = Map-KernelAddress -Handle $hFile -TargetVA $TargetVA #-Kernel -TargetPid ?
    #[Marshal]::ReadInt16($BindRet.Pointer)
    #UnMap-KernelAddress -BindResult $BindRet

    # Get Thread Info For Specific Process
    #Get-ThreadInfo -Handle $hFile -ProcessID $PID -Format

    # Parse object directory
    # Parse-ObjectDirectory -Handle $hFile

    # Read kernel VA & map PA -> user VA
    # $ntVA = [Int64](Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe').ImageBase
    # $pa   = (Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $ntVA).PhysicalAddress
    # $view = Map-PhysicalMemoryView -Handle $hFile -PhysicalAddress ([Int64]$pa) -Size 4096
    # Unmap-PhysicalMemoryView -Handle $hFile -MappedUserAddress $view.MappedUserAddress

    # Read process / VA / PA / page-table walk
    # $pt = Resolve-PageTableWalk -Handle $hFile -VA64 ([Int64]$TargetVA) -ProcessID $PID
    # (Read-PhysicalMemory -Handle $hFile -PhysicalAddress ([Int64]$pt.PhysicalAddress) -Size 8 -CacheType Cached).Bytes

    # CPUID, MSRs & KPCR/IDT/GDT/TSS
    # $cpuid = Invoke-Cpuid -Handle $hFile -FunctionId 0
    # $lstar = (Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000082).Value
    # $gs    = (Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000101).Value

    # Manual driver mapping (AdvCare)
    # Map-Driver -handle $hFile -DriverPath "D:\Software\MS Tools Pack\Post-Exploitation Tools\BYOVD\AdvCare.sys" -DriverName AdvCare -DeviceName AdvCare -DevicePrefix Device

    # Terminate test Notepad process via PsTerminateProcess
    # $psTerminate = Resolve-SymbolRva -FunctionName PsTerminateProcess
    # $ntBase      = (Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe').ImageBase
    # $proc        = Start-Process -FilePath Notepad -WindowStyle Normal -PassThru
    # $eProc       = (Get-ProcessEprocess -Handle $hFile -ProcessId $proc.Id).EprocessAddress
    # if ($ntBase -ne 0 -and $eProc -ne 0) {
    #     $funcVA  = [Int64]$ntBase + [Int64]$psTerminate
    #     $callRes = Invoke-KernelFunctionAtVa -Handle $hFile -FunctionVA $funcVA -Args @([Int64]$eProc, 0L)
    #     Write-Host ("  [+] Call VA        : Ret 0x{0:X} | {1}" -f $callRes.ReturnValue, $callRes.Status.NTSTATUS)
    # }
}
finally {
  Release-IntPtr $hFile -Method NtHandle
}
```

### Unload
```cmd
sc stop KernelHelper
sc delete KernelHelper
```

---

## Notes

- **EPROCESS CR3 offset:** `DirectoryTableBase` at `+0x28` — standard across x64 Windows 10/11
- **Struct alignment:** `#pragma pack(push, 8)` in `Shared.h` — match in any C/C++/C# client
- **Pool tracking:** All `IOCTL_ALLOC_POOL` allocations are tracked in a kernel linked list and freed automatically in `DriverUnload`
- **PS_PROTECTION offsets:** Derived from public PDB symbols — verify against your build's `ntoskrnl.pdb` if using an unlisted build number
