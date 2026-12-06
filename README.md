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

# ---------------------------------------------------------------------------
# Cpu Msr Test
# ---------------------------------------------------------------------------

function Fmt($val) { '0x' + ([Int64]$val).ToString('X16') }

# Vendor String (leaf 0)
$leaf0 = Invoke-Cpuid -Handle $hFile -FunctionId 0
$maxLeaf = $leaf0.EAX

$vendorBytes = [byte[]]::new(12)
[BitConverter]::GetBytes([Int32]$leaf0.EBX).CopyTo($vendorBytes, 0)
[BitConverter]::GetBytes([Int32]$leaf0.EDX).CopyTo($vendorBytes, 4)
[BitConverter]::GetBytes([Int32]$leaf0.ECX).CopyTo($vendorBytes, 8)
$vendor = [Text.Encoding]::ASCII.GetString($vendorBytes)

# Brand String (leaves 0x80000002..0x80000004)
$brandBytes = [byte[]]::new(48)
for ($i = 0; $i -lt 3; $i++) {
    $leaf = Invoke-Cpuid -Handle $hFile -FunctionId (0x80000002 + $i)
    [BitConverter]::GetBytes([Int32]$leaf.EAX).CopyTo($brandBytes, $i * 16 + 0)
    [BitConverter]::GetBytes([Int32]$leaf.EBX).CopyTo($brandBytes, $i * 16 + 4)
    [BitConverter]::GetBytes([Int32]$leaf.ECX).CopyTo($brandBytes, $i * 16 + 8)
    [BitConverter]::GetBytes([Int32]$leaf.EDX).CopyTo($brandBytes, $i * 16 + 12)
}
$brand = [Text.Encoding]::ASCII.GetString($brandBytes).Trim("`0").Trim()

# Signature (leaf 1) — Family / Model / Stepping
$leaf1   = Invoke-Cpuid -Handle $hFile -FunctionId 1
$eax     = [Int32]$leaf1.EAX
$stepping = $eax -band 0xF
$baseModel  = ($eax -shr 4) -band 0xF
$baseFamily = ($eax -shr 8) -band 0xF
$extModel   = ($eax -shr 16) -band 0xF
$extFamily  = ($eax -shr 20) -band 0xFF

$family = if ($baseFamily -eq 0xF) { $baseFamily + $extFamily } else { $baseFamily }
$model  = if ($baseFamily -in @(0x6, 0xF)) { ($extModel -shl 4) + $baseModel } else { $baseModel }

# Feature Flags (leaf 1)
$edx = [Int32]$leaf1.EDX
$ecx = [Int32]$leaf1.ECX
$features = @()
if ($edx -band (1 -shl 25)) { $features += 'SSE' }
if ($edx -band (1 -shl 26)) { $features += 'SSE2' }
if ($ecx -band (1 -shl  0)) { $features += 'SSE3' }
if ($ecx -band (1 -shl  9)) { $features += 'SSSE3' }
if ($ecx -band (1 -shl 19)) { $features += 'SSE4.1' }
if ($ecx -band (1 -shl 20)) { $features += 'SSE4.2' }
if ($ecx -band (1 -shl 28)) { $features += 'AVX' }
if ($ecx -band (1 -shl 25)) { $features += 'AES-NI' }
if ($ecx -band (1 -shl  5)) { $features += 'VMX' }
if ($edx -band (1 -shl  4)) { $features += 'TSC' }
if ($edx -band (1 -shl 23)) { $features += 'MMX' }

# Extended Features (leaf 7, sub-leaf 0)
$leaf7 = Invoke-Cpuid -Handle $hFile -FunctionId 7 -SubFunctionId 0
$ebx7  = [Int32]$leaf7.EBX
if ($ebx7 -band (1 -shl  5)) { $features += 'AVX2' }
if ($ebx7 -band (1 -shl 16)) { $features += 'AVX-512F' }

# Core / Thread Count (leaf 1)
$logicalPerPkg = ($leaf1.EBX -shr 16) -band 0xFF


# Print
Write-Host
Write-Host "  [+] CPU Vendor     : $vendor"
Write-Host "  [+] CPU Brand      : $brand"
Write-Host "  [+] Family/Model   : Family $family, Model $model, Stepping $stepping"
Write-Host "  [+] Max CPUID Leaf : 0x$($maxLeaf.ToString('X'))"
Write-Host "  [+] Logical CPUs   : $logicalPerPkg (per package)"
Write-Host "  [+] Features       : $($features -join ', ')"
Write-Host

Write-Host "`n=== CPU System Table MSRs ===" -ForegroundColor Cyan

$lstar = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000082
Write-Host "[+] LSTAR (SYSCALL RIP)    : $(Fmt $lstar.Value)"

$star  = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000081
Write-Host "[+] STAR  (SYSCALL CS/SS)  : $(Fmt $star.Value)"

$cstar = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000083
Write-Host "[+] CSTAR (SYSCALL32 RIP)  : $(Fmt $cstar.Value)"

$sfmask = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000084
Write-Host "[+] FMASK (SYSCALL RFLAGS) : $(Fmt $sfmask.Value)"

$gsBase  = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000101
Write-Host "`n[+] GS_BASE (kernel KPCR)  : $(Fmt $gsBase.Value)"

$kgsBase = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000102
Write-Host "[+] KERNEL_GS_BASE (swap)  : $(Fmt $kgsBase.Value)"

$fsBase  = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000100
Write-Host "[+] FS_BASE                : $(Fmt $fsBase.Value)"

$sysCs  = Read-CpuMsr -Handle $hFile -MsrIndex 0x174
$sysEsp = Read-CpuMsr -Handle $hFile -MsrIndex 0x175
$sysEip = Read-CpuMsr -Handle $hFile -MsrIndex 0x176
Write-Host "`n[+] SYSENTER_CS            : $(Fmt $sysCs.Value)"
Write-Host "[+] SYSENTER_ESP           : $(Fmt $sysEsp.Value)"
Write-Host "[+] SYSENTER_EIP           : $(Fmt $sysEip.Value)"

$efer = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000080
Write-Host "`n[+] EFER                   : $(Fmt $efer.Value)"
Write-Host "    SYSCALL (SCE)          : $($efer.Value -band 1)"
Write-Host "    Long Mode (LME)        : $(($efer.Value -shr 8) -band 1)"
Write-Host "    Long Mode Active       : $(($efer.Value -shr 10) -band 1)"
Write-Host "    NX Enable              : $(($efer.Value -shr 11) -band 1)"

# 1. Get KPCR from GS_BASE
$gs = Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000101
Write-Host "[+] KPCR (GS_BASE): $(Fmt $gs.Value)"

# 2. Read IdtBase from KPCR+0x38
$idtResult = Read-KernelVaToUserAlloc -Handle $hFile -TargetVA ([IntPtr]::Add($gs.Value, 0x38)) -Size 8
$idtBase = [Int64][Marshal]::ReadInt64($idtResult.AllocatedUserPtr, 0)
Write-Host "[+] IDT Base      : $(Fmt $idtBase)`n"

# 3. Also read GDT and TSS while we're here
$gdtResult = Read-KernelVaToUserAlloc -Handle $hFile -TargetVA ([IntPtr]::Add($gs.Value, 0x40)) -Size 8
$gdtBase = [Int64][Marshal]::ReadInt64($gdtResult.AllocatedUserPtr, 0)
Write-Host "[+] GDT Base      : $(Fmt $gdtBase)"

$tssResult = Read-KernelVaToUserAlloc -Handle $hFile -TargetVA ([IntPtr]::Add($gs.Value, 0x48)) -Size 8
$tssBase = [Int64][Marshal]::ReadInt64($tssResult.AllocatedUserPtr, 0)
Write-Host "[+] TSS Base      : $(Fmt $tssBase)`n"

# 4. Parse IDT entries (each = 16 bytes)
$names = @{
    0x00 = '#DE Divide Error'
    0x01 = '#DB Debug'
    0x02 = 'NMI'
    0x03 = '#BP Breakpoint'
    0x04 = '#OF Overflow'
    0x05 = '#BR Bound Range'
    0x06 = '#UD Invalid Opcode'
    0x07 = '#NM Device N/A'
    0x08 = '#DF Double Fault'
    0x0A = '#TS Invalid TSS'
    0x0B = '#NP Segment Not Present'
    0x0C = '#SS Stack Fault'
    0x0D = '#GP General Protection'
    0x0E = '#PF Page Fault'
    0x12 = '#MC Machine Check'
    0x2C = 'Assertion'
    0x2F = 'Spurious Int'
}

# Read first 48 IDT entries (48 * 16 = 768 bytes)
$count = 48
$idtData = Read-KernelVaToUserAlloc -Handle $hFile -TargetVA $idtBase -Size ($count * 16)

Write-Host "=== IDT Entries ===" -ForegroundColor Cyan
Write-Host ("{0,-6} {1,-28} {2,-20} {3}" -f "Vec", "Name", "Handler", "IST")
Write-Host ("-" * 70)

for ($i = 0; $i -lt $count; $i++) {
    $off = $i * 16
    $lo   = [Int32][Marshal]::ReadInt16($idtData.AllocatedUserPtr, $off) -band 0xFFFF
    $sel  = [Int32][Marshal]::ReadInt16($idtData.AllocatedUserPtr, $off + 2) -band 0xFFFF
    $ist  = [Marshal]::ReadByte($idtData.AllocatedUserPtr, $off + 4) -band 0x7
    $mid  = [Int32][Marshal]::ReadInt16($idtData.AllocatedUserPtr, $off + 6) -band 0xFFFF
    $hi   = [Int64][Int32][Marshal]::ReadInt32($idtData.AllocatedUserPtr, $off + 8)

    $handler = ($hi -shl 32) -bor ($mid -shl 16) -bor $lo

    $name = if ($names.ContainsKey($i)) { $names[$i] } else { "-" }

    if ($handler -ne 0) {
        $istStr = if ($ist -gt 0) { "IST$ist" } else { "-" }
        Write-Host ("{0,-6} {1,-28} {2,-20} {3}" -f "0x$($i.ToString('X2'))", $name, (Fmt $handler), $istStr)
    }
}

foreach ($ptr in @($idtResult, $gdtResult, $tssResult, $idtData)) {
    if ($ptr -and $ptr.AllocatedUserPtr -ne [IntPtr]::Zero) {
        Free-IntPtr $ptr.AllocatedUserPtr -Method NtHandle
    }
}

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
