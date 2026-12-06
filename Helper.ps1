using namespace System.Runtime.InteropServices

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

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222030 -InOutPtr $inOutPtr -InputSize 272 -OutputSize 272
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222024 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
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

        $status  = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222034 -InOutPtr $inOutPtr -InputSize 120 -OutputSize 120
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

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22203C -InOutPtr $inOutPtr -InputSize 80 -OutputSize 80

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

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22205C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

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
        $status    = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222018 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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
        $status       = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222050 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222014 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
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
        $status   = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222038 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22201C -InOutPtr $inOutPtr -InputSize 8 -OutputSize 8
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222020 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222028 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22202C -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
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
        $status    = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22200C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222010 -InOutPtr $unmapPtr -InputSize 8 -OutputSize 0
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

        $status    = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222040 -InOutPtr $inOutPtr -InputSize 48 -OutputSize 48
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222044 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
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

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222060 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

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

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222064 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0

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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222004 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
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
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222008 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 0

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

        $status    = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222048 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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

        $status       = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x22204C -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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
# IOCTL_MAP_DRIVER (0x815 -> 0x222054) | Size: 32 bytes
function Load-MappedDriver {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][string]$DriverPath
    )
    Assert-KernelHandle $Handle
    if (-not (Test-Path $DriverPath)) { throw "File not found: $DriverPath" }

    $peBytes = [IO.File]::ReadAllBytes($DriverPath)
    if ($peBytes.Length -lt 64) { throw "File too small to be a valid PE." }

    $peBuf = New-IntPtr -Size $peBytes.Length
    $inOutPtr = New-IntPtr -Size 32
    try {
        [Marshal]::Copy($peBytes, 0, $peBuf, $peBytes.Length)

        [Marshal]::WriteInt64($inOutPtr, 0,  [Int64]$peBuf.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 8,  [Int64]$peBytes.Length)
        [Marshal]::WriteInt64($inOutPtr, 16, 0)  # MappedBaseVA out
        [Marshal]::WriteInt64($inOutPtr, 24, 0)  # EntryPointVA out (packed with EntryPointResult)

        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222054 -InOutPtr $inOutPtr -InputSize 32 -OutputSize 32

        $mappedBase    = [Int64][Marshal]::ReadInt64($inOutPtr, 16)
        $entryPointVA  = [Int64][Marshal]::ReadInt64($inOutPtr, 24)
        $entryResult   = [Int32][Marshal]::ReadInt32($inOutPtr, 32 - 8)  # offset 24 is EntryPointVA(8) then EntryPointResult(4)

        [PSCustomObject]@{
            DriverPath       = $DriverPath
            PeSize           = $peBytes.Length
            MappedBaseVA     = $mappedBase
            EntryPointVA     = $entryPointVA
            EntryPointResult = ('0x{0:X8}' -f [Int32]$entryResult)
            Status           = $status
        }
    }
    finally {
        Free-IntPtr $peBuf -Method Auto
        Free-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_UNMAP_DRIVER (0x816 -> 0x222058) | Size: 16 bytes
function Unload-MappedDriver {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$MappedBaseVA
    )
    Assert-KernelHandle $Handle

    $inOutPtr = New-IntPtr -Size 16 -TypeSize ([Int64], [Int64]) -Values ($MappedBaseVA, 0)
    try {
        $status = Invoke-IoctlCall -Mode 0 -FileHandle $Handle -IoCtrlCode 0x222058 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
        [PSCustomObject]@{
            MappedBaseVA = $MappedBaseVA
            Status       = $status
        }
    }
    finally {
        Free-IntPtr $inOutPtr -Method Auto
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

#Free-IntPtr $hFile -Method NtHandle

<#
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
#>