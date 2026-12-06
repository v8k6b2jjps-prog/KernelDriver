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

    $argCount = [Int32]$Args.Count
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
    [CmdletBinding(DefaultParameterSetName = 'UInt64')]
    param(
        [Parameter(Mandatory = $true)]
        [IntPtr]$Handle,

        [Parameter(Mandatory = $true, ParameterSetName = 'UInt64', Position = 0)]
        [UInt64]$VA = 0,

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
        'Int32'  { $VA = [UInt64]([UInt32]$VA32) }
        'Int64'  { $VA = [BitConverter]::ToUInt64([BitConverter]::GetBytes([Int64]$VA64), 0) }
        'IntPtr' { $VA = [BitConverter]::ToUInt64([BitConverter]::GetBytes([Int64]$VAPtr), 0) }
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
#endregion

#region Process
# IOCTL_READ_PROCESS_MEM (0x806 -> 0x222018) | Size: 40 bytes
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

#region Map & UnMap
# IOCTL_MAP_PHYSICAL_MEM (0x803 -> 0x22200C) | Size: 24 bytes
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

# IOCTL_UNMAP_PHYSICAL_MEM (0x804 -> 0x222010) | Size: 8 bytes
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

# IOCTL_UNMAP_IO_SPACE (0x811 -> 0x222044) | Size: 16 bytes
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