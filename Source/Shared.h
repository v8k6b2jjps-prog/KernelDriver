#pragma once

#if defined(_KERNEL_MODE) || defined(_NTDDK_) || defined(_NTIFS_)
#include <ntifs.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define DEVICE_NAME      L"\\Device\\KernelHelper"
#define SYMBOLIC_NAME    L"\\DosDevices\\KernelHelper"
#define USER_DEVICE_PATH "\\\\.\\KernelHelper"

// IOCTL Definitions
#define IOCTL_READ_AND_ALLOC_VA    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_KERNEL_VA      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MAP_PHYSICAL_MEM     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNMAP_PHYSICAL_MEM   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_TERMINATE_PROCESS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_PROCESS_MEM     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PORT_READ            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PORT_WRITE           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VA_TO_PA             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MSR_READ             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MSR_WRITE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_KERNEL_MODULE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CALL_KERNEL_VA       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_EPROCESS         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80E, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WALK_PAGE_TABLES     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MAP_IO_SPACE         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNMAP_IO_SPACE       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_PHYSICAL_MEM    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_PHYSICAL_MEM   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_PROCESS_MEM    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CPUID                CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ALLOC_POOL           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_FREE_POOL            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BIND_USER_PTE        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNBIND_USER_PTE      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNLINK_EPROCESS      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81C, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_PAGE_BITS        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MDL_WRITE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ATOMIC_PATCH         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CR0_WRITE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81E, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MDL_PROTECT_WRITE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define MAX_KERNEL_CALL_ARGS 12
#define MDL_WRITE_MAX_SIZE  (64 * 1024)   // 64 KB cap

enum PAGE_ACCESS_TYPE : unsigned long {
    PAGE_ACCESS_READ    = 1,
    PAGE_ACCESS_WRITE   = 2,
    PAGE_ACCESS_EXECUTE = 3,
    PAGE_ACCESS_RWX     = 4
};

#pragma pack(push, 8)

typedef struct _MDL_WRITE_REQUEST {
    ULONGLONG  TargetVA;      // kernel virtual address to write to
    ULONG      Size;          // bytes to write (1 .. MDL_WRITE_MAX_SIZE)
    ULONG      Reserved;      // alignment padding
    // UCHAR   Data[];        // inline payload follows
} MDL_WRITE_REQUEST, *PMDL_WRITE_REQUEST;

typedef struct _CR0_WRITE_REQUEST {
    unsigned long long TargetVA;       // Where to write (kernel VA only)
    unsigned long      Size;           // Byte count (max 0x10000 = 64 KB)
    unsigned long      Reserved;
    // Data buffer follows immediately after this header
} CR0_WRITE_REQUEST, * PCR0_WRITE_REQUEST;

typedef struct _ATOMIC_PATCH_REQUEST {
    ULONGLONG  TargetVA;      // kernel virtual address (8-byte aligned)
    LONGLONG   ExpectedValue; // comparand
    LONGLONG   NewValue;      // exchange value
    LONGLONG   PreviousValue; // [out] value that was at TargetVA
} ATOMIC_PATCH_REQUEST, *PATOMIC_PATCH_REQUEST;

typedef struct _SET_PAGE_BITS_REQUEST {
    unsigned long      ProcessId;
    unsigned long      AccessType;
    unsigned long long VirtualAddress;
    unsigned long long PreviousPte;       // <<< NEW: driver writes previous PTE here
} SET_PAGE_BITS_REQUEST, * PSET_PAGE_BITS_REQUEST;

// CacheType values matching WDK MEMORY_CACHING_TYPE:
//   0 = MmNonCached
//   1 = MmCached
//   2 = MmWriteCombined

typedef struct _BIND_USER_PTE_REQUEST {
    unsigned long  ProcessId;             // Input: Caller PID (owns UserVA)
    unsigned long  TargetPid;             // Input: PID that owns KernelVA (4 = System, 0 = kernel VA)
    unsigned long long UserVA;            // Input: Page-aligned user VA to remap
    unsigned long long KernelVA;          // Input: Kernel/target VA whose phys page we want
    unsigned long long UserPtePA;         // Output (Bind) / Input (Unbind): PA of the user's PTE
    unsigned long long OriginalPte;       // Output (Bind) / Input (Unbind): PTE before modification
    unsigned long long TargetPA;          // Output: Resolved PA of KernelVA
    unsigned long long WrittenPte;        // Output (Bind) / Input (Unbind as ExpectedCurrent)
    long           InternalStatus;        // Output: Granular NTSTATUS for which step failed
    unsigned long  Reserved;              // Alignment pad
} BIND_USER_PTE_REQUEST, * PBIND_USER_PTE_REQUEST;

enum UNLINK_TARGET_MODE : unsigned long {
    UNLINK_BY_EPROCESS_VA = 0, // Use EprocessAddress
    UNLINK_BY_PID = 1, // Resolve PEPROCESS via TargetPid
    UNLINK_BY_HANDLE = 2  // Resolve PEPROCESS via ProcessHandle
};

// 21. Unlink _EPROCESS ActiveProcessLinks by EPROCESS VA, PID, or Process Handle
typedef struct _UNLINK_EPROCESS_REQUEST {
    unsigned long      Mode;                  // Input: 0 = EprocessAddress, 1 = TargetPid, 2 = ProcessHandle
    unsigned long      TargetPid;             // Input: Used when Mode == 1
    unsigned long long EprocessAddress;       // Input: Used when Mode == 0
    unsigned long long ProcessHandle;         // Input: Used when Mode == 2 (HANDLE widened to 64-bit)
    unsigned long long ActiveProcessLinksOff; // Input: Offset of ActiveProcessLinks in _EPROCESS
    long               InternalStatus;        // Output: Granular NTSTATUS
    unsigned long      Reserved;              // Alignment pad
} UNLINK_EPROCESS_REQUEST, * PUNLINK_EPROCESS_REQUEST;

typedef struct _WRITE_PROC_MEM_REQUEST {
    unsigned long ProcessId;              // Input: Target PID
    unsigned long Reserved;               // Explicit 8-byte alignment padding
    unsigned long long TargetAddress;     // Input: Target process VA to write to
    unsigned long long UserBuffer;        // Input: Calling process source VA
    unsigned long long Size;              // Input: Bytes to write
    unsigned long long BytesWritten;      // Output: Actual bytes written
} WRITE_PROC_MEM_REQUEST, * PWRITE_PROC_MEM_REQUEST;

typedef struct _MAP_DRIVER_REQUEST {
    unsigned long long PeBufferUserVA;    // Input: User-mode VA of raw PE file bytes
    unsigned long long PeBufferSize;      // Input: Size of PE file in bytes
    unsigned long long MappedBaseVA;      // Output: Kernel VA where driver was loaded
    unsigned long long EntryPointVA;      // Output: Kernel VA of DriverEntry
    long               EntryPointResult;  // Output: NTSTATUS returned by DriverEntry
    unsigned long      Reserved;
} MAP_DRIVER_REQUEST, * PMAP_DRIVER_REQUEST;

typedef struct _UNMAP_DRIVER_REQUEST {
    unsigned long long MappedBaseVA;      // Input: Kernel VA returned by IOCTL_MAP_DRIVER
    unsigned long long ImageSize;         // Input: Size to free (0 = use SizeOfImage from PE header)
} UNMAP_DRIVER_REQUEST, * PUNMAP_DRIVER_REQUEST;

// 17. CPUID — __cpuid (SubFunctionId=0) or __cpuidex (SubFunctionId=ECX sub-leaf)
typedef struct _CPUID_REQUEST {
    unsigned long FunctionId;             // Input: EAX leaf
    unsigned long SubFunctionId;          // Input: ECX sub-leaf (0 for basic __cpuid)
    unsigned long Eax;                    // Output
    unsigned long Ebx;                    // Output
    unsigned long Ecx;                    // Output
    unsigned long Edx;                    // Output
} CPUID_REQUEST, * PCPUID_REQUEST;

// 13. Map / Re-Map Physical Memory via MmMapIoSpace -> User-Mode VA
typedef struct _MAP_IOSPACE_REQUEST {
    unsigned long long PhysicalAddress;   // Input: Target physical address
    unsigned long long Size;              // Input: Byte count to map
    unsigned long CacheType;              // Input: 0 = MmNonCached, 1 = MmCached, 2 = MmWriteCombined
    unsigned long Reserved;               // Explicit 8-byte alignment padding
    unsigned long long PreviousUserAddress; // Input (Optional): Non-zero to unmap/re-map an existing mapping
    unsigned long long PreviousSize;        // Input (Optional): Size of PreviousUserAddress mapping
    unsigned long long MappedUserAddress;   // Output: User-mode VA mapped to PhysicalAddress
} MAP_IOSPACE_REQUEST, * PMAP_IOSPACE_REQUEST;

// 14. Unmap User-Mode MmMapIoSpace View
typedef struct _UNMAP_IOSPACE_REQUEST {
    unsigned long long MappedUserAddress; // Input: User-mode VA returned by IOCTL_MAP_IO_SPACE
    unsigned long long Size;              // Input: Byte count passed to IOCTL_MAP_IO_SPACE
} UNMAP_IOSPACE_REQUEST, * PUNMAP_IOSPACE_REQUEST;

// 15. Read & Write Physical Memory (PA <-> User Buffer)
typedef struct _PHYS_MEM_IO_REQUEST {
    unsigned long long PhysicalAddress;   // Input: Target physical address
    unsigned long long UserBuffer;        // Input: Calling process user-mode buffer VA
    unsigned long long Size;              // Input: Byte count to read/write
    unsigned long CacheType;              // Input: 0 = MmNonCached, 1 = MmCached, 2 = MmWriteCombined (for MmMapIoSpace path)
    unsigned long UseMmCopyMemory;        // Input (Read only): 1 = Try MmCopyMemory first (recommended for RAM), 0 = Force MmMapIoSpace
    unsigned long long BytesTransferred;  // Output: Actual bytes copied
} PHYS_MEM_IO_REQUEST, * PPHYS_MEM_IO_REQUEST;

// 12. Hardware 4-Level Page Table Walk (CR3 -> PML4 -> PDPT -> PD -> PT)
typedef struct _WALK_PAGE_TABLES_REQUEST {
    unsigned long ProcessId;              // Input: Target PID (e.g., 4 for System)
    unsigned long PageSize;               // Output: 0 = Unmapped, 4096 = 4KB, 2097152 = 2MB, 1073741824 = 1GB
    unsigned long long VirtualAddress;    // Input: Target VA to walk
    unsigned long long EprocessAddress;   // Output: Resolved EPROCESS VA
    unsigned long long Cr3;               // Output: Masked DirectoryTableBase (CR3)
    unsigned long long Pml4e;             // Output: Raw PML4 entry
    unsigned long long Pdpte;             // Output: Raw PDPT entry
    unsigned long long Pde;               // Output: Raw PD entry
    unsigned long long Pte;               // Output: Raw PT entry
    unsigned long long PhysicalAddress;   // Output: Resolved PA (0 if unmapped)
    unsigned long FailedLevel;            // Output: 0 = Success, 1 = PML4, 2 = PDPT, 3 = PD, 4 = PT
    unsigned long Reserved;               // Explicit 8-byte alignment padding
} WALK_PAGE_TABLES_REQUEST, * PWALK_PAGE_TABLES_REQUEST;

// 1. Read Kernel Virtual Memory -> Allocate User Buffer
typedef struct _READ_VA_REQUEST {
    unsigned long long TargetVA;          // Input: Kernel virtual address
    unsigned long long Size;              // Input: Byte count
    unsigned long long AllocatedUserPtr;  // Output: Newly allocated user-mode VA
} READ_VA_REQUEST, * PREAD_VA_REQUEST;

// 2. Write User Buffer -> Kernel Virtual Memory
typedef struct _WRITE_VA_REQUEST {
    unsigned long long TargetVA;          // Input: Kernel virtual address
    unsigned long long SourceUserBuffer;  // Input: User-mode source VA
    unsigned long long Size;              // Input: Byte count
} WRITE_VA_REQUEST, * PWRITE_VA_REQUEST;

// 3. Map & Unmap Physical Memory
typedef struct _MAP_PHYS_REQUEST {
    unsigned long long PhysicalAddress;   // Input: Arbitrary physical address (auto page-aligned)
    unsigned long long Size;              // Input: Byte count to map
    unsigned long long MappedUserAddress; // Output: Exact user-mode VA corresponding to PhysicalAddress
} MAP_PHYS_REQUEST, * PMAP_PHYS_REQUEST;

typedef struct _UNMAP_PHYS_REQUEST {
    unsigned long long MappedUserAddress; // Input: User-mode VA returned by IOCTL_MAP_PHYSICAL_MEM
} UNMAP_PHYS_REQUEST, * PUNMAP_PHYS_REQUEST;

// 4. Terminate Process
typedef struct _TERMINATE_PROC_REQUEST {
    unsigned long ProcessId;              // Input: Target PID
    long ExitStatus;                      // Input: NTSTATUS exit code
} TERMINATE_PROC_REQUEST, * PTERMINATE_PROC_REQUEST;

// 5. Read Cross-Process Virtual Memory
typedef struct _READ_PROC_MEM_REQUEST {
    unsigned long ProcessId;              // Input: Target PID
    unsigned long Reserved;               // Explicit 8-byte alignment padding
    unsigned long long TargetAddress;     // Input: Target process VA
    unsigned long long UserBuffer;        // Input: Calling process destination VA
    unsigned long long Size;              // Input: Bytes to read
    unsigned long long BytesRead;         // Output: Actual bytes read
} READ_PROC_MEM_REQUEST, * PREAD_PROC_MEM_REQUEST;

// 6. Hardware I/O Port Read & Write (Size: 1, 2, or 4)
typedef struct _PORT_IO_REQUEST {
    unsigned short Port;                  // Input: I/O port address
    unsigned char Size;                   // Input: Width in bytes (1, 2, or 4)
    unsigned char Reserved;               // Explicit alignment padding
    unsigned long Value;                  // Input (Write) / Output (Read)
} PORT_IO_REQUEST, * PPORT_IO_REQUEST;

// 7. Virtual Address -> Physical Address Conversion
// If ProcessId == 0, translates a Kernel-Mode VA; otherwise translates a VA in ProcessId's context
typedef struct _VA_TO_PA_REQUEST {
    unsigned long ProcessId;              // Input: Target PID (0 = Kernel VA)
    unsigned long LockPage;               // Input: 1 = Fault/lock page briefly to ensure valid PA, 0 = Direct query
    unsigned long long VirtualAddress;    // Input: Virtual address to translate
    unsigned long long PhysicalAddress;   // Output: Resolved physical address (0 if unmapped/paged out)
} VA_TO_PA_REQUEST, * PVA_TO_PA_REQUEST;

// 8. Model-Specific Register (MSR) Read & Write
typedef struct _MSR_IO_REQUEST {
    unsigned long MsrIndex;               // Input: MSR address (e.g., 0xC0000082 for IA32_LSTAR)
    unsigned long CoreIndex;              // Input: Logical CPU core (0xFFFFFFFF = current core)
    unsigned long long Value;             // Input (Write) / Output (Read)
} MSR_IO_REQUEST, * PMSR_IO_REQUEST;

// 9. Get Kernel Module Base & Size (e.g., "ntoskrnl.exe", "hal.dll", "fltmgr.sys")
typedef struct _KERNEL_MODULE_REQUEST {
    char ModuleName[256];                 // Input: Null-terminated module file name (case-insensitive)
    unsigned long long ImageBase;         // Output: Kernel virtual base address
    unsigned long ImageSize;              // Output: Size of image in bytes
    unsigned long Reserved;               // Explicit 8-byte alignment padding
} KERNEL_MODULE_REQUEST, * PKERNEL_MODULE_REQUEST;

// 10. Arbitrary Kernel Function Call by VA
typedef struct _KERNEL_CALL_REQUEST {
    unsigned long long FunctionVA;                  // Input: Kernel virtual address of target function
    unsigned long ArgCount;                         // Input: Number of arguments (0 to MAX_KERNEL_CALL_ARGS)
    unsigned long Reserved;                         // Explicit 8-byte alignment padding
    unsigned long long Args[MAX_KERNEL_CALL_ARGS];  // Input: Arguments cast to UINT64 (void*, int, HANDLE, etc.)
    unsigned long long ReturnValue;                 // Output: RAX return value (ignore if target returns void)
} KERNEL_CALL_REQUEST, * PKERNEL_CALL_REQUEST;

// 11. Query EPROCESS Pointer by PID
typedef struct _GET_EPROCESS_REQUEST {
    unsigned long ProcessId;              // Input: Target PID (e.g., 4 for System)
    unsigned long Reserved;               // Explicit 8-byte alignment padding
    unsigned long long EprocessAddress;   // Output: Kernel virtual address of EPROCESS
} GET_EPROCESS_REQUEST, * PGET_EPROCESS_REQUEST;

// 18. Allocate Kernel Pool Memory (NonPaged)
typedef struct _ALLOC_POOL_REQUEST {
    unsigned long long Size;              // Input: Byte count to allocate
    unsigned long PoolTag;                // Input: 4-byte pool tag (e.g., 'hlpK')
    unsigned long Reserved;               // Explicit 8-byte alignment padding
    unsigned long long KernelAddress;     // Output: Kernel VA of allocated block
} ALLOC_POOL_REQUEST, * PALLOC_POOL_REQUEST;

// 19. Free Kernel Pool Memory
typedef struct _FREE_POOL_REQUEST {
    unsigned long long KernelAddress;     // Input: Kernel VA returned by IOCTL_ALLOC_POOL
    unsigned long PoolTag;                // Input: Pool tag used during allocation
    unsigned long Reserved;               // Explicit 8-byte alignment padding
} FREE_POOL_REQUEST, * PFREE_POOL_REQUEST;
#pragma pack(pop)