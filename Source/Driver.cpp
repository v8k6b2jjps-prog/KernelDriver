// Suppress internal WDK 10.0.28000 SAL noise in external system headers
#pragma warning(push, 0)
#include <ntifs.h>
#include <intrin.h>
#pragma warning(pop)

// Suppress WDK 28000 Code Analysis false positives (ExAllocatePool2/MmGetSystemRoutineAddress SAL)
#pragma warning(disable: 28118)  // IRQL annotation mismatch (MmGetSystemRoutineAddress)
#pragma warning(disable: 28160)  // "must succeed" pool annotation (ExAllocatePoolZero etc.)
#pragma warning(disable: 28175)  // struct member access beyond annotation

#include "Shared.h"

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE (0x0001)
#endif

#define SystemModuleInformation 11
#define CR0_WRITE_MAX_SIZE  0x10000UL   // 64 KB cap

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;

using fnZwQuerySystemInformation = NTSTATUS(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
    );

static fnZwQuerySystemInformation g_ZwQuerySystemInformation = nullptr;

// SAL Role-Type Forward Declarations (Eliminates C28101 / C28168 warnings)
extern "C" {
    DRIVER_INITIALIZE DriverEntry;
    DRIVER_DISPATCH   DispatchCreateClose;
    DRIVER_DISPATCH   DispatchDeviceControl;
    DRIVER_UNLOAD     DriverUnload;
}

// Dynamic function pointer type for MmCopyVirtualMemory
using fnMmCopyVirtualMemory = NTSTATUS(NTAPI*)(
    PEPROCESS SourceProcess,
    PVOID SourceAddress,
    PEPROCESS TargetProcess,
    PVOID TargetAddress,
    SIZE_T BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T ReturnSize
    );

static fnMmCopyVirtualMemory g_MmCopyVirtualMemory = nullptr;

// -------------------------------------------------------------------------
// ObCreateObject / ObInsertObject / ObMakeTemporaryObject — all EXPORTED
// Used to build a DRIVER_OBJECT for mapped drivers
// -------------------------------------------------------------------------
using fnObCreateObject = NTSTATUS(NTAPI*)(
    KPROCESSOR_MODE ProbeMode,
    POBJECT_TYPE    ObjectType,
    POBJECT_ATTRIBUTES ObjectAttributes,
    KPROCESSOR_MODE OwnershipMode,
    PVOID           ParseContext,
    ULONG           ObjectBodySize,
    ULONG           PagedPoolCharge,
    ULONG           NonPagedPoolCharge,
    PVOID*          Object
    );

using fnObInsertObject = NTSTATUS(NTAPI*)(
    PVOID           Object,
    PACCESS_STATE   PassedAccessState,
    ACCESS_MASK     DesiredAccess,
    ULONG           ObjectPointerBias,
    PVOID*          NewObject,
    PHANDLE         Handle
    );

using fnObMakeTemporaryObject = VOID(NTAPI*)(PVOID Object);

static fnObCreateObject        g_ObCreateObject        = nullptr;
static fnObInsertObject        g_ObInsertObject        = nullptr;
static fnObMakeTemporaryObject g_ObMakeTemporaryObject = nullptr;

// IoDriverObjectType — exported kernel global (type object for DRIVER_OBJECT)
extern "C" POBJECT_TYPE* IoDriverObjectType;

// IopInvalidDeviceRequest — captured from our own DriverObject before we overwrite MajorFunction
static PDRIVER_DISPATCH g_IopInvalidDeviceRequest = nullptr;

// DRIVER_OBJECT layout constants (x64)
#define DRIVER_OBJECT_MAJORFUNC_COUNT 28
#define DO_DEVICE_INITIALIZING_FLAG   0x00000080

// Single-threaded IoSpace mapping tracker (initialized in DriverEntry)
typedef struct _IOSPACE_MAPPING_ENTRY {
    LIST_ENTRY ListEntry;
    PEPROCESS OwnerProcess;
    PVOID MappedUserAddress;   // Exact address returned to user (UserBaseAddress + pageOffset)
    PVOID UserBaseAddress;     // Page-aligned base passed to MmUnmapLockedPages
    PVOID KernelBaseAddress;   // Page-aligned base passed to MmUnmapIoSpace
    PMDL Mdl;
    SIZE_T MappedSize;         // Page-aligned span (Size + pageOffset)
} IOSPACE_MAPPING_ENTRY, * PIOSPACE_MAPPING_ENTRY;

static LIST_ENTRY g_IoSpaceMappingsList;

// Helper: Validate user-mode pointer range safely
static NTSTATUS ValidateUserBuffer(PVOID Address, SIZE_T Size, BOOLEAN WriteAccess) {
    if (!Address || Size == 0) return STATUS_INVALID_PARAMETER;
    __try {
        if (WriteAccess) {
            ProbeForWrite(Address, Size, 1);
        }
        else {
            ProbeForRead(Address, Size, 1);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

// Helper: Read 8 bytes from a physical address using MmCopyMemory (preferred) or MmMapIoSpace + memcpy
static NTSTATUS ReadPhysicalUInt64(ULONGLONG PhysicalAddress, PULONGLONG OutValue) {
    if (!OutValue) return STATUS_INVALID_PARAMETER;
    *OutValue = 0;

    // 1. Primary path: MmCopyMemory with MM_COPY_MEMORY_PHYSICAL (works on OS-managed RAM on Win10/11)
    MM_COPY_ADDRESS srcAddr = { 0 };
    srcAddr.PhysicalAddress.QuadPart = (LONGLONG)PhysicalAddress;
    SIZE_T bytesCopied = 0;

    NTSTATUS status = MmCopyMemory(
        OutValue,
        srcAddr,
        sizeof(ULONGLONG),
        MM_COPY_MEMORY_PHYSICAL,
        &bytesCopied
    );

    if (NT_SUCCESS(status) && bytesCopied == sizeof(ULONGLONG)) {
        return STATUS_SUCCESS;
    }

    // 2. Fallback path: MmMapIoSpace + RtlCopyMemory (memcpy) for MMIO / older OS builds
    PHYSICAL_ADDRESS pa = { 0 };
    pa.QuadPart = (LONGLONG)PhysicalAddress;

    PVOID mapped = MmMapIoSpace(pa, sizeof(ULONGLONG), MmNonCached);
    if (!mapped) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    RtlCopyMemory(OutValue, mapped, sizeof(ULONGLONG));
    MmUnmapIoSpace(mapped, sizeof(ULONGLONG));
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 15. Write Cross-Process Memory
// -------------------------------------------------------------------------
NTSTATUS WriteTargetProcessMemory(ULONG ProcessId, PVOID TargetAddress, PVOID UserBuffer, SIZE_T Size, PSIZE_T BytesWritten) {
    if (!g_MmCopyVirtualMemory) return STATUS_PROCEDURE_NOT_FOUND;
    if (!TargetAddress || Size == 0 || !BytesWritten) return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ValidateUserBuffer(UserBuffer, Size, FALSE);
    if (!NT_SUCCESS(status)) return status;

    PEPROCESS targetProcess = nullptr;
    status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) return status;

    SIZE_T copied = 0;
    status = g_MmCopyVirtualMemory(
        PsGetCurrentProcess(),
        UserBuffer,
        targetProcess,
        TargetAddress,
        Size,
        UserMode,
        &copied
    );

    ObDereferenceObject(targetProcess);

    if (NT_SUCCESS(status)) {
        *BytesWritten = copied;
    }
    return status;
}

// -------------------------------------------------------------------------
// 12. 4-Level x64 Hardware Page Table Walker (PML4 -> PDPT -> PD -> PT)
// -------------------------------------------------------------------------
NTSTATUS WalkPageTablesForProcess(PWALK_PAGE_TABLES_REQUEST Req) {
    if (!Req) return STATUS_INVALID_PARAMETER;

    const ULONGLONG PFN_MASK = 0x0000FFFFFFFFF000ULL;

    Req->EprocessAddress = 0;
    Req->Cr3 = 0;
    Req->Pml4e = 0;
    Req->Pdpte = 0;
    Req->Pde = 0;
    Req->Pte = 0;
    Req->PhysicalAddress = 0;
    Req->PageSize = 0;
    Req->FailedLevel = 0;

    PEPROCESS targetProcess = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(Req->ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    Req->EprocessAddress = (ULONGLONG)targetProcess;

    // Attach briefly to read active hardware CR3 directly without hardcoded EPROCESS offsets
    KAPC_STATE apcState;
    KeStackAttachProcess(targetProcess, &apcState);
    ULONGLONG rawCr3 = __readcr3();
    KeUnstackDetachProcess(&apcState);

    ObDereferenceObject(targetProcess);

    ULONGLONG cr3 = rawCr3 & PFN_MASK;
    Req->Cr3 = cr3;

    ULONGLONG va = Req->VirtualAddress;
    ULONGLONG pml4Idx = (va >> 39) & 0x1FFULL;
    ULONGLONG pdptIdx = (va >> 30) & 0x1FFULL;
    ULONGLONG pdIdx = (va >> 21) & 0x1FFULL;
    ULONGLONG ptIdx = (va >> 12) & 0x1FFULL;
    ULONGLONG offset = va & 0xFFFULL;

    // 1. Walk PML4
    ULONGLONG pml4e = 0;
    status = ReadPhysicalUInt64(cr3 + (pml4Idx * 8), &pml4e);
    if (!NT_SUCCESS(status)) return status;
    Req->Pml4e = pml4e;
    if (!(pml4e & 1ULL)) {
        Req->FailedLevel = 1;
        return STATUS_SUCCESS;
    }

    // 2. Walk PDPT
    ULONGLONG pdpte = 0;
    status = ReadPhysicalUInt64((pml4e & PFN_MASK) + (pdptIdx * 8), &pdpte);
    if (!NT_SUCCESS(status)) return status;
    Req->Pdpte = pdpte;
    if (!(pdpte & 1ULL)) {
        Req->FailedLevel = 2;
        return STATUS_SUCCESS;
    }
    // 1 GB Huge Page (PS bit = 0x80)
    if (pdpte & 0x80ULL) {
        Req->PageSize = 0x40000000UL;
        Req->PhysicalAddress = (pdpte & 0x0000FFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
        return STATUS_SUCCESS;
    }

    // 3. Walk PD
    ULONGLONG pde = 0;
    status = ReadPhysicalUInt64((pdpte & PFN_MASK) + (pdIdx * 8), &pde);
    if (!NT_SUCCESS(status)) return status;
    Req->Pde = pde;
    if (!(pde & 1ULL)) {
        Req->FailedLevel = 3;
        return STATUS_SUCCESS;
    }
    // 2 MB Large Page (PS bit = 0x80)
    if (pde & 0x80ULL) {
        Req->PageSize = 0x200000UL;
        Req->PhysicalAddress = (pde & 0x0000FFFFFFE00000ULL) + (va & 0x1FFFFFULL);
        return STATUS_SUCCESS;
    }

    // 4. Walk PT
    ULONGLONG pte = 0;
    status = ReadPhysicalUInt64((pde & PFN_MASK) + (ptIdx * 8), &pte);
    if (!NT_SUCCESS(status)) return status;
    Req->Pte = pte;
    if (!(pte & 1ULL)) {
        Req->FailedLevel = 4;
        return STATUS_SUCCESS;
    }

    Req->PageSize = 0x1000UL;
    Req->PhysicalAddress = (pte & PFN_MASK) + offset;
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 8. Hardware MSR Read & Write (x86 / x64, with Optional Core Pinning)
// -------------------------------------------------------------------------
NTSTATUS HandleMsrIo(PMSR_IO_REQUEST Req, BOOLEAN IsWrite) {
    if (!Req) return STATUS_INVALID_PARAMETER;

#if defined(_M_IX86) || defined(_M_X64)
    GROUP_AFFINITY oldAffinity = { 0 };
    BOOLEAN pinned = FALSE;

    if (Req->CoreIndex != 0xFFFFFFFF) {
        PROCESSOR_NUMBER procNum = { 0 };
        NTSTATUS status = KeGetProcessorNumberFromIndex(Req->CoreIndex, &procNum);
        if (!NT_SUCCESS(status)) return status;

        GROUP_AFFINITY newAffinity = { 0 };
        newAffinity.Group = procNum.Group;
        newAffinity.Mask = (KAFFINITY)1ULL << procNum.Number;
        KeSetSystemGroupAffinityThread(&newAffinity, &oldAffinity);
        pinned = TRUE;
    }

    if (IsWrite) {
        __writemsr(Req->MsrIndex, Req->Value);
    }
    else {
        Req->Value = __readmsr(Req->MsrIndex);
    }

    if (pinned) {
        KeRevertToUserGroupAffinityThread(&oldAffinity);
    }
    return STATUS_SUCCESS;
#else
    UNREFERENCED_PARAMETER(IsWrite);
    return STATUS_NOT_SUPPORTED;
#endif
}

// -------------------------------------------------------------------------
// 10. Invoke Kernel Function by VA (Up to 12 Integer/Pointer Arguments)
// -------------------------------------------------------------------------
NTSTATUS InvokeKernelFunctionByVa(
    PVOID FunctionVA,
    ULONG ArgCount,
    const ULONGLONG* Args,
    PULONGLONG OutReturnValue
) {
    if (!FunctionVA || !OutReturnValue || ArgCount > MAX_KERNEL_CALL_ARGS) {
        return STATUS_INVALID_PARAMETER;
    }

    if ((ULONG_PTR)FunctionVA < (ULONG_PTR)MmSystemRangeStart || !MmIsAddressValid(FunctionVA)) {
        return STATUS_ACCESS_VIOLATION;
    }

    using fn0 = ULONGLONG(NTAPI*)();
    using fn1 = ULONGLONG(NTAPI*)(ULONGLONG);
    using fn2 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG);
    using fn3 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG);
    using fn4 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn5 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn6 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn7 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn8 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn9 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn10 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn11 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
    using fn12 = ULONGLONG(NTAPI*)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);

    ULONGLONG ret = 0;
    NTSTATUS status = STATUS_SUCCESS;

    __try {
        switch (ArgCount) {
        case 0:  ret = ((fn0)FunctionVA)(); break;
        case 1:  ret = ((fn1)FunctionVA)(Args[0]); break;
        case 2:  ret = ((fn2)FunctionVA)(Args[0], Args[1]); break;
        case 3:  ret = ((fn3)FunctionVA)(Args[0], Args[1], Args[2]); break;
        case 4:  ret = ((fn4)FunctionVA)(Args[0], Args[1], Args[2], Args[3]); break;
        case 5:  ret = ((fn5)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4]); break;
        case 6:  ret = ((fn6)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5]); break;
        case 7:  ret = ((fn7)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6]); break;
        case 8:  ret = ((fn8)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7]); break;
        case 9:  ret = ((fn9)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7], Args[8]); break;
        case 10: ret = ((fn10)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7], Args[8], Args[9]); break;
        case 11: ret = ((fn11)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7], Args[8], Args[9], Args[10]); break;
        case 12: ret = ((fn12)FunctionVA)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7], Args[8], Args[9], Args[10], Args[11]); break;
        default: return STATUS_INVALID_PARAMETER;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    *OutReturnValue = ret;
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 9. Get Kernel Base Address / Loaded Driver Info
// -------------------------------------------------------------------------
NTSTATUS GetKernelModuleInfo(const char* TargetModuleName, PULONGLONG OutImageBase, PULONG OutImageSize) {
    if (!g_ZwQuerySystemInformation) return STATUS_PROCEDURE_NOT_FOUND;
    if (!TargetModuleName || !OutImageBase || !OutImageSize) return STATUS_INVALID_PARAMETER;

    ULONG bufferSize = 0;
    NTSTATUS status = g_ZwQuerySystemInformation(SystemModuleInformation, nullptr, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH || bufferSize == 0) {
        return status;
    }

    bufferSize += 4096;
    auto modules = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, 'hlpK');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    status = g_ZwQuerySystemInformation(SystemModuleInformation, modules, bufferSize, &bufferSize);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(modules, 'hlpK');
        return status;
    }

    status = STATUS_NOT_FOUND;

    if (TargetModuleName[0] == '\0' && modules->NumberOfModules > 0) {
        *OutImageBase = (ULONGLONG)modules->Modules[0].ImageBase;
        *OutImageSize = modules->Modules[0].ImageSize;
        status = STATUS_SUCCESS;
    }
    else {
        for (ULONG i = 0; i < modules->NumberOfModules; i++) {
            const char* fileName = (const char*)(modules->Modules[i].FullPathName + modules->Modules[i].OffsetToFileName);
            if (_stricmp(fileName, TargetModuleName) == 0) {
                *OutImageBase = (ULONGLONG)modules->Modules[i].ImageBase;
                *OutImageSize = modules->Modules[i].ImageSize;
                status = STATUS_SUCCESS;
                break;
            }
        }
    }

    ExFreePoolWithTag(modules, 'hlpK');
    return status;
}

// -------------------------------------------------------------------------
// 7. Virtual Address -> Physical Address Conversion (Kernel or Target PID)
// -------------------------------------------------------------------------
NTSTATUS ConvertVaToPa(ULONG ProcessId, PVOID VirtualAddress, BOOLEAN LockPage, PULONGLONG OutPhysicalAddress) {
    if (!VirtualAddress || !OutPhysicalAddress) return STATUS_INVALID_PARAMETER;

    *OutPhysicalAddress = 0;

    // Case A: Kernel Virtual Address (ProcessId == 0)
    if (ProcessId == 0) {
        if (!MmIsAddressValid(VirtualAddress)) {
            return STATUS_UNSUCCESSFUL;
        }
        PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(VirtualAddress);
        if (pa.QuadPart == 0) return STATUS_UNSUCCESSFUL;

        *OutPhysicalAddress = (ULONGLONG)pa.QuadPart;
        return STATUS_SUCCESS;
    }

    // Case B: User-Mode Virtual Address inside a target process
    PEPROCESS targetProcess = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) return status;

    KAPC_STATE apcState;
    KeStackAttachProcess(targetProcess, &apcState);

    PMDL mdl = nullptr;
    BOOLEAN locked = FALSE;

    __try {
        if (LockPage) {
            mdl = IoAllocateMdl(VirtualAddress, 1, FALSE, FALSE, nullptr);
            if (!mdl) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                __leave;
            }
            MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
            locked = TRUE;
        }

        if (MmIsAddressValid(VirtualAddress)) {
            PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(VirtualAddress);
            if (pa.QuadPart != 0) {
                *OutPhysicalAddress = (ULONGLONG)pa.QuadPart;
                status = STATUS_SUCCESS;
            }
            else {
                status = STATUS_UNSUCCESSFUL;
            }
        }
        else {
            status = STATUS_PARTIAL_COPY;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    if (locked && mdl) {
        MmUnlockPages(mdl);
    }
    if (mdl) {
        IoFreeMdl(mdl);
    }

    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(targetProcess);
    return status;
}

// -------------------------------------------------------------------------
// 1. Read Kernel Virtual Memory -> Allocate User Buffer (PFN-Safe)
// -------------------------------------------------------------------------
NTSTATUS ReadKernelVaToNewUserBuffer(PVOID TargetVA, SIZE_T Size, PVOID* OutUserBuffer) {
    if (!TargetVA || Size == 0 || Size > MAXULONG || !OutUserBuffer) {
        return STATUS_INVALID_PARAMETER;
    }

    ULONG_PTR startAddr = reinterpret_cast<ULONG_PTR>(TargetVA);
    if (startAddr > MAXULONG_PTR - Size) {
        return STATUS_INVALID_PARAMETER;
    }

    *OutUserBuffer = nullptr;

    PVOID kTmp = ExAllocatePool2(POOL_FLAG_NON_PAGED, Size, 'rvMK');
    if (!kTmp) return STATUS_INSUFFICIENT_RESOURCES;

    MM_COPY_ADDRESS srcAddr = { 0 };
    srcAddr.VirtualAddress = TargetVA;
    SIZE_T copied = 0;

    NTSTATUS status = MmCopyMemory(kTmp, srcAddr, Size, MM_COPY_MEMORY_VIRTUAL, &copied);
    if (!NT_SUCCESS(status) || copied != Size) {
        if (!MmIsAddressValid(TargetVA)) {
            ExFreePoolWithTag(kTmp, 'rvMK');
            return NT_SUCCESS(status) ? STATUS_PARTIAL_COPY : status;
        }

        __try {
            RtlMoveMemory(kTmp, TargetVA, Size);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            ExFreePoolWithTag(kTmp, 'rvMK');
            return GetExceptionCode();
        }
    }

    PVOID userAllocBase = nullptr;
    SIZE_T regionSize = Size;
    status = ZwAllocateVirtualMemory(
        ZwCurrentProcess(), &userAllocBase, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
    );
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(kTmp, 'rvMK');
        return status;
    }

    __try {
        RtlCopyMemory(userAllocBase, kTmp, Size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &userAllocBase, &freeSize, MEM_RELEASE);
        ExFreePoolWithTag(kTmp, 'rvMK');
        return GetExceptionCode();
    }

    ExFreePoolWithTag(kTmp, 'rvMK');
    *OutUserBuffer = userAllocBase;
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 2. Write User Buffer -> Kernel Virtual Memory (Page-by-Page PA Mapping)
// -------------------------------------------------------------------------
NTSTATUS WriteUserBufferToKernelVa(PVOID TargetVA, PVOID SourceUserBuffer, SIZE_T Size) {
    if (!TargetVA || Size == 0 || Size > MAXULONG) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = ValidateUserBuffer(SourceUserBuffer, Size, FALSE);
    if (!NT_SUCCESS(status)) return status;

    PVOID kTmp = ExAllocatePool2(POOL_FLAG_NON_PAGED, Size, 'wvMK');
    if (!kTmp) return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        RtlCopyMemory(kTmp, SourceUserBuffer, Size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(kTmp, 'wvMK');
        return GetExceptionCode();
    }

    PUCHAR dstVa = (PUCHAR)TargetVA;
    PUCHAR srcBuf = (PUCHAR)kTmp;
    SIZE_T remaining = Size;

    while (remaining > 0) {
        ULONG_PTR pageOffset = (ULONG_PTR)dstVa & (PAGE_SIZE - 1);
        SIZE_T chunk = PAGE_SIZE - pageOffset;
        if (chunk > remaining) chunk = remaining;

        PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(dstVa);
        if (pa.QuadPart == 0) {
            status = STATUS_ACCESS_VIOLATION;
            break;
        }

        PHYSICAL_ADDRESS alignedPa = { 0 };
        alignedPa.QuadPart = pa.QuadPart & ~((LONGLONG)PAGE_SIZE - 1);

        PVOID mappedPage = MmMapIoSpace(alignedPa, PAGE_SIZE, MmCached);
        if (!mappedPage) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        __try {
            RtlCopyMemory((PUCHAR)mappedPage + pageOffset, srcBuf, chunk);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        MmUnmapIoSpace(mappedPage, PAGE_SIZE);
        if (!NT_SUCCESS(status)) {
            break;
        }

        dstVa += chunk;
        srcBuf += chunk;
        remaining -= chunk;
    }

    ExFreePoolWithTag(kTmp, 'wvMK');
    return status;
}

// -------------------------------------------------------------------------
// 3. Map & Unmap Physical Memory (Automatic Page Alignment)
// -------------------------------------------------------------------------
NTSTATUS MapPhysicalMemoryToUser(ULONGLONG PhysicalAddress, SIZE_T Size, PVOID* OutUserAddress) {
    if (Size == 0 || !OutUserAddress) return STATUS_INVALID_PARAMETER;

    UNICODE_STRING physMemName = RTL_CONSTANT_STRING(L"\\Device\\PhysicalMemory");
    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, &physMemName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);

    HANDLE hSection = nullptr;
    NTSTATUS status = ZwOpenSection(&hSection, SECTION_MAP_READ | SECTION_MAP_WRITE, &objAttr);
    if (!NT_SUCCESS(status)) return status;

    ULONGLONG pageOffset = PhysicalAddress & (PAGE_SIZE - 1);
    LARGE_INTEGER alignedBase;
    alignedBase.QuadPart = PhysicalAddress - pageOffset;
    SIZE_T viewSize = Size + (SIZE_T)pageOffset;

    PVOID mappedBase = nullptr;
    status = ZwMapViewOfSection(
        hSection,
        ZwCurrentProcess(),
        &mappedBase,
        0,
        viewSize,
        &alignedBase,
        &viewSize,
        ViewUnmap,
        0,
        PAGE_READWRITE
    );

    ZwClose(hSection);

    if (NT_SUCCESS(status)) {
        *OutUserAddress = (PUCHAR)mappedBase + pageOffset;
    }
    return status;
}

NTSTATUS UnmapPhysicalMemoryFromUser(PVOID MappedUserAddress) {
    if (!MappedUserAddress) return STATUS_INVALID_PARAMETER;
    return ZwUnmapViewOfSection(ZwCurrentProcess(), MappedUserAddress);
}

// -------------------------------------------------------------------------
// 4. Terminate Process (Kernel-Mode Object Handle)
// -------------------------------------------------------------------------
NTSTATUS TerminateProcessById(ULONG ProcessId, NTSTATUS ExitStatus) {
    if (ProcessId <= 4) return STATUS_ACCESS_DENIED;

    PEPROCESS targetProcess = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProcess = nullptr;
    status = ObOpenObjectByPointer(
        targetProcess,
        OBJ_KERNEL_HANDLE,
        nullptr,
        PROCESS_TERMINATE,
        *PsProcessType,
        KernelMode,
        &hProcess
    );

    ObDereferenceObject(targetProcess);
    if (!NT_SUCCESS(status)) return status;

    status = ZwTerminateProcess(hProcess, ExitStatus);
    ZwClose(hProcess);
    return status;
}

// -------------------------------------------------------------------------
// 5. Read Cross-Process Memory
// -------------------------------------------------------------------------
NTSTATUS ReadTargetProcessMemory(ULONG ProcessId, PVOID TargetAddress, PVOID UserBuffer, SIZE_T Size, PSIZE_T BytesRead) {
    if (!g_MmCopyVirtualMemory) return STATUS_PROCEDURE_NOT_FOUND;
    if (!TargetAddress || Size == 0 || !BytesRead) return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ValidateUserBuffer(UserBuffer, Size, TRUE);
    if (!NT_SUCCESS(status)) return status;

    PEPROCESS targetProcess = nullptr;
    status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) return status;

    SIZE_T copied = 0;
    status = g_MmCopyVirtualMemory(
        targetProcess,
        TargetAddress,
        PsGetCurrentProcess(),
        UserBuffer,
        Size,
        UserMode,
        &copied
    );

    ObDereferenceObject(targetProcess);

    if (NT_SUCCESS(status)) {
        *BytesRead = copied;
    }
    return status;
}

// -------------------------------------------------------------------------
// 11. Query EPROCESS Virtual Address by PID
// -------------------------------------------------------------------------
NTSTATUS GetEprocessByPid(ULONG ProcessId, PULONGLONG OutEprocess) {
    if (!OutEprocess) return STATUS_INVALID_PARAMETER;

    *OutEprocess = 0;

    PEPROCESS targetProcess = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &targetProcess);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    *OutEprocess = (ULONGLONG)targetProcess;
    ObDereferenceObject(targetProcess);
    return STATUS_SUCCESS;
}

static NTSTATUS ParseCacheType(ULONG RawCacheType, MEMORY_CACHING_TYPE* OutType) {
    switch (RawCacheType) {
    case 0: *OutType = MmNonCached;     return STATUS_SUCCESS;
    case 1: *OutType = MmCached;        return STATUS_SUCCESS;
    case 2: *OutType = MmWriteCombined; return STATUS_SUCCESS;
    default: return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS UnmapIoSpaceFromUser(PVOID MappedUserAddress) {
    if (!MappedUserAddress) return STATUS_INVALID_PARAMETER;

    for (PLIST_ENTRY entry = g_IoSpaceMappingsList.Flink; entry != &g_IoSpaceMappingsList; entry = entry->Flink) {
        auto curr = CONTAINING_RECORD(entry, IOSPACE_MAPPING_ENTRY, ListEntry);
        if (curr->MappedUserAddress == MappedUserAddress && curr->OwnerProcess == PsGetCurrentProcess()) {
            RemoveEntryList(&curr->ListEntry);
            MmUnmapLockedPages(curr->UserBaseAddress, curr->Mdl);
            IoFreeMdl(curr->Mdl);
            MmUnmapIoSpace(curr->KernelBaseAddress, curr->MappedSize);
            ExFreePoolWithTag(curr, 'oiMK');
            return STATUS_SUCCESS;
        }
    }

    return STATUS_NOT_FOUND;
}

// -------------------------------------------------------------------------
// 13. Map or Re-Map Physical Memory via MmMapIoSpace (Sub-Page Aligned)
// -------------------------------------------------------------------------
NTSTATUS MapOrRemapIoSpaceToUser(PMAP_IOSPACE_REQUEST Req) {
    if (!Req || Req->Size == 0 || Req->Size > MAXULONG) return STATUS_INVALID_PARAMETER;

    MEMORY_CACHING_TYPE cacheType;
    NTSTATUS status = ParseCacheType(Req->CacheType, &cacheType);
    if (!NT_SUCCESS(status)) return status;

    if (Req->PreviousUserAddress != 0) {
        status = UnmapIoSpaceFromUser((PVOID)Req->PreviousUserAddress);
        if (!NT_SUCCESS(status)) return status;
    }

    const ULONGLONG pageMask = ~((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG pageOffset = Req->PhysicalAddress & ((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG alignedPA = Req->PhysicalAddress & pageMask;

    if (pageOffset + Req->Size > MAXULONG) return STATUS_INVALID_PARAMETER;
    const SIZE_T spanSize = (SIZE_T)(pageOffset + Req->Size);

    PHYSICAL_ADDRESS physAddr = { 0 };
    physAddr.QuadPart = (LONGLONG)alignedPA;

    PVOID kernelBaseVa = MmMapIoSpace(physAddr, spanSize, cacheType);
    if (!kernelBaseVa) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PMDL mdl = IoAllocateMdl(kernelBaseVa, (ULONG)spanSize, FALSE, FALSE, nullptr);
    if (!mdl) {
        MmUnmapIoSpace(kernelBaseVa, spanSize);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    MmBuildMdlForNonPagedPool(mdl);

    PVOID userBaseVa = nullptr;
    __try {
        userBaseVa = MmMapLockedPagesSpecifyCache(
            mdl,
            UserMode,
            cacheType,
            nullptr,
            FALSE,
            NormalPagePriority
        );
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        userBaseVa = nullptr;
        status = GetExceptionCode();
    }

    if (!userBaseVa) {
        IoFreeMdl(mdl);
        MmUnmapIoSpace(kernelBaseVa, spanSize);
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    auto record = (PIOSPACE_MAPPING_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(IOSPACE_MAPPING_ENTRY), 'oiMK');
    if (!record) {
        MmUnmapLockedPages(userBaseVa, mdl);
        IoFreeMdl(mdl);
        MmUnmapIoSpace(kernelBaseVa, spanSize);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PVOID exactUserVa = (PUCHAR)userBaseVa + pageOffset;

    record->OwnerProcess = PsGetCurrentProcess();
    record->MappedUserAddress = exactUserVa;
    record->UserBaseAddress = userBaseVa;
    record->KernelBaseAddress = kernelBaseVa;
    record->Mdl = mdl;
    record->MappedSize = spanSize;

    InsertTailList(&g_IoSpaceMappingsList, &record->ListEntry);

    Req->MappedUserAddress = (ULONGLONG)exactUserVa;
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 14. Read & Write Arbitrary Physical Memory (PA <-> User Buffer)
// -------------------------------------------------------------------------
NTSTATUS ReadPhysicalMemoryBuffer(PPHYS_MEM_IO_REQUEST Req) {
    if (!Req || Req->Size == 0 || Req->Size > MAXULONG) return STATUS_INVALID_PARAMETER;

    MEMORY_CACHING_TYPE cacheType;
    NTSTATUS status = ParseCacheType(Req->CacheType, &cacheType);
    if (!NT_SUCCESS(status)) return status;

    status = ValidateUserBuffer((PVOID)Req->UserBuffer, (SIZE_T)Req->Size, TRUE);
    if (!NT_SUCCESS(status)) return status;

    Req->BytesTransferred = 0;

    const ULONGLONG pageMask = ~((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG pageOffset = Req->PhysicalAddress & ((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG alignedPA = Req->PhysicalAddress & pageMask;

    if (pageOffset + Req->Size > MAXULONG) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T spanSize = (SIZE_T)(pageOffset + Req->Size);

    if (Req->UseMmCopyMemory != 0) {
        PVOID kBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, spanSize, 'prMK');
        if (!kBuf) return STATUS_INSUFFICIENT_RESOURCES;

        MM_COPY_ADDRESS srcAddr = { 0 };
        srcAddr.PhysicalAddress.QuadPart = (LONGLONG)alignedPA;
        SIZE_T copied = 0;

        status = MmCopyMemory(kBuf, srcAddr, spanSize, MM_COPY_MEMORY_PHYSICAL, &copied);
        if (NT_SUCCESS(status) && copied > pageOffset) {
            const SIZE_T available = copied - (SIZE_T)pageOffset;
            const SIZE_T toCopy = (available < (SIZE_T)Req->Size) ? available : (SIZE_T)Req->Size;

            __try {
                RtlCopyMemory((PVOID)Req->UserBuffer, (PUCHAR)kBuf + pageOffset, toCopy);
                Req->BytesTransferred = toCopy;
                status = STATUS_SUCCESS;
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
            ExFreePoolWithTag(kBuf, 'prMK');
            return status;
        }
        ExFreePoolWithTag(kBuf, 'prMK');
    }

    PHYSICAL_ADDRESS physAddr = { 0 };
    physAddr.QuadPart = (LONGLONG)alignedPA;

    PVOID mapped = MmMapIoSpace(physAddr, spanSize, cacheType);
    if (!mapped) {
        return STATUS_UNSUCCESSFUL;
    }

    __try {
        RtlCopyMemory((PVOID)Req->UserBuffer, (PUCHAR)mapped + pageOffset, (SIZE_T)Req->Size);
        Req->BytesTransferred = (SIZE_T)Req->Size;
        status = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    MmUnmapIoSpace(mapped, spanSize);
    return status;
}

NTSTATUS WritePhysicalMemoryBuffer(PPHYS_MEM_IO_REQUEST Req) {
    if (!Req || Req->Size == 0 || Req->Size > MAXULONG) return STATUS_INVALID_PARAMETER;

    MEMORY_CACHING_TYPE cacheType;
    NTSTATUS status = ParseCacheType(Req->CacheType, &cacheType);
    if (!NT_SUCCESS(status)) return status;

    status = ValidateUserBuffer((PVOID)Req->UserBuffer, (SIZE_T)Req->Size, FALSE);
    if (!NT_SUCCESS(status)) return status;

    Req->BytesTransferred = 0;

    const ULONGLONG pageMask = ~((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG pageOffset = Req->PhysicalAddress & ((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG alignedPA = Req->PhysicalAddress & pageMask;

    if (pageOffset + Req->Size > MAXULONG) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T mapSize = (SIZE_T)(pageOffset + Req->Size);

    PHYSICAL_ADDRESS physAddr = { 0 };
    physAddr.QuadPart = (LONGLONG)alignedPA;

    PVOID mapped = MmMapIoSpace(physAddr, mapSize, cacheType);
    if (!mapped) {
        return STATUS_UNSUCCESSFUL;
    }

    __try {
        RtlCopyMemory((PUCHAR)mapped + pageOffset, (PVOID)Req->UserBuffer, (SIZE_T)Req->Size);
        Req->BytesTransferred = Req->Size;
        status = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    MmUnmapIoSpace(mapped, mapSize);
    return status;
}

// -------------------------------------------------------------------------
// 6. Hardware I/O Port Read & Write (x86 / x64)
// -------------------------------------------------------------------------
NTSTATUS HandlePortIo(PPORT_IO_REQUEST Req, BOOLEAN IsWrite) {
    if (!Req) return STATUS_INVALID_PARAMETER;

#if defined(_M_IX86) || defined(_M_X64)
    switch (Req->Size) {
    case 1:
        if (IsWrite) __outbyte(Req->Port, (UCHAR)(Req->Value & 0xFF));
        else Req->Value = __inbyte(Req->Port);
        break;
    case 2:
        if (IsWrite) __outword(Req->Port, (USHORT)(Req->Value & 0xFFFF));
        else Req->Value = __inword(Req->Port);
        break;
    case 4:
        if (IsWrite) __outdword(Req->Port, (ULONG)Req->Value);
        else Req->Value = __indword(Req->Port);
        break;
    default:
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
#else
    UNREFERENCED_PARAMETER(IsWrite);
    return STATUS_NOT_SUPPORTED;
#endif
}

// -------------------------------------------------------------------------
// 17. CPUID — Kernel-Mode __cpuid / __cpuidex
// -------------------------------------------------------------------------
NTSTATUS HandleCpuid(PCPUID_REQUEST Req) {
    if (!Req) return STATUS_INVALID_PARAMETER;

#if defined(_M_IX86) || defined(_M_X64)
    int cpuInfo[4] = { 0 };
    __cpuidex(cpuInfo, (int)Req->FunctionId, (int)Req->SubFunctionId);
    Req->Eax = (ULONG)cpuInfo[0];
    Req->Ebx = (ULONG)cpuInfo[1];
    Req->Ecx = (ULONG)cpuInfo[2];
    Req->Edx = (ULONG)cpuInfo[3];
    return STATUS_SUCCESS;
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

// -------------------------------------------------------------------------
// 18. Kernel Pool Allocator (NonPaged, with tracking list for cleanup)
// -------------------------------------------------------------------------
typedef struct _POOL_ALLOC_ENTRY {
    LIST_ENTRY ListEntry;
    PVOID Address;
    SIZE_T Size;
    ULONG Tag;
} POOL_ALLOC_ENTRY, * PPOOL_ALLOC_ENTRY;

static LIST_ENTRY g_PoolAllocList;
// Initialize in DriverEntry: InitializeListHead(&g_PoolAllocList);

NTSTATUS HandleAllocatePool(PALLOC_POOL_REQUEST Req) {
    if (!Req) return STATUS_INVALID_PARAMETER;
    if (Req->Size == 0 || Req->Size > (64ULL * 1024 * 1024)) return STATUS_INVALID_PARAMETER; // 64 MB max

    ULONG tag = Req->PoolTag;
    if (tag == 0) tag = 'hlpK'; // Default tag

    PVOID block = ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)Req->Size, tag);
    if (!block) return STATUS_INSUFFICIENT_RESOURCES;

    // Track allocation for cleanup
    auto record = (PPOOL_ALLOC_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(POOL_ALLOC_ENTRY), 'plMK');
    if (!record) {
        ExFreePoolWithTag(block, tag);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    record->Address = block;
    record->Size = (SIZE_T)Req->Size;
    record->Tag = tag;
    InsertTailList(&g_PoolAllocList, &record->ListEntry);

    Req->KernelAddress = (ULONGLONG)block;
    return STATUS_SUCCESS;
}

NTSTATUS HandleFreePool(PFREE_POOL_REQUEST Req) {
    if (!Req) return STATUS_INVALID_PARAMETER;
    if (!Req->KernelAddress) return STATUS_INVALID_PARAMETER;

    PVOID target = (PVOID)Req->KernelAddress;

    // Find and remove from tracking list
    for (PLIST_ENTRY entry = g_PoolAllocList.Flink; entry != &g_PoolAllocList; entry = entry->Flink) {
        auto curr = CONTAINING_RECORD(entry, POOL_ALLOC_ENTRY, ListEntry);
        if (curr->Address == target) {
            RemoveEntryList(entry);
            ExFreePoolWithTag(curr->Address, curr->Tag);
            ExFreePoolWithTag(curr, 'plMK');
            return STATUS_SUCCESS;
        }
    }

    return STATUS_NOT_FOUND; // Not in our tracking list
}

// -------------------------------------------------------------------------
// TLB Flush — proper MM-aware shootdown via KeFlushSingleTb
// -------------------------------------------------------------------------
using fnKeFlushSingleTb = VOID(NTAPI*)(PVOID VirtualAddress, BOOLEAN AllProcessors);
static fnKeFlushSingleTb g_KeFlushSingleTb = nullptr;

static VOID FlushTlbAllProcessors(PVOID VA) {
    if (g_KeFlushSingleTb) {
        g_KeFlushSingleTb(VA, TRUE);
    }
}

// ── Helper: map a physical RAM page without MmMapIoSpace ────────
static PVOID MapPhysicalRamPage(ULONGLONG AlignedPA, PMDL* OutMdl) {
    *OutMdl = NULL;

    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)AlignedPA;

    // Fast path: page already has a system VA
    PVOID va = MmGetVirtualForPhysical(pa);
    if (va)
        return va;

    // Slow path: build an MDL for one PFN and map it
    PMDL mdl = IoAllocateMdl(NULL, PAGE_SIZE, FALSE, FALSE, NULL);
    if (!mdl)
        return NULL;

    MmBuildMdlForNonPagedPool(mdl);
    PFN_NUMBER* pfnArray = MmGetMdlPfnArray(mdl);
    pfnArray[0] = (PFN_NUMBER)(AlignedPA >> PAGE_SHIFT);
    mdl->MdlFlags |= MDL_PAGES_LOCKED;
    mdl->ByteCount = PAGE_SIZE;
    mdl->ByteOffset = 0;

    va = MmMapLockedPagesSpecifyCache(
        mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority
    );
    if (!va) {
        IoFreeMdl(mdl);
        return NULL;
    }

    *OutMdl = mdl;
    return va;
}

static VOID UnmapPhysicalRamPage(PVOID Va, PMDL Mdl) {
    if (Mdl) {
        MmUnmapLockedPages(Va, Mdl);
        IoFreeMdl(Mdl);
    }
    // mdl == NULL → came from MmGetVirtualForPhysical, nothing to unmap
}

// -------------------------------------------------------------------------
// 20. Bind / Unbind User PTE — reuses existing walker + VA→PA
// -------------------------------------------------------------------------
NTSTATUS HandleBindUnbindUserPte(PBIND_USER_PTE_REQUEST Req, BOOLEAN IsRestore) {
    if (!Req || Req->UserVA == 0)
        return STATUS_INVALID_PARAMETER;

    // Bind needs KernelVA; Unbind needs saved PtePA + OriginalPte + WrittenPte
    if (!IsRestore && Req->KernelVA == 0)
        return STATUS_INVALID_PARAMETER;
    if (IsRestore && (Req->UserPtePA == 0 || Req->OriginalPte == 0 || Req->WrittenPte == 0))
        return STATUS_INVALID_PARAMETER;

    const ULONGLONG PFN_MASK = 0x0000FFFFFFFFF000ULL;
    const ULONGLONG PAGE_MASK = ~0xFFFULL;

    NTSTATUS status;

    // ── BIND path ───────────────────────────────────────────────
    if (!IsRestore) {
        Req->UserPtePA = 0;
        Req->OriginalPte = 0;
        Req->TargetPA = 0;
        Req->WrittenPte = 0;
        Req->InternalStatus = 0;

        // 1. Resolve kernel VA → PA using existing ConvertVaToPa
        ULONGLONG targetPA = 0;
        status = ConvertVaToPa(
            Req->TargetPid,
            (PVOID)Req->KernelVA,
            FALSE,     // No lock needed for kernel pages
            &targetPA
        );
        if (!NT_SUCCESS(status)) {
            Req->InternalStatus = status;
            return status;
        }
        Req->TargetPA = targetPA;

        ULONGLONG targetPFN = targetPA & PFN_MASK;

        // 2. Walk user VA page tables using existing WalkPageTablesForProcess
        WALK_PAGE_TABLES_REQUEST walk = { 0 };
        walk.ProcessId = Req->ProcessId;
        walk.VirtualAddress = Req->UserVA;

        status = WalkPageTablesForProcess(&walk);
        if (!NT_SUCCESS(status) || walk.FailedLevel != 0) {
            Req->InternalStatus = NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;
            return Req->InternalStatus;
        }

        // Reject large pages — PTE remapping only works on 4KB pages
        if (walk.PageSize != 0x1000) {
            Req->InternalStatus = STATUS_NOT_SUPPORTED;
            return STATUS_NOT_SUPPORTED;
        }

        // 3. Derive PTE physical address from PDE (same math as your ps1)
        ULONGLONG ptPageBase = walk.Pde & PFN_MASK;
        ULONGLONG ptIndex = (Req->UserVA >> 12) & 0x1FFULL;
        ULONGLONG ptePA = ptPageBase + (ptIndex * 8);
        Req->UserPtePA = ptePA;

        // 4. Map PTE page, CAS write
        ULONGLONG pageOffset = ptePA & 0xFFF;
        ULONGLONG alignedPtePA = ptePA & PAGE_MASK;

        PMDL pteMdl = NULL;
        PVOID mappedPage = MapPhysicalRamPage(alignedPtePA, &pteMdl);
        if (!mappedPage) {
            Req->InternalStatus = STATUS_INSUFFICIENT_RESOURCES;
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        __try {
            volatile LONGLONG* pteSlot =
                (volatile LONGLONG*)((PUCHAR)mappedPage + pageOffset);

            LONGLONG origVal = *pteSlot;
            Req->OriginalPte = (ULONGLONG)origVal;

            // Preserve original flags (Accessed, Dirty, caching, NX, etc.),
            // only swap the PFN — matches what the working BYOVD version does
            ULONGLONG newPte = ((ULONGLONG)origVal & ~PFN_MASK) | targetPFN;

            // CAS — catch if OS modified PTE between walk and now
            LONGLONG prev = InterlockedCompareExchange64(
                (volatile LONGLONG*)pteSlot,
                (LONGLONG)newPte,
                origVal
            );

            if (prev != origVal) {
                UnmapPhysicalRamPage(mappedPage, pteMdl);
                Req->InternalStatus = STATUS_RETRY;
                return STATUS_RETRY;
            }

            MemoryBarrier();
            Req->WrittenPte = newPte;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            UnmapPhysicalRamPage(mappedPage, pteMdl);
            Req->InternalStatus = GetExceptionCode();
            return GetExceptionCode();
        }

        UnmapPhysicalRamPage(mappedPage, pteMdl);

        // 5. Flush TLB on all cores
        FlushTlbAllProcessors((PVOID)(Req->UserVA & PAGE_MASK));

        Req->InternalStatus = STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    // ── UNBIND path ─────────────────────────────────────────────
    ULONGLONG ptePA = Req->UserPtePA;
    ULONGLONG pageOffset = ptePA & 0xFFF;
    ULONGLONG alignedPtePA = ptePA & PAGE_MASK;

    PMDL pteMdl = NULL;
    PVOID mappedPage = MapPhysicalRamPage(alignedPtePA, &pteMdl);
    if (!mappedPage) {
        Req->InternalStatus = STATUS_INSUFFICIENT_RESOURCES;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = STATUS_SUCCESS;

    __try {
        volatile LONGLONG* pteSlot =
            (volatile LONGLONG*)((PUCHAR)mappedPage + pageOffset);

        // CAS — only restore if PTE still holds what WE wrote
        LONGLONG prev = InterlockedCompareExchange64(
            (volatile LONGLONG*)pteSlot,
            (LONGLONG)Req->OriginalPte,
            (LONGLONG)Req->WrittenPte
        );

        if (prev != (LONGLONG)Req->WrittenPte) {
            Req->InternalStatus = STATUS_DATA_OVERRUN;
            status = STATUS_DATA_OVERRUN;
        }
        else {
            MemoryBarrier();
            Req->InternalStatus = STATUS_SUCCESS;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        Req->InternalStatus = status;
    }

    UnmapPhysicalRamPage(mappedPage, pteMdl);

    if (NT_SUCCESS(status)) {
        FlushTlbAllProcessors((PVOID)(Req->UserVA & PAGE_MASK));
    }

    return status;
}

// -------------------------------------------------------------------------
// 21. Unlink _EPROCESS ActiveProcessLinks by EPROCESS VA + Offset
// -------------------------------------------------------------------------

static NTSTATUS ResolveTargetEprocess(
    _In_ const UNLINK_EPROCESS_REQUEST* Req,
    _Out_ PEPROCESS* OutProcess,
    _Out_ BOOLEAN* NeedsDereference
) {
    *OutProcess = nullptr;
    *NeedsDereference = FALSE;

    switch (Req->Mode) {
    case UNLINK_BY_EPROCESS_VA: {
        if (Req->EprocessAddress == 0 || Req->EprocessAddress < (ULONG_PTR)MmSystemRangeStart) {
            return STATUS_INVALID_ADDRESS;
        }
        *OutProcess = (PEPROCESS)(ULONG_PTR)Req->EprocessAddress;
        return STATUS_SUCCESS;
    }
    case UNLINK_BY_PID: {
        if (Req->TargetPid == 0) {
            return STATUS_INVALID_PARAMETER;
        }
        PEPROCESS proc = nullptr;
        NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Req->TargetPid, &proc);
        if (!NT_SUCCESS(st) || !proc) {
            return NT_SUCCESS(st) ? STATUS_NOT_FOUND : st;
        }
        *OutProcess = proc;
        *NeedsDereference = TRUE;
        return STATUS_SUCCESS;
    }
    case UNLINK_BY_HANDLE: {
        if (Req->ProcessHandle == 0) {
            return STATUS_INVALID_PARAMETER;
        }
        PEPROCESS proc = nullptr;
        NTSTATUS st = ObReferenceObjectByHandle(
            (HANDLE)(ULONG_PTR)Req->ProcessHandle,
            0,
            *PsProcessType,
            ExGetPreviousMode(),
            (PVOID*)&proc,
            nullptr
        );
        if (!NT_SUCCESS(st) || !proc) {
            return NT_SUCCESS(st) ? STATUS_INVALID_HANDLE : st;
        }
        *OutProcess = proc;
        *NeedsDereference = TRUE;
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS HandleUnlinkEprocess(PUNLINK_EPROCESS_REQUEST Req) {
    if (!Req) return STATUS_INVALID_PARAMETER;
    Req->InternalStatus = STATUS_INVALID_PARAMETER;

    if (Req->ActiveProcessLinksOff == 0 || Req->ActiveProcessLinksOff > 0x2000) {
        return STATUS_INVALID_PARAMETER;
    }

    PEPROCESS targetProcess = nullptr;
    BOOLEAN shouldDereference = FALSE;
    NTSTATUS resolveStatus = ResolveTargetEprocess(Req, &targetProcess, &shouldDereference);
    if (!NT_SUCCESS(resolveStatus) || !targetProcess) {
        Req->InternalStatus = resolveStatus;
        return resolveStatus;
    }

    PUCHAR entryAddr = (PUCHAR)targetProcess + Req->ActiveProcessLinksOff;

    if ((ULONG_PTR)entryAddr < (ULONG_PTR)MmSystemRangeStart ||
        !MmIsAddressValid(targetProcess) ||
        !MmIsAddressValid(entryAddr) ||
        !MmIsAddressValid(entryAddr + sizeof(PVOID))) {
        if (shouldDereference) ObDereferenceObject(targetProcess);
        Req->InternalStatus = STATUS_ACCESS_VIOLATION;
        return STATUS_ACCESS_VIOLATION;
    }

    __try {
        PLIST_ENTRY entry = (PLIST_ENTRY)entryAddr;
        PLIST_ENTRY flink = entry->Flink;
        PLIST_ENTRY blink = entry->Blink;

        if (!flink || !blink ||
            (ULONG_PTR)flink < (ULONG_PTR)MmSystemRangeStart ||
            (ULONG_PTR)blink < (ULONG_PTR)MmSystemRangeStart ||
            !MmIsAddressValid(flink) ||
            !MmIsAddressValid(blink)) {
            if (shouldDereference) ObDereferenceObject(targetProcess);
            Req->InternalStatus = STATUS_INVALID_ADDRESS;
            return STATUS_INVALID_ADDRESS;
        }

        flink->Blink = blink;
        blink->Flink = flink;

        entry->Flink = entry;
        entry->Blink = entry;

        MemoryBarrier();
        if (shouldDereference) ObDereferenceObject(targetProcess);
        Req->InternalStatus = STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        NTSTATUS exCode = GetExceptionCode();
        if (shouldDereference) ObDereferenceObject(targetProcess);
        Req->InternalStatus = exCode;
        return exCode;
    }
}

static ULONG_PTR NTAPI InvLpgIpiCallback(_In_ ULONG_PTR Context) {
    PVOID va = reinterpret_cast<PVOID>(Context);
    __invlpg(va);
    return 0;
}

static VOID FlushTlbForVaInCurrentContext(_In_ PVOID Va) {
    if (g_KeFlushSingleTb) {
        g_KeFlushSingleTb(Va, TRUE);
        return;
    }

    __invlpg(Va);
    KeIpiGenericCall(InvLpgIpiCallback, reinterpret_cast<ULONG_PTR>(Va));
}

NTSTATUS HandleSetPageBits(_Inout_ PSET_PAGE_BITS_REQUEST Req) {
    if (!Req || Req->ProcessId == 0)
        return STATUS_INVALID_PARAMETER;

    if (Req->VirtualAddress == 0)
        return STATUS_INVALID_PARAMETER;

    const ULONGLONG PAGE_MASK = ~((ULONGLONG)PAGE_SIZE - 1ULL);
    const ULONGLONG PFN_MASK  = 0x0000FFFFFFFFF000ULL;
    const ULONGLONG PTE_P     = 1ULL << 0;
    const ULONGLONG PTE_RW    = 1ULL << 1;
    const ULONGLONG PTE_NX    = 1ULL << 63;

    const ULONG     pid       = Req->ProcessId;
    const ULONGLONG alignedVa = Req->VirtualAddress & PAGE_MASK;

    PEPROCESS targetProcess = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(pid), &targetProcess);
    if (!NT_SUCCESS(status) || !targetProcess)
        return NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;

    WALK_PAGE_TABLES_REQUEST walk = { 0 };
    walk.ProcessId       = pid;
    walk.VirtualAddress  = alignedVa;

    status = WalkPageTablesForProcess(&walk);
    if (!NT_SUCCESS(status) || walk.FailedLevel != 0 ||
        walk.PageSize != PAGE_SIZE || walk.Pde == 0) {
        ObDereferenceObject(targetProcess);
        return NT_SUCCESS(status) ? STATUS_NOT_SUPPORTED : status;
    }

    const ULONGLONG ptePA   = (walk.Pde & PFN_MASK) + (((alignedVa >> 12) & 0x1FFULL) * 8ULL);
    const ULONGLONG pteOff  = ptePA & (PAGE_SIZE - 1ULL);
    const ULONGLONG ptePage = ptePA & PAGE_MASK;

    PMDL pteMdl = nullptr;
    PVOID mapped = MapPhysicalRamPage(ptePage, &pteMdl);
    if (!mapped) {
        ObDereferenceObject(targetProcess);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    BOOLEAN attached    = FALSE;
    KAPC_STATE apcState = { 0 };
    BOOLEAN shouldFlush = FALSE;

    // Zero the output field before entering __try
    Req->PreviousPte = 0;

    __try {
        volatile LONG64* slot = reinterpret_cast<volatile LONG64*>(
            static_cast<PUCHAR>(mapped) + pteOff);
        const ULONGLONG prev = static_cast<ULONGLONG>(*slot);
        ULONGLONG next = prev;

        switch (Req->AccessType) {
        case PAGE_ACCESS_READ:
            next = (prev | PTE_P | PTE_NX) & ~PTE_RW;
            break;
        case PAGE_ACCESS_WRITE:
            next = (prev | PTE_P | PTE_RW | PTE_NX);
            break;
        case PAGE_ACCESS_EXECUTE:
            next = (prev | PTE_P) & ~(PTE_RW | PTE_NX);
            break;
        case PAGE_ACCESS_RWX:
            next = (prev | PTE_P | PTE_RW) & ~PTE_NX;
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            __leave;
        }

        if (next != prev) {
            const LONG64 exchanged = InterlockedCompareExchange64(
                slot,
                static_cast<LONG64>(next),
                static_cast<LONG64>(prev)
            );
            if (static_cast<ULONGLONG>(exchanged) != prev) {
                status = STATUS_RETRY;
                __leave;
            }
            MemoryBarrier();
            shouldFlush = TRUE;
        }

        // >>> FIX: write to dedicated output field, VirtualAddress stays intact
        Req->PreviousPte = prev;

        status = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    UnmapPhysicalRamPage(mapped, pteMdl);

    if (NT_SUCCESS(status) && shouldFlush) {
        const HANDLE currentPid = PsGetCurrentProcessId();
        const BOOLEAN isKernelVa = (alignedVa >= (ULONGLONG)MmSystemRangeStart);

        if (!isKernelVa && currentPid != ULongToHandle(pid)) {
            KeStackAttachProcess(targetProcess, &apcState);
            attached = TRUE;
        }

        FlushTlbForVaInCurrentContext(reinterpret_cast<PVOID>(alignedVa));

        if (attached)
            KeUnstackDetachProcess(&apcState);
    }

    ObDereferenceObject(targetProcess);
    return status;
}

/*
 * HandleMdlWrite – Write to a kernel VA by building an MDL over the
 * target range, then remapping it with read/write access.  This bypasses
 * PTE read-only bits without touching CR0 or walking page tables.
 *
 * Flow:
 *   1. Validate TargetVA is in kernel space and Size is within cap.
 *   2. Copy inline payload from the user request into a kernel buffer.
 *   3. For each page span:
 *        a. IoAllocateMdl over the target kernel VA range.
 *        b. MmBuildMdlForNonPagedPool to describe the existing pages.
 *        c. MmMapLockedPagesSpecifyCache into kernel space with RW access.
 *        d. RtlCopyMemory through the new mapping.
 *        e. Unmap + free MDL.
 */
NTSTATUS HandleMdlWrite(PVOID InputBuffer, ULONG InputLength) {

    if (InputLength < sizeof(MDL_WRITE_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    PMDL_WRITE_REQUEST Req = (PMDL_WRITE_REQUEST)InputBuffer;

    if (Req->Size == 0 || Req->Size > MDL_WRITE_MAX_SIZE)
        return STATUS_INVALID_PARAMETER;

    // Inline data starts right after the header
    ULONG expectedLen = sizeof(MDL_WRITE_REQUEST) + Req->Size;
    if (InputLength < expectedLen)
        return STATUS_BUFFER_TOO_SMALL;

    PVOID targetVa = (PVOID)Req->TargetVA;

    // Must be a kernel address
    if ((ULONG_PTR)targetVa < (ULONG_PTR)MmSystemRangeStart)
        return STATUS_INVALID_PARAMETER;

    PUCHAR payloadSrc = (PUCHAR)Req + sizeof(MDL_WRITE_REQUEST);

    // Copy payload into a non-paged kernel buffer first
    // (the user-mode buffer in METHOD_BUFFERED is already copied to
    //  system buffer by the I/O manager, but be defensive)
    PVOID dataBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, Req->Size, 'dwMK');
    if (!dataBuf)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(dataBuf, payloadSrc, Req->Size);

    // Process page by page (target range may span multiple pages)
    PUCHAR dstVa  = (PUCHAR)targetVa;
    PUCHAR srcBuf = (PUCHAR)dataBuf;
    SIZE_T remaining = (SIZE_T)Req->Size;
    NTSTATUS status = STATUS_SUCCESS;

    while (remaining > 0) {
        ULONG_PTR pageOffset = (ULONG_PTR)dstVa & (PAGE_SIZE - 1);
        SIZE_T chunk = PAGE_SIZE - pageOffset;
        if (chunk > remaining) chunk = remaining;

        // Build MDL describing the target kernel page(s)
        PMDL mdl = IoAllocateMdl(dstVa, (ULONG)chunk, FALSE, FALSE, nullptr);
        if (!mdl) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        __try {
            MmBuildMdlForNonPagedPool(mdl);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            IoFreeMdl(mdl);
            status = GetExceptionCode();
            break;
        }

        // Remap with RW into kernel space
        PVOID rwMapping = nullptr;
        __try {
            rwMapping = MmMapLockedPagesSpecifyCache(
                mdl,
                KernelMode,
                MmCached,
                nullptr,
                FALSE,
                NormalPagePriority
            );
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            IoFreeMdl(mdl);
            status = GetExceptionCode();
            break;
        }

        if (!rwMapping) {
            IoFreeMdl(mdl);
            status = STATUS_UNSUCCESSFUL;
            break;
        }

        // Write through the writable alias
        __try {
            RtlCopyMemory(rwMapping, srcBuf, chunk);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        MmUnmapLockedPages(rwMapping, mdl);
        IoFreeMdl(mdl);

        if (!NT_SUCCESS(status))
            break;

        dstVa     += chunk;
        srcBuf    += chunk;
        remaining -= chunk;
    }

    ExFreePoolWithTag(dataBuf, 'dwMK');
    return status;
}


/*
 * HandleAtomicPatch – Perform an 8-byte atomic compare-exchange at a
 * kernel VA by mapping its backing physical page via MmMapIoSpace, then
 * using InterlockedCompareExchange64 on the writable alias.
 *
 * Returns the previous value at the target address in Req->PreviousValue.
 * STATUS_SUCCESS is returned regardless of whether the exchange succeeded;
 * the caller compares PreviousValue against ExpectedValue to know.
 */
NTSTATUS HandleAtomicPatch(PATOMIC_PATCH_REQUEST Req) {

    if (!Req)
        return STATUS_INVALID_PARAMETER;

    PVOID targetVa = (PVOID)Req->TargetVA;

    // Must be kernel address
    if ((ULONG_PTR)targetVa < (ULONG_PTR)MmSystemRangeStart)
        return STATUS_INVALID_PARAMETER;

    // Must be 8-byte aligned for InterlockedCompareExchange64
    if ((ULONG_PTR)targetVa & 7)
        return STATUS_DATATYPE_MISALIGNMENT;

    // Get the physical address
    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(targetVa);
    if (pa.QuadPart == 0)
        return STATUS_ACCESS_VIOLATION;

    // Map the full page containing the target
    PHYSICAL_ADDRESS alignedPa = { 0 };
    alignedPa.QuadPart = pa.QuadPart & ~((LONGLONG)PAGE_SIZE - 1);

    PVOID mappedPage = MmMapIoSpace(alignedPa, PAGE_SIZE, MmCached);
    if (!mappedPage)
        return STATUS_INSUFFICIENT_RESOURCES;

    // Offset within the mapped page
    ULONG_PTR offset = pa.QuadPart & (PAGE_SIZE - 1);
    volatile LONG64* target = (volatile LONG64*)((PUCHAR)mappedPage + offset);

    NTSTATUS status = STATUS_SUCCESS;

    __try {
        LONG64 prev = InterlockedCompareExchange64(
            target,
            Req->NewValue,
            Req->ExpectedValue
        );
        Req->PreviousValue = prev;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    MmUnmapIoSpace(mappedPage, PAGE_SIZE);
    return status;
}

// ── Driver.cpp — HVCI detection helper ──

// CodeIntegrityOptions bit definitions
#define CODEINTEGRITY_OPTION_ENABLED              0x0001
#define CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED    0x0400

typedef struct _SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION, * PSYSTEM_CODEINTEGRITY_INFORMATION;

// SystemCodeIntegrityInformation class = 103 (0x67)
#define SystemCodeIntegrityInformation  103

/*
 * IsHvciEnforced — query the kernel for active HVCI status.
 *
 * Returns TRUE  if HVCI (Hypervisor-enforced Code Integrity) is active.
 *         FALSE if only base Hyper-V is running (WSL2, Docker, sandbox)
 *               or no hypervisor at all.
 *
 * Uses ZwQuerySystemInformation which the driver already resolves
 * dynamically in DriverEntry (g_ZwQuerySystemInformation).
 */
static BOOLEAN IsHvciEnforced(void) {

    if (!g_ZwQuerySystemInformation)
        return FALSE;       // can't check — assume safe

    SYSTEM_CODEINTEGRITY_INFORMATION ci = { 0 };
    ci.Length = sizeof(ci);

    NTSTATUS status = g_ZwQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &ci,
        sizeof(ci),
        NULL
    );

    if (!NT_SUCCESS(status))
        return FALSE;       // query failed — assume safe

    return (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
}


// ── Driver.cpp — updated HandleCr0Write ──

#define CR0_WRITE_MAX_SIZE  0x10000UL   // 64 KB cap

NTSTATUS HandleCr0Write(_In_ PVOID SystemBuffer, _In_ ULONG InputLength) {
    if (!SystemBuffer || InputLength < sizeof(CR0_WRITE_REQUEST))
        return STATUS_INVALID_PARAMETER;

    auto* Req = static_cast<PCR0_WRITE_REQUEST>(SystemBuffer);

    if (Req->TargetVA == 0 || Req->Size == 0)
        return STATUS_INVALID_PARAMETER;

    if (Req->Size > CR0_WRITE_MAX_SIZE)
        return STATUS_INVALID_PARAMETER;

    if (InputLength < sizeof(CR0_WRITE_REQUEST) + Req->Size)
        return STATUS_BUFFER_TOO_SMALL;

    // Kernel VAs only
    if (Req->TargetVA < (ULONGLONG)MmSystemRangeStart)
        return STATUS_INVALID_ADDRESS;

    PUCHAR src = reinterpret_cast<PUCHAR>(Req) + sizeof(CR0_WRITE_REQUEST);
    PVOID  dst = reinterpret_cast<PVOID>(Req->TargetVA);

    // ---------------------------------------------------------------
    //  HVCI check — replaces blanket CPUID hypervisor detection.
    //
    //  Hypervisor present + HVCI OFF  → CR0.WP clear is SAFE
    //      (Hyper-V is there for WSL2/Docker/sandbox but doesn't
    //       trap CR0 writes — no VMCS mask on CR0.WP)
    //
    //  Hypervisor present + HVCI ON   → CR0.WP clear will BSOD
    //      (HyperGuard monitors CR0.WP, triggers
    //       CRITICAL_STRUCTURE_CORRUPTION bugcheck)
    //
    //  No hypervisor                  → always safe
    // ---------------------------------------------------------------
    if (IsHvciEnforced()) {
        return STATUS_NOT_SUPPORTED;
    }

    NTSTATUS status = STATUS_SUCCESS;
    KIRQL oldIrql;

    KeRaiseIrql(DISPATCH_LEVEL, &oldIrql);

    __try {
        const ULONG_PTR cr0 = __readcr0();

        _disable();
        __writecr0(cr0 & ~0x10000ULL);     // Clear WP (bit 16)

        RtlCopyMemory(dst, src, Req->Size);

        __writecr0(cr0);                    // Restore saved CR0
        _enable();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // Force WP back on — use read-modify-write since the saved
        // cr0 is scoped to __try and may not be accessible in some
        // compiler configurations.
        _disable();
        {
            ULONG_PTR fixCr0 = __readcr0();
            fixCr0 |= 0x10000ULL;           // Force WP back on
            __writecr0(fixCr0);
        }
        _enable();

        status = GetExceptionCode();
    }

    KeLowerIrql(oldIrql);
    return status;
}

/*
 * HandleMdlProtectWrite – Write to a kernel VA by temporarily changing
 * the MDL system mapping's protection to PAGE_READWRITE via
 * MmProtectMdlSystemAddress instead of creating a second VA alias.
 *
 * Uses the same MDL_WRITE_REQUEST struct and 64 KB cap as HandleMdlWrite.
 */
NTSTATUS HandleMdlProtectWrite(PVOID InputBuffer, ULONG InputLength) {

    if (InputLength < sizeof(MDL_WRITE_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    PMDL_WRITE_REQUEST Req = (PMDL_WRITE_REQUEST)InputBuffer;

    if (Req->Size == 0 || Req->Size > MDL_WRITE_MAX_SIZE)
        return STATUS_INVALID_PARAMETER;

    ULONG expectedLen = sizeof(MDL_WRITE_REQUEST) + Req->Size;
    if (InputLength < expectedLen)
        return STATUS_BUFFER_TOO_SMALL;

    PVOID targetVa = (PVOID)Req->TargetVA;

    if ((ULONG_PTR)targetVa < (ULONG_PTR)MmSystemRangeStart)
        return STATUS_INVALID_PARAMETER;

    PUCHAR payloadSrc = (PUCHAR)Req + sizeof(MDL_WRITE_REQUEST);

    PVOID dataBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, Req->Size, 'pMKH');
    if (!dataBuf)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(dataBuf, payloadSrc, Req->Size);

    PUCHAR dstVa = (PUCHAR)targetVa;
    PUCHAR srcBuf = (PUCHAR)dataBuf;
    SIZE_T remaining = (SIZE_T)Req->Size;
    NTSTATUS status = STATUS_SUCCESS;

    while (remaining > 0) {
        ULONG_PTR pageOffset = (ULONG_PTR)dstVa & (PAGE_SIZE - 1);
        SIZE_T chunk = PAGE_SIZE - pageOffset;
        if (chunk > remaining) chunk = remaining;

        PMDL mdl = IoAllocateMdl(dstVa, (ULONG)chunk, FALSE, FALSE, nullptr);
        if (!mdl) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            IoFreeMdl(mdl);
            status = GetExceptionCode();
            break;
        }

        PVOID systemVa = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        if (!systemVa) {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            status = STATUS_UNSUCCESSFUL;
            break;
        }

        status = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
        if (!NT_SUCCESS(status)) {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            break;
        }

        __try {
            RtlCopyMemory(systemVa, srcBuf, chunk);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        MmProtectMdlSystemAddress(mdl, PAGE_READONLY);

        MmUnlockPages(mdl);
        IoFreeMdl(mdl);

        if (!NT_SUCCESS(status))
            break;

        dstVa += chunk;
        srcBuf += chunk;
        remaining -= chunk;
    }

    ExFreePoolWithTag(dataBuf, 'pMKH');
    return status;
}

// -------------------------------------------------------------------------
// IRP Dispatchers & DriverEntry
// -------------------------------------------------------------------------
NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sysBuf = Irp->AssociatedIrp.SystemBuffer;

switch (code) {
    case IOCTL_SET_PAGE_BITS:
    if (inLen >= sizeof(SET_PAGE_BITS_REQUEST)) {
        status = HandleSetPageBits(static_cast<PSET_PAGE_BITS_REQUEST>(sysBuf));
    }
    else {
        status = STATUS_BUFFER_TOO_SMALL;
    }
    break;

    case IOCTL_MDL_PROTECT_WRITE:
    {
        status = HandleMdlProtectWrite(sysBuf, inLen);
        info = 0;
        break;
    }
	
	case IOCTL_MDL_WRITE:
    {
        status = HandleMdlWrite(sysBuf, inLen);
        info = 0;
        break;
    }
	
	
	case IOCTL_CR0_WRITE:
    if (inLen >= sizeof(CR0_WRITE_REQUEST)) {
        status = HandleCr0Write(sysBuf, inLen);
    }
    else {
        status = STATUS_BUFFER_TOO_SMALL;
    }
    break;

    case IOCTL_ATOMIC_PATCH:
    {
        if (inLen < sizeof(ATOMIC_PATCH_REQUEST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        PATOMIC_PATCH_REQUEST apReq = (PATOMIC_PATCH_REQUEST)sysBuf;
        status = HandleAtomicPatch(apReq);
        if (NT_SUCCESS(status)) {
            info = sizeof(ATOMIC_PATCH_REQUEST);
        }
        break;
    }

    case IOCTL_UNLINK_EPROCESS:
    if (inLen >= sizeof(UNLINK_EPROCESS_REQUEST) && outLen >= sizeof(UNLINK_EPROCESS_REQUEST)) {
        status = HandleUnlinkEprocess((PUNLINK_EPROCESS_REQUEST)sysBuf);
        if (NT_SUCCESS(status)) info = sizeof(UNLINK_EPROCESS_REQUEST);
    }
    else {
        status = STATUS_BUFFER_TOO_SMALL;
    }
    break;
    case IOCTL_BIND_USER_PTE:
        if (inLen >= sizeof(BIND_USER_PTE_REQUEST) && outLen >= sizeof(BIND_USER_PTE_REQUEST)) {
            status = HandleBindUnbindUserPte((PBIND_USER_PTE_REQUEST)sysBuf, FALSE);
            if (NT_SUCCESS(status)) info = sizeof(BIND_USER_PTE_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_UNBIND_USER_PTE:
        if (inLen >= sizeof(BIND_USER_PTE_REQUEST) && outLen >= sizeof(BIND_USER_PTE_REQUEST)) {
            status = HandleBindUnbindUserPte((PBIND_USER_PTE_REQUEST)sysBuf, TRUE);
            if (NT_SUCCESS(status)) info = sizeof(BIND_USER_PTE_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_VA_TO_PA:
        if (inLen >= sizeof(VA_TO_PA_REQUEST) && outLen >= sizeof(VA_TO_PA_REQUEST)) {
            auto req = (PVA_TO_PA_REQUEST)sysBuf;
            ULONGLONG pa = 0;
            status = ConvertVaToPa(
                req->ProcessId,
                (PVOID)req->VirtualAddress,
                req->LockPage != 0,
                &pa
            );
            if (NT_SUCCESS(status)) {
                req->PhysicalAddress = pa;
                info = sizeof(VA_TO_PA_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_READ_AND_ALLOC_VA:
        if (inLen >= sizeof(READ_VA_REQUEST) && outLen >= sizeof(READ_VA_REQUEST)) {
            auto req = (PREAD_VA_REQUEST)sysBuf;
            PVOID userPtr = nullptr;
            status = ReadKernelVaToNewUserBuffer((PVOID)req->TargetVA, (SIZE_T)req->Size, &userPtr);
            if (NT_SUCCESS(status)) {
                req->AllocatedUserPtr = (ULONGLONG)userPtr;
                info = sizeof(READ_VA_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_WRITE_KERNEL_VA:
        if (inLen >= sizeof(WRITE_VA_REQUEST)) {
            auto req = (PWRITE_VA_REQUEST)sysBuf;
            status = WriteUserBufferToKernelVa((PVOID)req->TargetVA, (PVOID)req->SourceUserBuffer, (SIZE_T)req->Size);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_WALK_PAGE_TABLES:
        if (inLen >= sizeof(WALK_PAGE_TABLES_REQUEST) && outLen >= sizeof(WALK_PAGE_TABLES_REQUEST)) {
            status = WalkPageTablesForProcess((PWALK_PAGE_TABLES_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) {
                info = sizeof(WALK_PAGE_TABLES_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_MAP_PHYSICAL_MEM:
        if (inLen >= sizeof(MAP_PHYS_REQUEST) && outLen >= sizeof(MAP_PHYS_REQUEST)) {
            auto req = (PMAP_PHYS_REQUEST)sysBuf;
            PVOID mappedPtr = nullptr;
            status = MapPhysicalMemoryToUser(req->PhysicalAddress, (SIZE_T)req->Size, &mappedPtr);
            if (NT_SUCCESS(status)) {
                req->MappedUserAddress = (ULONGLONG)mappedPtr;
                info = sizeof(MAP_PHYS_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_MAP_IO_SPACE:
        if (inLen >= sizeof(MAP_IOSPACE_REQUEST) && outLen >= sizeof(MAP_IOSPACE_REQUEST)) {
            status = MapOrRemapIoSpaceToUser((PMAP_IOSPACE_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) {
                info = sizeof(MAP_IOSPACE_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_UNMAP_IO_SPACE:
        if (inLen >= sizeof(UNMAP_IOSPACE_REQUEST)) {
            auto req = (PUNMAP_IOSPACE_REQUEST)sysBuf;
            status = UnmapIoSpaceFromUser((PVOID)req->MappedUserAddress);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_READ_PHYSICAL_MEM:
        if (inLen >= sizeof(PHYS_MEM_IO_REQUEST) && outLen >= sizeof(PHYS_MEM_IO_REQUEST)) {
            status = ReadPhysicalMemoryBuffer((PPHYS_MEM_IO_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) {
                info = sizeof(PHYS_MEM_IO_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_WRITE_PHYSICAL_MEM:
        if (inLen >= sizeof(PHYS_MEM_IO_REQUEST) && outLen >= sizeof(PHYS_MEM_IO_REQUEST)) {
            status = WritePhysicalMemoryBuffer((PPHYS_MEM_IO_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) {
                info = sizeof(PHYS_MEM_IO_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_UNMAP_PHYSICAL_MEM:
        if (inLen >= sizeof(UNMAP_PHYS_REQUEST)) {
            auto req = (PUNMAP_PHYS_REQUEST)sysBuf;
            status = UnmapPhysicalMemoryFromUser((PVOID)req->MappedUserAddress);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_TERMINATE_PROCESS:
        if (inLen >= sizeof(TERMINATE_PROC_REQUEST)) {
            auto req = (PTERMINATE_PROC_REQUEST)sysBuf;
            status = TerminateProcessById(req->ProcessId, req->ExitStatus);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_GET_EPROCESS:
        if (inLen >= sizeof(GET_EPROCESS_REQUEST) && outLen >= sizeof(GET_EPROCESS_REQUEST)) {
            auto req = (PGET_EPROCESS_REQUEST)sysBuf;
            ULONGLONG eprocess = 0;
            status = GetEprocessByPid(req->ProcessId, &eprocess);
            if (NT_SUCCESS(status)) {
                req->EprocessAddress = eprocess;
                info = sizeof(GET_EPROCESS_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_READ_PROCESS_MEM:
        if (inLen >= sizeof(READ_PROC_MEM_REQUEST) && outLen >= sizeof(READ_PROC_MEM_REQUEST)) {
            auto req = (PREAD_PROC_MEM_REQUEST)sysBuf;
            SIZE_T bytesRead = 0;
            status = ReadTargetProcessMemory(
                req->ProcessId,
                (PVOID)req->TargetAddress,
                (PVOID)req->UserBuffer,
                (SIZE_T)req->Size,
                &bytesRead
            );
            if (NT_SUCCESS(status)) {
                req->BytesRead = bytesRead;
                info = sizeof(READ_PROC_MEM_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_MSR_READ:
        if (inLen >= sizeof(MSR_IO_REQUEST) && outLen >= sizeof(MSR_IO_REQUEST)) {
            status = HandleMsrIo((PMSR_IO_REQUEST)sysBuf, FALSE);
            if (NT_SUCCESS(status)) info = sizeof(MSR_IO_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_MSR_WRITE:
        if (inLen >= sizeof(MSR_IO_REQUEST)) {
            status = HandleMsrIo((PMSR_IO_REQUEST)sysBuf, TRUE);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    case IOCTL_WRITE_PROCESS_MEM:
        if (inLen >= sizeof(WRITE_PROC_MEM_REQUEST) && outLen >= sizeof(WRITE_PROC_MEM_REQUEST)) {
            auto req = (PWRITE_PROC_MEM_REQUEST)sysBuf;
            SIZE_T bytesWritten = 0;
            status = WriteTargetProcessMemory(
                req->ProcessId,
                (PVOID)req->TargetAddress,
                (PVOID)req->UserBuffer,
                (SIZE_T)req->Size,
                &bytesWritten
            );
            if (NT_SUCCESS(status)) {
                req->BytesWritten = bytesWritten;
                info = sizeof(WRITE_PROC_MEM_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_GET_KERNEL_MODULE:
        if (inLen >= sizeof(KERNEL_MODULE_REQUEST) && outLen >= sizeof(KERNEL_MODULE_REQUEST)) {
            auto req = (PKERNEL_MODULE_REQUEST)sysBuf;
            req->ModuleName[sizeof(req->ModuleName) - 1] = '\0';
            ULONGLONG base = 0;
            ULONG size = 0;
            status = GetKernelModuleInfo(req->ModuleName, &base, &size);
            if (NT_SUCCESS(status)) {
                req->ImageBase = base;
                req->ImageSize = size;
                info = sizeof(KERNEL_MODULE_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PORT_READ:
        if (inLen >= sizeof(PORT_IO_REQUEST) && outLen >= sizeof(PORT_IO_REQUEST)) {
            status = HandlePortIo((PPORT_IO_REQUEST)sysBuf, FALSE);
            if (NT_SUCCESS(status)) info = sizeof(PORT_IO_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PORT_WRITE:
        if (inLen >= sizeof(PORT_IO_REQUEST)) {
            status = HandlePortIo((PPORT_IO_REQUEST)sysBuf, TRUE);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_CALL_KERNEL_VA:
        if (inLen >= sizeof(KERNEL_CALL_REQUEST) && outLen >= sizeof(KERNEL_CALL_REQUEST)) {
            auto req = (PKERNEL_CALL_REQUEST)sysBuf;
            ULONGLONG retVal = 0;
            status = InvokeKernelFunctionByVa(
                (PVOID)req->FunctionVA,
                req->ArgCount,
                req->Args,
                &retVal
            );
            if (NT_SUCCESS(status)) {
                req->ReturnValue = retVal;
                info = sizeof(KERNEL_CALL_REQUEST);
            }
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_CPUID:
        if (inLen >= sizeof(CPUID_REQUEST) && outLen >= sizeof(CPUID_REQUEST)) {
            status = HandleCpuid((PCPUID_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) info = sizeof(CPUID_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_ALLOC_POOL:
        if (inLen >= sizeof(ALLOC_POOL_REQUEST) && outLen >= sizeof(ALLOC_POOL_REQUEST)) {
            status = HandleAllocatePool((PALLOC_POOL_REQUEST)sysBuf);
            if (NT_SUCCESS(status)) info = sizeof(ALLOC_POOL_REQUEST);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_FREE_POOL:
        if (inLen >= sizeof(FREE_POOL_REQUEST)) {
            status = HandleFreePool((PFREE_POOL_REQUEST)sysBuf);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

void DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(SYMBOLIC_NAME);
    IoDeleteSymbolicLink(&symLink);
    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }

    // Free all tracked pool allocations
    while (!IsListEmpty(&g_PoolAllocList)) {
        PLIST_ENTRY entry = RemoveHeadList(&g_PoolAllocList);
        auto curr = CONTAINING_RECORD(entry, POOL_ALLOC_ENTRY, ListEntry);
        ExFreePoolWithTag(curr->Address, curr->Tag);
        ExFreePoolWithTag(curr, 'plMK');
    }
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    InitializeListHead(&g_IoSpaceMappingsList);
    InitializeListHead(&g_PoolAllocList);

    // Capture IopInvalidDeviceRequest BEFORE we overwrite MajorFunction slots.
    // The kernel pre-fills all 28 slots with it during driver object creation.
    g_IopInvalidDeviceRequest = DriverObject->MajorFunction[IRP_MJ_CREATE];

    // Resolve exported kernel routines
    UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"MmCopyVirtualMemory");
    g_MmCopyVirtualMemory = (fnMmCopyVirtualMemory)MmGetSystemRoutineAddress(&routineName);

    UNICODE_STRING zwQueryName = RTL_CONSTANT_STRING(L"ZwQuerySystemInformation");
    g_ZwQuerySystemInformation = (fnZwQuerySystemInformation)MmGetSystemRoutineAddress(&zwQueryName);

    // Resolve Ob* functions for DRIVER_OBJECT creation (all exported)
    UNICODE_STRING obCreateName = RTL_CONSTANT_STRING(L"ObCreateObject");
    g_ObCreateObject = (fnObCreateObject)MmGetSystemRoutineAddress(&obCreateName);

    UNICODE_STRING obInsertName = RTL_CONSTANT_STRING(L"ObInsertObject");
    g_ObInsertObject = (fnObInsertObject)MmGetSystemRoutineAddress(&obInsertName);

    UNICODE_STRING obTempName = RTL_CONSTANT_STRING(L"ObMakeTemporaryObject");
    g_ObMakeTemporaryObject = (fnObMakeTemporaryObject)MmGetSystemRoutineAddress(&obTempName);

    UNICODE_STRING flushName = RTL_CONSTANT_STRING(L"KeFlushSingleTb");
    g_KeFlushSingleTb = (fnKeFlushSingleTb)MmGetSystemRoutineAddress(&flushName);

    UNICODE_STRING devName = RTL_CONSTANT_STRING(DEVICE_NAME);
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(SYMBOLIC_NAME);
    PDEVICE_OBJECT deviceObject = nullptr;

    NTSTATUS status = IoCreateDevice(
        DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &deviceObject
    );
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(deviceObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
