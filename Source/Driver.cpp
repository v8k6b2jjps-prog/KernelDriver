// Suppress internal WDK 10.0.28000 SAL noise in external system headers
#pragma warning(push, 0)
#include <ntifs.h>
#include <intrin.h>
#pragma warning(pop)

#include "Shared.h"

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE (0x0001)
#endif

#define SystemModuleInformation 11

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

// Dynamic function pointer type for MmCopyVirtualMemory (eliminates missing definition warnings)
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

    // KPROCESS.DirectoryTableBase sits at offset 0x28 on x64 Windows
    ULONGLONG rawCr3 = *(PULONGLONG)((PUCHAR)targetProcess + 0x28);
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

    // Basic sanity check: ensure FunctionVA is in canonical kernel space and mapped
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

    // Add slack in case a driver loads between the two calls
    bufferSize += 4096;
    auto modules = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, 'hlpK');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    status = g_ZwQuerySystemInformation(SystemModuleInformation, modules, bufferSize, &bufferSize);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(modules, 'hlpK');
        return status;
    }

    status = STATUS_NOT_FOUND;

    // If caller passes empty string "", return module[0] (always ntoskrnl.exe / kernel image)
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
            // Faults the page into RAM if paged out and locks its PFN during translation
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
            status = STATUS_PARTIAL_COPY; // Page not currently present in RAM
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
// 1. Read Kernel Virtual Memory -> Allocate User Buffer
// -------------------------------------------------------------------------
NTSTATUS ReadKernelVaToNewUserBuffer(PVOID TargetVA, SIZE_T Size, PVOID* OutUserBuffer) {
    if (!TargetVA || Size == 0 || Size > MAXULONG || !OutUserBuffer) {
        return STATUS_INVALID_PARAMETER;
    }

    PMDL mdl = IoAllocateMdl(TargetVA, (ULONG)Size, FALSE, FALSE, nullptr);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return GetExceptionCode();
    }

    PVOID mappedKernelView = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    if (!mappedKernelView) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PVOID userAllocBase = nullptr;
    SIZE_T regionSize = Size;
    NTSTATUS status = ZwAllocateVirtualMemory(
        ZwCurrentProcess(), &userAllocBase, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
    );

    if (!NT_SUCCESS(status)) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return status;
    }

    __try {
        RtlCopyMemory(userAllocBase, mappedKernelView, Size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &userAllocBase, &freeSize, MEM_RELEASE);
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return GetExceptionCode();
    }

    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    *OutUserBuffer = userAllocBase;
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 2. Write User Buffer -> Kernel Virtual Memory (Supports Read-Only Pages)
// -------------------------------------------------------------------------
NTSTATUS WriteUserBufferToKernelVa(PVOID TargetVA, PVOID SourceUserBuffer, SIZE_T Size) {
    if (!TargetVA || Size == 0 || Size > MAXULONG) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = ValidateUserBuffer(SourceUserBuffer, Size, FALSE);
    if (!NT_SUCCESS(status)) return status;

    PMDL mdl = IoAllocateMdl(TargetVA, (ULONG)Size, FALSE, FALSE, nullptr);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return GetExceptionCode();
    }

    PVOID mappedKernelView = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    if (!mappedKernelView) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Explicitly mark our temporary MDL system mapping RW so even .text/RO kernel pages can be written safely
    status = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
    if (!NT_SUCCESS(status)) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return status;
    }

    __try {
        RtlCopyMemory(mappedKernelView, SourceUserBuffer, Size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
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

    // Align down to 4KB page boundary and adjust viewSize to cover the intra-page offset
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

    // ZwUnmapViewOfSection automatically unmaps the entire view containing MappedUserAddress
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

    // Release the reference acquired by PsLookupProcessByProcessId
    ObDereferenceObject(targetProcess);
    return STATUS_SUCCESS;
}

typedef struct _IOSPACE_MAPPING_ENTRY {
    LIST_ENTRY ListEntry;
    PEPROCESS OwnerProcess;
    PVOID UserAddress;
    PVOID KernelAddress;
    PMDL Mdl;
    SIZE_T Size;
} IOSPACE_MAPPING_ENTRY, * PIOSPACE_MAPPING_ENTRY;

static LIST_ENTRY g_IoSpaceMappingsList;
static KSPIN_LOCK g_IoSpaceMappingsLock;
static BOOLEAN g_IoSpaceListInitialized = FALSE;

static void EnsureIoSpaceListInit() {
    if (!g_IoSpaceListInitialized) {
        InitializeListHead(&g_IoSpaceMappingsList);
        KeInitializeSpinLock(&g_IoSpaceMappingsLock);
        g_IoSpaceListInitialized = TRUE;
    }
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
    EnsureIoSpaceListInit();

    PIOSPACE_MAPPING_ENTRY found = nullptr;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_IoSpaceMappingsLock, &oldIrql);

    for (PLIST_ENTRY entry = g_IoSpaceMappingsList.Flink; entry != &g_IoSpaceMappingsList; entry = entry->Flink) {
        auto curr = CONTAINING_RECORD(entry, IOSPACE_MAPPING_ENTRY, ListEntry);
        if (curr->UserAddress == MappedUserAddress && curr->OwnerProcess == PsGetCurrentProcess()) {
            RemoveEntryList(&curr->ListEntry);
            found = curr;
            break;
        }
    }

    KeReleaseSpinLock(&g_IoSpaceMappingsLock, oldIrql);

    if (!found) return STATUS_NOT_FOUND;

    MmUnmapLockedPages(found->UserAddress, found->Mdl);
    IoFreeMdl(found->Mdl);
    MmUnmapIoSpace(found->KernelAddress, found->Size);
    ExFreePoolWithTag(found, 'oiMK');
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 13. Map or Re-Map Physical Memory via MmMapIoSpace (Supports All 3 Cache Types)
// -------------------------------------------------------------------------
NTSTATUS MapOrRemapIoSpaceToUser(PMAP_IOSPACE_REQUEST Req) {
    if (!Req || Req->Size == 0 || Req->Size > MAXULONG) return STATUS_INVALID_PARAMETER;
    EnsureIoSpaceListInit();

    MEMORY_CACHING_TYPE cacheType;
    NTSTATUS status = ParseCacheType(Req->CacheType, &cacheType);
    if (!NT_SUCCESS(status)) return status;

    // Re-Map support: tear down previous mapping if caller supplied PreviousUserAddress
    if (Req->PreviousUserAddress != 0) {
        status = UnmapIoSpaceFromUser((PVOID)Req->PreviousUserAddress);
        if (!NT_SUCCESS(status)) return status;
    }

    PHYSICAL_ADDRESS physAddr = { 0 };
    physAddr.QuadPart = (LONGLONG)Req->PhysicalAddress;

    PVOID kernelVa = MmMapIoSpace(physAddr, (SIZE_T)Req->Size, cacheType);
    if (!kernelVa) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PMDL mdl = IoAllocateMdl(kernelVa, (ULONG)Req->Size, FALSE, FALSE, nullptr);
    if (!mdl) {
        MmUnmapIoSpace(kernelVa, (SIZE_T)Req->Size);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    MmBuildMdlForNonPagedPool(mdl);

    PVOID userVa = nullptr;
    __try {
        userVa = MmMapLockedPagesSpecifyCache(
            mdl,
            UserMode,
            cacheType,
            nullptr,
            FALSE,
            NormalPagePriority
        );
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        userVa = nullptr;
        status = GetExceptionCode();
    }

    if (!userVa) {
        IoFreeMdl(mdl);
        MmUnmapIoSpace(kernelVa, (SIZE_T)Req->Size);
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    auto record = (PIOSPACE_MAPPING_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(IOSPACE_MAPPING_ENTRY), 'oiMK');
    if (!record) {
        MmUnmapLockedPages(userVa, mdl);
        IoFreeMdl(mdl);
        MmUnmapIoSpace(kernelVa, (SIZE_T)Req->Size);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    record->OwnerProcess = PsGetCurrentProcess();
    record->UserAddress = userVa;
    record->KernelAddress = kernelVa;
    record->Mdl = mdl;
    record->Size = (SIZE_T)Req->Size;

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_IoSpaceMappingsLock, &oldIrql);
    InsertTailList(&g_IoSpaceMappingsList, &record->ListEntry);
    KeReleaseSpinLock(&g_IoSpaceMappingsLock, oldIrql);

    Req->MappedUserAddress = (ULONGLONG)userVa;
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

    // Align down to 4 KB page boundary and expand read span to cover intra-page offset
    const ULONGLONG pageMask = ~((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG pageOffset = Req->PhysicalAddress & ((ULONGLONG)PAGE_SIZE - 1);
    const ULONGLONG alignedPA = Req->PhysicalAddress & pageMask;

    if (pageOffset + Req->Size > MAXULONG) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T spanSize = (SIZE_T)(pageOffset + Req->Size);

    // Option 1: MmCopyMemory on page-aligned RAM span, then skip to pageOffset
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
        // Fall through to MmMapIoSpace if target is MMIO rather than system RAM
    }

    // Option 2: MmMapIoSpace on page-aligned span + skip to pageOffset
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

    // Align down to 4 KB page boundary and expand mapping size to cover intra-page offset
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

    case IOCTL_GET_KERNEL_MODULE:
        if (inLen >= sizeof(KERNEL_MODULE_REQUEST) && outLen >= sizeof(KERNEL_MODULE_REQUEST)) {
            auto req = (PKERNEL_MODULE_REQUEST)sysBuf;
            req->ModuleName[sizeof(req->ModuleName) - 1] = '\0'; // Guarantee null-termination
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
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"MmCopyVirtualMemory");
    g_MmCopyVirtualMemory = (fnMmCopyVirtualMemory)MmGetSystemRoutineAddress(&routineName);

    UNICODE_STRING zwQueryName = RTL_CONSTANT_STRING(L"ZwQuerySystemInformation");
    g_ZwQuerySystemInformation = (fnZwQuerySystemInformation)MmGetSystemRoutineAddress(&zwQueryName);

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