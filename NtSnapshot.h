#pragma once

#undef  _UNICODE
#define _UNICODE
#undef  UNICODE
#define UNICODE

#include <windows.h>
#include <time.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              0x00000000L
#endif
#define STATUS_INFO_LENGTH_MISMATCH 0xC0000004L

#define OBJ_CASE_INSENSITIVE        0x00000040L
#define FILE_OVERWRITE_IF           0x00000005
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020

#define XOR_KEY 0x4B

static inline void XorDecodeA(char* dst, const unsigned char* src, int len) {
    for (int i = 0; i < len; i++)
        dst[i] = (char)(src[i] ^ XOR_KEY);
}
static inline void XorDecodeW(wchar_t* dst, const unsigned short* src, int len) {
    for (int i = 0; i < len; i++)
        dst[i] = (wchar_t)(src[i] ^ XOR_KEY);
}

/* Helper macro: encode a byte at compile time */
#define XB(c)  ((unsigned char)((c) ^ XOR_KEY))

typedef LONG KPRIORITY;
typedef LONG NTSTATUS;

#define InitializeObjectAttributes(i, o, a, r, s) { \
    (i)->Length                   = sizeof(OBJECT_ATTRIBUTES); \
    (i)->RootDirectory            = r;                         \
    (i)->Attributes               = a;                         \
    (i)->ObjectName               = o;                         \
    (i)->SecurityDescriptor       = s;                         \
    (i)->SecurityQualityOfService = NULL;                      \
}

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _IO_STATUS_BLOCK {
    union {
        LONG  Status;
        PVOID Pointer;
    };
    ULONG Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef enum _SYSTEM_INFORMATION_CLASS {
    SystemBasicInformation                = 0,
    SystemProcessorInformation            = 1,
    SystemPerformanceInformation          = 2,
    SystemTimeOfDayInformation            = 3,
    SystemPathInformation                 = 4,
    SystemProcessInformation              = 5,
    SystemCallCountInformation            = 6,
    SystemDeviceInformation               = 7,
    SystemProcessorPerformanceInformation = 8,
    SystemFlagsInformation                = 9,
    SystemCallTimeInformation             = 10,
    SystemModuleInformation               = 11
} SYSTEM_INFORMATION_CLASS;

typedef enum _MEMORY_INFORMATION_CLASS {
    MemoryBasicInformation = 0
} MEMORY_INFORMATION_CLASS;

typedef struct _SYSTEM_PROCESSES {
    ULONG          NextEntryDelta;
    ULONG          ThreadCount;
    ULONG          Reserved1[6];
    LARGE_INTEGER  CreateTime;
    LARGE_INTEGER  UserTime;
    LARGE_INTEGER  KernelTime;
    UNICODE_STRING ProcessName;
    KPRIORITY      BasePriority;
    HANDLE         ProcessId;
    HANDLE         InheritedFromProcessId;
} SYSTEM_PROCESSES, *PSYSTEM_PROCESSES;

typedef struct _WIN_VER_INFO {
    WCHAR          chOSMajorMinor[8];
    DWORD          dwBuildNumber;
    UNICODE_STRING ProcName;
    HANDLE         hTargetPID;
    LPCSTR         lpApiCall;
    INT            SystemCall;
} WIN_VER_INFO, *PWIN_VER_INFO;

typedef ULONG32 RVA;
typedef ULONG64 RVA64;

#define MINIDUMP_SIGNATURE  0x504D444D   /* "MDMP" */
#define MINIDUMP_VERSION    0x0000A793

/* Stream type IDs */
#define MdStreamUnused         0
#define MdStreamThreadList     3
#define MdStreamModuleList     4
#define MdStreamMemoryList     5
#define MdStreamSystemInfo     7
#define MdStreamMemory64List   9

#pragma pack(push, 4)

typedef struct _MD_HEADER {
    ULONG32 Signature;
    ULONG32 Version;
    ULONG32 NumberOfStreams;
    RVA     StreamDirectoryRva;
    ULONG32 CheckSum;
    ULONG32 TimeDateStamp;
    ULONG64 Flags;
} MD_HEADER;                             /* 32 bytes */

typedef struct _MD_DIRECTORY {
    ULONG32 StreamType;
    ULONG32 DataSize;
    RVA     Rva;
} MD_DIRECTORY;                          /* 12 bytes */

typedef struct _MD_SYSTEM_INFO {
    USHORT  ProcessorArchitecture;       /* 9 = AMD64 */
    USHORT  ProcessorLevel;
    USHORT  ProcessorRevision;
    UCHAR   NumberOfProcessors;
    UCHAR   ProductType;
    ULONG32 MajorVersion;
    ULONG32 MinorVersion;
    ULONG32 BuildNumber;
    ULONG32 PlatformId;                  /* 2 = VER_PLATFORM_WIN32_NT */
    RVA     CSDVersionRva;
    USHORT  SuiteMask;
    USHORT  Reserved2;
    ULONG64 ProcessorFeatures[2];        /* OtherCpuInfo union */
} MD_SYSTEM_INFO;                        /* 48 bytes */

typedef struct _MD_MEMORY_DESCRIPTOR64 {
    ULONG64 StartOfMemoryRange;
    ULONG64 DataSize;
} MD_MEMORY_DESCRIPTOR64;               /* 16 bytes */

typedef struct _MD_MEMORY64_LIST {
    ULONG64 NumberOfMemoryRanges;
    RVA64   BaseRva;
    /* MD_MEMORY_DESCRIPTOR64 array follows immediately */
} MD_MEMORY64_LIST;                      /* 16 bytes */

typedef struct _MD_MODULE {
    ULONG64 BaseOfImage;        /*  8 */
    ULONG32 SizeOfImage;        /*  4 */
    ULONG32 CheckSum;           /*  4 */
    ULONG32 TimeDateStamp;      /*  4 */
    RVA     ModuleNameRva;      /*  4 */
    /* VS_FIXEDFILEINFO 52 bytes */
    DWORD   VersionSignature;
    DWORD   VersionStrucVersion;
    DWORD   VersionFileMajorMS;
    DWORD   VersionFileMajorLS;
    DWORD   VersionProductMajorMS;
    DWORD   VersionProductMajorLS;
    DWORD   VersionFileFlagsMask;
    DWORD   VersionFileFlags;
    DWORD   VersionFileOS;
    DWORD   VersionFileType;
    DWORD   VersionFileSubtype;
    DWORD   VersionFileDateMS;
    DWORD   VersionFileDateLS;
    /* CvRecord location 8 bytes */
    ULONG32 CvDataSize;
    RVA     CvDataRva;
    /* MiscRecord location 8 bytes */
    ULONG32 MiscDataSize;
    RVA     MiscDataRva;
    /* Reserved 16 bytes */
    ULONG64 Reserved0;
    ULONG64 Reserved1;
} MD_MODULE;   /* total: 24 + 52 + 8 + 8 + 16 = 108 bytes */

/* Helper: MODULEINFO (avoids psapi.h dependency) */
typedef struct _MY_MODINFO {
    PVOID lpBaseOfDll;
    DWORD SizeOfImage;
    PVOID EntryPoint;
} MY_MODINFO;

/* Per-module runtime info */
#define MAX_MODULES 512
typedef struct _MY_MOD {
    ULONG64 Base;
    ULONG32 Size;
    WCHAR   Path[MAX_PATH];
} MY_MOD;


#pragma pack(pop)

#define MAX_REGIONS 4096

typedef struct _MEM_REGION {
    ULONG64 Base;
    ULONG64 Size;
} MEM_REGION;

typedef struct _MEMORY_BASIC_INFO {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    ULONG  AllocationProtect;
    SIZE_T RegionSize;
    ULONG  State;
    ULONG  Protect;
    ULONG  Type;
} MEMORY_BASIC_INFO;

#ifndef MEM_COMMIT
#define MEM_COMMIT      0x00001000
#endif
#ifndef PAGE_NOACCESS
#define PAGE_NOACCESS   0x01
#endif
#ifndef PAGE_GUARD
#define PAGE_GUARD      0x100
#endif

typedef NTSTATUS (NTAPI *_RtlGetVersion)(LPOSVERSIONINFOEXW);
typedef void     (WINAPI *_RtlInitUnicodeString)(PUNICODE_STRING, PCWSTR);
typedef BOOLEAN  (NTAPI *_RtlEqualUnicodeString)(PUNICODE_STRING,
                                                  PCUNICODE_STRING,
                                                  BOOLEAN);


/* Existing (unchanged from original)*/
EXTERN_C NTSTATUS ZwOpenProcess7SP1 (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
EXTERN_C NTSTATUS ZwClose7SP1       (HANDLE);
EXTERN_C NTSTATUS ZwWriteVirtualMemory7SP1  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS ZwProtectVirtualMemory7SP1(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
EXTERN_C NTSTATUS ZwQuerySystemInformation7SP1(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
EXTERN_C NTSTATUS NtAllocateVirtualMemory7SP1(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
EXTERN_C NTSTATUS NtFreeVirtualMemory7SP1    (HANDLE, PVOID*, PSIZE_T, ULONG);
EXTERN_C NTSTATUS NtCreateFile7SP1(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                    PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                    ULONG, ULONG, ULONG, PVOID, ULONG);

EXTERN_C NTSTATUS ZwOpenProcess80 (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
EXTERN_C NTSTATUS ZwClose80       (HANDLE);
EXTERN_C NTSTATUS ZwWriteVirtualMemory80  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS ZwProtectVirtualMemory80(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
EXTERN_C NTSTATUS ZwQuerySystemInformation80(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
EXTERN_C NTSTATUS NtAllocateVirtualMemory80(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
EXTERN_C NTSTATUS NtFreeVirtualMemory80    (HANDLE, PVOID*, PSIZE_T, ULONG);
EXTERN_C NTSTATUS NtCreateFile80(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                  PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                  ULONG, ULONG, ULONG, PVOID, ULONG);

EXTERN_C NTSTATUS ZwOpenProcess81 (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
EXTERN_C NTSTATUS ZwClose81       (HANDLE);
EXTERN_C NTSTATUS ZwWriteVirtualMemory81  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS ZwProtectVirtualMemory81(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
EXTERN_C NTSTATUS ZwQuerySystemInformation81(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
EXTERN_C NTSTATUS NtAllocateVirtualMemory81(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
EXTERN_C NTSTATUS NtFreeVirtualMemory81    (HANDLE, PVOID*, PSIZE_T, ULONG);
EXTERN_C NTSTATUS NtCreateFile81(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                  PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                  ULONG, ULONG, ULONG, PVOID, ULONG);

EXTERN_C NTSTATUS ZwOpenProcess10 (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
EXTERN_C NTSTATUS ZwClose10       (HANDLE);
EXTERN_C NTSTATUS ZwWriteVirtualMemory10  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS ZwProtectVirtualMemory10(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
EXTERN_C NTSTATUS ZwQuerySystemInformation10(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
EXTERN_C NTSTATUS NtAllocateVirtualMemory10(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
EXTERN_C NTSTATUS NtFreeVirtualMemory10    (HANDLE, PVOID*, PSIZE_T, ULONG);
EXTERN_C NTSTATUS NtCreateFile10(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                  PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                  ULONG, ULONG, ULONG, PVOID, ULONG);

/* New additions */
EXTERN_C NTSTATUS NtReadVirtualMemory7SP1(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtReadVirtualMemory80  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtReadVirtualMemory81  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtReadVirtualMemory10  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

EXTERN_C NTSTATUS NtQueryVirtualMemory7SP1(HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtQueryVirtualMemory80  (HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtQueryVirtualMemory81  (HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T);
EXTERN_C NTSTATUS NtQueryVirtualMemory10  (HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T);

/*Function pointer tables (assigned at runtime)*/
NTSTATUS (*ZwOpenProcess)         (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
NTSTATUS (*ZwClose)               (HANDLE);
NTSTATUS (*ZwWriteVirtualMemory)  (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
NTSTATUS (*ZwProtectVirtualMemory)(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
NTSTATUS (WINAPI *ZwQuerySystemInformation)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
NTSTATUS (*NtAllocateVirtualMemory)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
NTSTATUS (*NtFreeVirtualMemory)    (HANDLE, PVOID*, PSIZE_T, ULONG);
NTSTATUS (*NtCreateFile)           (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                    PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                    ULONG, ULONG, ULONG, PVOID, ULONG);
NTSTATUS (*NtReadVirtualMemory)    (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
NTSTATUS (*NtQueryVirtualMemory)   (HANDLE, PVOID, MEMORY_INFORMATION_CLASS,
                                    PVOID, SIZE_T, PSIZE_T);
