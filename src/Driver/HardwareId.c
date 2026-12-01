#include "Driver.h"

#define AC_FIRMWARE_RSMB    'RSMB'

#pragma pack(push, 1)
typedef struct _RAW_SMBIOS_HEADER {
    UCHAR Used20CallingMethod;
    UCHAR SMBIOSMajorVersion;
    UCHAR SMBIOSMinorVersion;
    UCHAR DmiRevision;
    ULONG Length;
    UCHAR SMBIOSTableData[1];
} RAW_SMBIOS_HEADER, *PRAW_SMBIOS_HEADER;

typedef struct _SMBIOS_STRUCT_HEADER {
    UCHAR Type;
    UCHAR Length;
    USHORT Handle;
} SMBIOS_STRUCT_HEADER, *PSMBIOS_STRUCT_HEADER;
#pragma pack(pop)

static VOID AcCopySmbiosString(
    _In_reads_bytes_(TableEnd - StructStart) const UCHAR* StructStart,
    _In_ UCHAR StructLength,
    _In_ const UCHAR* TableEnd,
    _In_ UCHAR StringIndex,
    _Out_writes_(OutSize) PCHAR OutBuffer,
    _In_ SIZE_T OutSize)
{
    if (StringIndex == 0 || OutSize == 0) {
        return;
    }

    const UCHAR* cursor = StructStart + StructLength;
    UCHAR current = 1;

    while (cursor < TableEnd && *cursor != 0) {
        const UCHAR* strStart = cursor;
        while (cursor < TableEnd && *cursor != 0) {
            cursor++;
        }

        if (current == StringIndex) {
            SIZE_T len = (SIZE_T)(cursor - strStart);
            if (len >= OutSize) {
                len = OutSize - 1;
            }
            RtlCopyMemory(OutBuffer, strStart, len);
            OutBuffer[len] = '\0';
            return;
        }

        cursor++; // skip null terminator
        current++;
    }
}

NTSTATUS AcQueryHardwareIdentifiers(_Out_ PAC_HWID_RESPONSE Response)
{
    RtlZeroMemory(Response, sizeof(AC_HWID_RESPONSE));

    ULONG bufferSize = 0;
    NTSTATUS status = AuxKlibGetSystemFirmwareTable(AC_FIRMWARE_RSMB, 0, NULL, 0, &bufferSize);
    if (status != STATUS_BUFFER_TOO_SMALL || bufferSize < sizeof(RAW_SMBIOS_HEADER) || bufferSize > 1024 * 1024) {
        return STATUS_SUCCESS; // Return empty fields rather than failing IOCTL
    }

    // HVCI-compliant non-paged zeroed allocation
    PVOID rawBuffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, AC_POOL_TAG);
    if (rawBuffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = AuxKlibGetSystemFirmwareTable(AC_FIRMWARE_RSMB, 0, rawBuffer, bufferSize, &bufferSize);
    if (NT_SUCCESS(status)) {
        PRAW_SMBIOS_HEADER header = (PRAW_SMBIOS_HEADER)rawBuffer;
        ULONG tableLen = header->Length;
        const UCHAR* cursor = header->SMBIOSTableData;
        const UCHAR* tableEnd = header->SMBIOSTableData + tableLen;

        if ((ULONG_PTR)(tableEnd - (const UCHAR*)rawBuffer) <= bufferSize) {
            while (cursor + sizeof(SMBIOS_STRUCT_HEADER) <= tableEnd) {
                PSMBIOS_STRUCT_HEADER sh = (PSMBIOS_STRUCT_HEADER)cursor;
                if (sh->Length < sizeof(SMBIOS_STRUCT_HEADER) || cursor + sh->Length > tableEnd) {
                    break;
                }

                // Type 1: System Information -> UUID at offset 0x08 (16 bytes)
                if (sh->Type == 1 && sh->Length >= 24) {
                    const UCHAR* u = cursor + 8;
                    RtlStringCbPrintfA(
                        Response->SmbiosUuid,
                        sizeof(Response->SmbiosUuid),
                        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                        u[3], u[2], u[1], u[0],
                        u[5], u[4],
                        u[7], u[6],
                        u[8], u[9],
                        u[10], u[11], u[12], u[13], u[14], u[15]);
                }

                // Type 2: Baseboard Information -> Serial Number string index at offset 0x07
                if (sh->Type == 2 && sh->Length >= 8) {
                    UCHAR serialIdx = cursor[7];
                    AcCopySmbiosString(
                        cursor,
                        sh->Length,
                        tableEnd,
                        serialIdx,
                        Response->MotherboardSerial,
                        sizeof(Response->MotherboardSerial));
                }

                // Advance past string section terminated by double null (\0\0)
                cursor += sh->Length;
                while (cursor + 1 < tableEnd && !(cursor[0] == 0 && cursor[1] == 0)) {
                    cursor++;
                }
                cursor += 2;
            }
        }
    }

    ExFreePoolWithTag(rawBuffer, AC_POOL_TAG);
    return STATUS_SUCCESS;
}
