#ifndef MADT_H
#define MADT_H

#include <efi.h>

typedef struct {
    unsigned int sdt_found;       // 1 if EFI_ACPI_SDT_PROTOCOL + EFI_ACPI_TABLE_PROTOCOL located
    unsigned int sdt_disabled;    // logical CPUs disabled via SDT + TableProtocol
    unsigned int sup_found;       // 1 if EFI_ACPI_SUPPORT_PROTOCOL located
    unsigned int sup_disabled;    // logical CPUs disabled via AcpiSupportProtocol
    unsigned int mem_flags;       // bit 0: RSDP found, bit 1: MADT found in XSDT/RSDT
    unsigned int mem_disabled;    // logical CPUs disabled via direct RAM patch
    unsigned int hook_flags;      // bit 0: resident code allocated, bit 1: ReadyToBoot hooked, bit 2: ExitBootServices hooked
    unsigned int total_disabled;  // logical CPUs disabled overall
    unsigned int madt_addr_lo;    // low 32 bits of MADT address in XSDT/RSDT
    unsigned int madt_apic_count; // total LAPIC/x2APIC entries scanned in MADT
} madt_result_t;

// Patch the ACPI MADT (APIC) table to mark every physical core whose bit
// (1 << core_idx) is set in disable_mask as disabled (Flags = 0).
// Core 0 (BSP, APIC IDs 0 & 1) is never disabled.
//
// In addition to patching immediately (via firmware ACPI protocols + live RAM),
// installs a tiny self-contained EfiBootServicesCode hook on ReadyToBoot and
// ExitBootServices so firmwares that rebuild MADT on ReadyToBoot for the next
// BootOrder entry (such as AMI Aptio V) still hand off the patched MADT to the OS.
//
// Returns the number of logical CPU (LAPIC / x2APIC) entries disabled immediately.
unsigned int madt_disable_cores(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *out_res);

#endif // MADT_H
