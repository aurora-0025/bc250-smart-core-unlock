#include "madt.h"
#include "smu.h"
#include <protocol/efi-acpitp.h>

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef struct __attribute__((packed)) {
    char   Signature[8];    // "RSD PTR "
    UINT8  Checksum;
    char   OemId[6];
    UINT8  Revision;
    UINT32 RsdtAddress;
    // ACPI 2.0+
    UINT32 Length;
    UINT64 XsdtAddress;
    UINT8  ExtendedChecksum;
    UINT8  Reserved[3];
} acpi_rsdp_t;

typedef struct __attribute__((packed)) {
    UINT32 Signature;
    UINT32 Length;
    UINT8  Revision;
    UINT8  Checksum;
    char   OemId[6];
    char   OemTableId[8];
    UINT32 OemRevision;
    UINT32 CreatorId;
    UINT32 CreatorRevision;
} acpi_sdt_header_t;

typedef struct __attribute__((packed)) {
    acpi_sdt_header_t Header;
    UINT32 LocalApicAddress;
    UINT32 Flags;
} acpi_madt_t;

typedef struct __attribute__((packed)) {
    UINT8  Type;
    UINT8  Length;
} acpi_madt_entry_t;

typedef struct __attribute__((packed)) {
    UINT8  Type;         // 0 = Processor Local APIC
    UINT8  Length;       // 8
    UINT8  AcpiProcId;
    UINT8  ApicId;
    UINT32 Flags;        // bit 0 = Enabled, bit 1 = Online Capable
} acpi_madt_lapic_t;

typedef struct __attribute__((packed)) {
    UINT8  Type;         // 9 = Processor Local x2APIC
    UINT8  Length;       // 16
    UINT16 Reserved;
    UINT32 X2ApicId;
    UINT32 Flags;        // bit 0 = Enabled, bit 1 = Online Capable
    UINT32 AcpiProcUid;
} acpi_madt_x2apic_t;

#define ACPI_SIG_APIC 0x43495041U // "APIC"

// UEFI 2.0+ ReadyToBoot event group GUID
#define EFI_EVENT_GROUP_READY_TO_BOOT \
    {0x7ce88fb3, 0x4bd7, 0x4679, {0x87, 0xa8, 0xa8, 0xd8, 0xde, 0xe5, 0x0d, 0x2b}}

// UEFI PI 1.2+ EFI_ACPI_SDT_PROTOCOL
#define EFI_ACPI_SDT_PROTOCOL_GUID \
    {0xeb97088e, 0xcfdf, 0x49c6, {0xbe, 0x4b, 0xd9, 0x06, 0xa5, 0xb2, 0x0e, 0x86}}

typedef EFI_STATUS (EFIAPI *EFI_ACPI_SDT_GET_TABLE)(
    IN  UINTN               Index,
    OUT acpi_sdt_header_t **Table,
    OUT UINT32             *Version,
    OUT UINTN              *TableKey
);

typedef struct {
    UINT32                  AcpiVersion;
    EFI_ACPI_SDT_GET_TABLE  GetAcpiTable;
} EFI_ACPI_SDT_PROTOCOL;

// Legacy EDK / AMI Aptio EFI_ACPI_SUPPORT_PROTOCOL
#define EFI_ACPI_SUPPORT_PROTOCOL_GUID \
    {0xdbff9d55, 0x89b7, 0x46da, {0xbd, 0xdf, 0x67, 0x7d, 0x3d, 0xc0, 0x24, 0x1d}}

struct EFI_ACPI_SUPPORT_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_ACPI_SUPPORT_GET_TABLE)(
    IN  struct EFI_ACPI_SUPPORT_PROTOCOL *This,
    IN  INTN                              Index,
    OUT VOID                            **Table,
    OUT UINT32                           *Version,
    OUT UINTN                            *Handle
);

typedef EFI_STATUS (EFIAPI *EFI_ACPI_SUPPORT_SET_TABLE)(
    IN     struct EFI_ACPI_SUPPORT_PROTOCOL *This,
    IN     VOID                             *Table,
    IN     BOOLEAN                           Checksum,
    IN     UINT32                            Version,
    IN OUT UINTN                            *Handle
);

typedef EFI_STATUS (EFIAPI *EFI_ACPI_SUPPORT_PUBLISH)(
    IN  struct EFI_ACPI_SUPPORT_PROTOCOL *This,
    IN  UINT32                            Version
);

typedef struct EFI_ACPI_SUPPORT_PROTOCOL {
    EFI_ACPI_SUPPORT_GET_TABLE GetAcpiTable;
    EFI_ACPI_SUPPORT_SET_TABLE SetAcpiTable;
    EFI_ACPI_SUPPORT_PUBLISH   PublishTables;
} EFI_ACPI_SUPPORT_PROTOCOL;

// Context passed to the resident EfiBootServicesCode callback.
// All GUIDs/signatures live here so the copied callback code has zero globals or relocations.
typedef struct {
    EFI_SYSTEM_TABLE *SystemTable;
    EFI_GUID acpi20_guid;
    EFI_GUID acpi10_guid;
    char rsdp_sig[8];
    unsigned char disable_mask;
    unsigned char pad[3];
    volatile unsigned int calls;
    volatile unsigned int disabled_total;
} madt_hook_ctx_t;

// Strictly position-independent, self-contained callback copied into EfiBootServicesCode.
// Must make NO external function calls and reference NO globals/string literals.
__attribute__((section(".madt_hook"), noinline, used))
static VOID EFIAPI madt_resident_callback(IN EFI_EVENT Event, IN VOID *Context) {
    (void)Event;
    madt_hook_ctx_t *ctx = (madt_hook_ctx_t *)Context;
    if (!ctx || !ctx->SystemTable || !ctx->SystemTable->ConfigurationTable) {
        return;
    }

    unsigned char mask = (unsigned char)(ctx->disable_mask & (unsigned char)(~0x01U));
    if (mask == 0) {
        return;
    }

    ctx->calls++;

    EFI_CONFIGURATION_TABLE *ct = ctx->SystemTable->ConfigurationTable;
    UINTN n_entries = ctx->SystemTable->NumberOfTableEntries;
    acpi_rsdp_t *rsdp = NULL;

    // Locate ACPI 2.0 RSDP first, then ACPI 1.0 fallback
    for (int pass = 0; pass < 2 && !rsdp; pass++) {
        EFI_GUID *want = (pass == 0) ? &ctx->acpi20_guid : &ctx->acpi10_guid;
        for (UINTN i = 0; i < n_entries; i++) {
            EFI_GUID *g = &ct[i].VendorGuid;
            if (g->Data1 == want->Data1 && g->Data2 == want->Data2 && g->Data3 == want->Data3) {
                int eq = 1;
                for (int b = 0; b < 8; b++) {
                    if (g->Data4[b] != want->Data4[b]) {
                        eq = 0;
                        break;
                    }
                }
                if (eq) {
                    rsdp = (acpi_rsdp_t *)ct[i].VendorTable;
                    break;
                }
            }
        }
    }

    if (!rsdp) {
        return;
    }

    for (int i = 0; i < 8; i++) {
        if (rsdp->Signature[i] != ctx->rsdp_sig[i]) {
            return;
        }
    }

    acpi_madt_t *targets[2];
    unsigned int n_targets = 0;

    if (rsdp->Revision >= 2 && rsdp->XsdtAddress != 0) {
        acpi_sdt_header_t *xsdt = (acpi_sdt_header_t *)(UINTN)rsdp->XsdtAddress;
        if (xsdt->Length >= sizeof(acpi_sdt_header_t)) {
            UINTN count = (xsdt->Length - sizeof(acpi_sdt_header_t)) / sizeof(UINT64);
            UINT64 *entries = (UINT64 *)((UINT8 *)xsdt + sizeof(acpi_sdt_header_t));
            for (UINTN i = 0; i < count; i++) {
                acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(UINTN)entries[i];
                if (hdr && hdr->Signature == ACPI_SIG_APIC) {
                    targets[n_targets++] = (acpi_madt_t *)hdr;
                    break;
                }
            }
        }
    }

    if (rsdp->RsdtAddress != 0) {
        acpi_sdt_header_t *rsdt = (acpi_sdt_header_t *)(UINTN)rsdp->RsdtAddress;
        if (rsdt->Length >= sizeof(acpi_sdt_header_t)) {
            UINTN count = (rsdt->Length - sizeof(acpi_sdt_header_t)) / sizeof(UINT32);
            UINT32 *entries = (UINT32 *)((UINT8 *)rsdt + sizeof(acpi_sdt_header_t));
            for (UINTN i = 0; i < count; i++) {
                acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(UINTN)entries[i];
                if (hdr && hdr->Signature == ACPI_SIG_APIC) {
                    if (n_targets == 0 || targets[0] != (acpi_madt_t *)hdr) {
                        targets[n_targets++] = (acpi_madt_t *)hdr;
                    }
                    break;
                }
            }
        }
    }

    for (unsigned int t = 0; t < n_targets; t++) {
        acpi_madt_t *madt = targets[t];
        if (!madt || madt->Header.Length < sizeof(acpi_madt_t)) {
            continue;
        }

        unsigned int disabled = 0;
        UINT8 *base = (UINT8 *)madt;
        UINT32 off = (UINT32)sizeof(acpi_madt_t);
        UINT32 total = madt->Header.Length;

        while (off + sizeof(acpi_madt_entry_t) <= total) {
            acpi_madt_entry_t *ent = (acpi_madt_entry_t *)(base + off);
            if (ent->Length < 2 || off + ent->Length > total) {
                break;
            }

            if (ent->Type == 0 && ent->Length >= sizeof(acpi_madt_lapic_t)) {
                acpi_madt_lapic_t *lapic = (acpi_madt_lapic_t *)ent;
                if (lapic->ApicId >= 2 && lapic->ApicId < 16) {
                    unsigned int core = (unsigned int)(lapic->ApicId >> 1);
                    if ((mask & (1U << core)) && lapic->Flags != 0) {
                        lapic->Flags = 0;
                        disabled++;
                    }
                }
            } else if (ent->Type == 9 && ent->Length >= sizeof(acpi_madt_x2apic_t)) {
                acpi_madt_x2apic_t *x2 = (acpi_madt_x2apic_t *)ent;
                if (x2->X2ApicId >= 2 && x2->X2ApicId < 16) {
                    unsigned int core = (unsigned int)(x2->X2ApicId >> 1);
                    if ((mask & (1U << core)) && x2->Flags != 0) {
                        x2->Flags = 0;
                        disabled++;
                    }
                }
            }

            off += ent->Length;
        }

        if (disabled > 0) {
            madt->Header.Checksum = 0;
            UINT8 sum = 0;
            for (UINT32 i = 0; i < total; i++) {
                sum = (UINT8)(sum + base[i]);
            }
            madt->Header.Checksum = (UINT8)(0U - sum);
            ctx->disabled_total += disabled;
        }
    }
}

__attribute__((section(".madt_hook"), noinline, used))
static VOID madt_resident_callback_end(VOID) {
    __asm__ __volatile__("");
}

static void install_resident_madt_hooks(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *res) {
    UINTN fn_start = (UINTN)&madt_resident_callback;
    UINTN fn_end   = (UINTN)&madt_resident_callback_end;
    if (fn_end <= fn_start || (fn_end - fn_start) > 4096U) {
        return;
    }
    UINTN code_size = fn_end - fn_start;

    EFI_PHYSICAL_ADDRESS code_phys = 0;
    EFI_STATUS st = SystemTable->BootServices->AllocatePages(AllocateAnyPages, EfiBootServicesCode, 1, &code_phys);
    if (EFI_ERROR(st) || code_phys == 0) {
        return;
    }

    madt_hook_ctx_t *ctx = NULL;
    st = SystemTable->BootServices->AllocatePool(EfiBootServicesData, sizeof(madt_hook_ctx_t), (VOID **)&ctx);
    if (EFI_ERROR(st) || !ctx) {
        SystemTable->BootServices->FreePages(code_phys, 1);
        return;
    }

    memcpy((VOID *)(UINTN)code_phys, (const VOID *)fn_start, code_size);

    EFI_GUID g20 = EFI_ACPI_20_TABLE_GUID;
    EFI_GUID g10 = ACPI_TABLE_GUID;
    memset(ctx, 0, sizeof(*ctx));
    ctx->SystemTable = SystemTable;
    ctx->acpi20_guid = g20;
    ctx->acpi10_guid = g10;
    ctx->rsdp_sig[0] = 'R'; ctx->rsdp_sig[1] = 'S'; ctx->rsdp_sig[2] = 'D'; ctx->rsdp_sig[3] = ' ';
    ctx->rsdp_sig[4] = 'P'; ctx->rsdp_sig[5] = 'T'; ctx->rsdp_sig[6] = 'R'; ctx->rsdp_sig[7] = ' ';
    ctx->disable_mask = disable_mask;

    EFI_EVENT_NOTIFY resident_fn = (EFI_EVENT_NOTIFY)(UINTN)code_phys;
    res->hook_flags |= 1U;

    // Hook ReadyToBoot (runs after firmware's own ReadyToBoot handlers when next BootOrder entry launches)
    if (SystemTable->BootServices->Hdr.Revision >= 0x00020000U && SystemTable->BootServices->CreateEventEx) {
        EFI_GUID rtb_guid = EFI_EVENT_GROUP_READY_TO_BOOT;
        EFI_EVENT ev_rtb = NULL;
        st = SystemTable->BootServices->CreateEventEx(
            EVT_NOTIFY_SIGNAL, TPL_CALLBACK, resident_fn, ctx, &rtb_guid, &ev_rtb);
        if (!EFI_ERROR(st) && ev_rtb) {
            res->hook_flags |= 2U;
        }
    }

    // Also hook ExitBootServices as final guarantee right before OS kernel takes over
    EFI_EVENT ev_ebs = NULL;
    st = SystemTable->BootServices->CreateEvent(
        EVT_SIGNAL_EXIT_BOOT_SERVICES, TPL_CALLBACK, resident_fn, ctx, &ev_ebs);
    if (!EFI_ERROR(st) && ev_ebs) {
        res->hook_flags |= 4U;
    }
}

static int guid_equal(const EFI_GUID *a, const EFI_GUID *b) {
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) {
        return 0;
    }
    for (int i = 0; i < 8; i++) {
        if (a->Data4[i] != b->Data4[i]) return 0;
    }
    return 1;
}

static int is_rsdp_sig(const char sig[8]) {
    const char want[8] = {'R', 'S', 'D', ' ', 'P', 'T', 'R', ' '};
    for (int i = 0; i < 8; i++) {
        if (sig[i] != want[i]) return 0;
    }
    return 1;
}

static unsigned int patch_madt_table(acpi_madt_t *madt, unsigned char disable_mask, unsigned int *out_apic_count) {
    if (!madt || madt->Header.Signature != ACPI_SIG_APIC || madt->Header.Length < sizeof(acpi_madt_t)) {
        return 0;
    }

    unsigned int disabled = 0;
    unsigned int apic_count = 0;
    UINT8 *base = (UINT8 *)madt;
    UINT32 off = (UINT32)sizeof(acpi_madt_t);
    UINT32 total = madt->Header.Length;

    while (off + sizeof(acpi_madt_entry_t) <= total) {
        acpi_madt_entry_t *ent = (acpi_madt_entry_t *)(base + off);
        if (ent->Length < 2 || off + ent->Length > total) {
            break;
        }

        if (ent->Type == 0 && ent->Length >= sizeof(acpi_madt_lapic_t)) {
            acpi_madt_lapic_t *lapic = (acpi_madt_lapic_t *)ent;
            apic_count++;
            if (lapic->ApicId >= 2 && lapic->ApicId < 16) {
                unsigned int core = (unsigned int)(lapic->ApicId >> 1);
                if ((disable_mask & (1U << core)) && lapic->Flags != 0) {
                    lapic->Flags = 0;
                    disabled++;
                }
            }
        } else if (ent->Type == 9 && ent->Length >= sizeof(acpi_madt_x2apic_t)) {
            acpi_madt_x2apic_t *x2 = (acpi_madt_x2apic_t *)ent;
            apic_count++;
            if (x2->X2ApicId >= 2 && x2->X2ApicId < 16) {
                unsigned int core = (unsigned int)(x2->X2ApicId >> 1);
                if ((disable_mask & (1U << core)) && x2->Flags != 0) {
                    x2->Flags = 0;
                    disabled++;
                }
            }
        }

        off += ent->Length;
    }

    if (out_apic_count && apic_count > *out_apic_count) {
        *out_apic_count = apic_count;
    }

    if (disabled > 0) {
        madt->Header.Checksum = 0;
        UINT8 sum = 0;
        for (UINT32 i = 0; i < total; i++) {
            sum = (UINT8)(sum + base[i]);
        }
        madt->Header.Checksum = (UINT8)(0U - sum);
    }

    return disabled;
}

static unsigned int patch_via_sdt_protocol(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *res) {
    EFI_GUID sdt_guid = EFI_ACPI_SDT_PROTOCOL_GUID;
    EFI_GUID tbl_guid = EFI_ACPI_TABLE_PROTOCOL_GUID;
    EFI_ACPI_SDT_PROTOCOL *sdt = NULL;
    EFI_ACPI_TABLE_PROTOCOL *tbl = NULL;

    if (EFI_ERROR(SystemTable->BootServices->LocateProtocol(&sdt_guid, NULL, (VOID **)&sdt)) || !sdt) {
        return 0;
    }
    if (EFI_ERROR(SystemTable->BootServices->LocateProtocol(&tbl_guid, NULL, (VOID **)&tbl)) || !tbl) {
        return 0;
    }

    res->sdt_found = 1;

    for (UINTN idx = 0; idx < 256; idx++) {
        acpi_sdt_header_t *hdr = NULL;
        UINT32 ver = 0;
        UINTN key = 0;
        EFI_STATUS st = sdt->GetAcpiTable(idx, &hdr, &ver, &key);
        if (EFI_ERROR(st)) {
            break;
        }
        if (!hdr || hdr->Signature != ACPI_SIG_APIC || hdr->Length < sizeof(acpi_madt_t) || hdr->Length > 65536) {
            continue;
        }

        UINTN len = hdr->Length;
        UINT8 *patched = NULL;
        UINT8 *backup = NULL;
        if (EFI_ERROR(SystemTable->BootServices->AllocatePool(EfiBootServicesData, len, (VOID **)&patched)) || !patched) {
            break;
        }
        if (EFI_ERROR(SystemTable->BootServices->AllocatePool(EfiBootServicesData, len, (VOID **)&backup)) || !backup) {
            SystemTable->BootServices->FreePool(patched);
            break;
        }

        memcpy(patched, hdr, len);
        memcpy(backup, hdr, len);

        unsigned int disabled = patch_madt_table((acpi_madt_t *)patched, disable_mask, &res->madt_apic_count);
        if (disabled > 0) {
            EFI_STATUS ust = tbl->UninstallAcpiTable(tbl, key);
            if (!EFI_ERROR(ust)) {
                UINTN new_key = 0;
                EFI_STATUS ist = tbl->InstallAcpiTable(tbl, patched, len, &new_key);
                if (!EFI_ERROR(ist)) {
                    res->sdt_disabled = disabled;
                } else {
                    tbl->InstallAcpiTable(tbl, backup, len, &new_key);
                }
            }
        }

        SystemTable->BootServices->FreePool(backup);
        SystemTable->BootServices->FreePool(patched);
        break;
    }

    return res->sdt_disabled;
}

static unsigned int patch_via_support_protocol(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *res) {
    EFI_GUID sup_guid = EFI_ACPI_SUPPORT_PROTOCOL_GUID;
    EFI_ACPI_SUPPORT_PROTOCOL *sup = NULL;

    if (EFI_ERROR(SystemTable->BootServices->LocateProtocol(&sup_guid, NULL, (VOID **)&sup)) || !sup) {
        return 0;
    }

    res->sup_found = 1;

    for (INTN idx = 0; idx < 256; idx++) {
        VOID *raw = NULL;
        UINT32 ver = 0;
        UINTN handle = 0;
        EFI_STATUS st = sup->GetAcpiTable(sup, idx, &raw, &ver, &handle);
        if (EFI_ERROR(st) || !raw) {
            break;
        }

        acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)raw;
        if (hdr->Signature == ACPI_SIG_APIC && hdr->Length >= sizeof(acpi_madt_t) && hdr->Length <= 65536) {
            unsigned int disabled = patch_madt_table((acpi_madt_t *)raw, disable_mask, &res->madt_apic_count);
            if (disabled > 0) {
                EFI_STATUS sst = sup->SetAcpiTable(sup, raw, EFI_TRUE, ver, &handle);
                if (!EFI_ERROR(sst)) {
                    sup->PublishTables(sup, ver);
                    res->sup_disabled = disabled;
                }
            }
            SystemTable->BootServices->FreePool(raw);
            break;
        }

        SystemTable->BootServices->FreePool(raw);
    }

    return res->sup_disabled;
}

static unsigned int patch_via_config_table(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *res) {
    if (!SystemTable->ConfigurationTable) {
        return 0;
    }

    EFI_GUID acpi20_guid = EFI_ACPI_20_TABLE_GUID;
    EFI_GUID acpi10_guid = ACPI_TABLE_GUID;
    acpi_rsdp_t *rsdp = NULL;

    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (guid_equal(&SystemTable->ConfigurationTable[i].VendorGuid, &acpi20_guid)) {
            rsdp = (acpi_rsdp_t *)SystemTable->ConfigurationTable[i].VendorTable;
            break;
        }
    }
    if (!rsdp) {
        for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
            if (guid_equal(&SystemTable->ConfigurationTable[i].VendorGuid, &acpi10_guid)) {
                rsdp = (acpi_rsdp_t *)SystemTable->ConfigurationTable[i].VendorTable;
                break;
            }
        }
    }
    if (!rsdp || !is_rsdp_sig(rsdp->Signature)) {
        return 0;
    }

    res->mem_flags |= 1U;

    unsigned int disabled = 0;
    acpi_madt_t *patched_madt = NULL;

    if (rsdp->Revision >= 2 && rsdp->XsdtAddress != 0) {
        acpi_sdt_header_t *xsdt = (acpi_sdt_header_t *)(UINTN)rsdp->XsdtAddress;
        if (xsdt->Length >= sizeof(acpi_sdt_header_t)) {
            UINTN count = (xsdt->Length - sizeof(acpi_sdt_header_t)) / sizeof(UINT64);
            UINT64 *entries = (UINT64 *)((UINT8 *)xsdt + sizeof(acpi_sdt_header_t));
            for (UINTN i = 0; i < count; i++) {
                acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(UINTN)entries[i];
                if (hdr && hdr->Signature == ACPI_SIG_APIC) {
                    res->mem_flags |= 2U;
                    res->madt_addr_lo = (unsigned int)((UINTN)hdr & 0xFFFFFFFFU);
                    patched_madt = (acpi_madt_t *)hdr;
                    disabled += patch_madt_table(patched_madt, disable_mask, &res->madt_apic_count);
                    break;
                }
            }
        }
    }

    if (rsdp->RsdtAddress != 0) {
        acpi_sdt_header_t *rsdt = (acpi_sdt_header_t *)(UINTN)rsdp->RsdtAddress;
        if (rsdt->Length >= sizeof(acpi_sdt_header_t)) {
            UINTN count = (rsdt->Length - sizeof(acpi_sdt_header_t)) / sizeof(UINT32);
            UINT32 *entries = (UINT32 *)((UINT8 *)rsdt + sizeof(acpi_sdt_header_t));
            for (UINTN i = 0; i < count; i++) {
                acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(UINTN)entries[i];
                if (hdr && hdr->Signature == ACPI_SIG_APIC && (acpi_madt_t *)hdr != patched_madt) {
                    res->mem_flags |= 2U;
                    if (res->madt_addr_lo == 0) {
                        res->madt_addr_lo = (unsigned int)((UINTN)hdr & 0xFFFFFFFFU);
                    }
                    disabled += patch_madt_table((acpi_madt_t *)hdr, disable_mask, &res->madt_apic_count);
                    break;
                }
            }
        }
    }

    res->mem_disabled = disabled;
    return disabled;
}

unsigned int madt_disable_cores(EFI_SYSTEM_TABLE *SystemTable, unsigned char disable_mask, madt_result_t *out_res) {
    madt_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));

    // Never allow disabling core 0 (BSP)
    disable_mask &= (unsigned char)(~0x01U);
    if (disable_mask == 0 || !SystemTable) {
        if (out_res) *out_res = local_res;
        return 0;
    }

    // 1. Patch immediately via firmware ACPI protocols
    patch_via_sdt_protocol(SystemTable, disable_mask, &local_res);
    if (local_res.sdt_disabled == 0) {
        patch_via_support_protocol(SystemTable, disable_mask, &local_res);
    }

    // 2. Verify/patch live published ConfigurationTable MADT immediately
    patch_via_config_table(SystemTable, disable_mask, &local_res);

    // 3. Install resident EfiBootServicesCode hooks on ReadyToBoot + ExitBootServices
    //    so firmwares that rebuild MADT on ReadyToBoot for the next BootOrder entry
    //    (e.g., AMI Aptio V) still hand off the patched MADT to the OS!
    install_resident_madt_hooks(SystemTable, disable_mask, &local_res);

    unsigned int best = local_res.sdt_disabled;
    if (local_res.sup_disabled > best) best = local_res.sup_disabled;
    if (local_res.mem_disabled > best) best = local_res.mem_disabled;
    local_res.total_disabled = best;

    if (out_res) {
        *out_res = local_res;
    }
    return best;
}
