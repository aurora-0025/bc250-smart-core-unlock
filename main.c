#include <efi.h>
#include <protocol/efi-lip.h>
#include <protocol/efi-sfsp.h>
#include <protocol/efi-fp.h>
#include "smu.h"
#include "unlock.h"
#include "patches.h"
#include "madt.h"

#ifndef NULL
#define NULL ((void *)0)
#endif

// Set to 1 to halt the system after successful warm reboot validation instead of booting OS
#define TEST_MODE 0

// Default spare cores on a standard 0x77 BC-250 die: bit 3 (CCX0 Core 3) and bit 7 (CCX1 Core 3).
// Any bit clear in the factory stock mask OTHER than bits 3 and 7 indicates a factory-harvested
// defective core (e.g., 0x7B => bit 2 bad, 0xB7 => bit 6 bad).
// Because P3.00 AGESA enforces symmetric CCX core counts in SMN 0x5A870, we unlock to 0xFF
// in hardware and disable the defective core(s) in the ACPI MADT before OS handoff so the OS
// never wakes or schedules on the defective core(s).
#define SPARE_CORES_MASK 0x88U

#define EFI_VARIABLE_NON_VOLATILE       0x00000001U
#define EFI_VARIABLE_BOOTSERVICE_ACCESS 0x00000002U
#define EFI_VARIABLE_RUNTIME_ACCESS     0x00000004U

static EFI_GUID g_bc250_var_guid = {
    0x6bc25001, 0x7c8c, 0x4b25, {0xa8, 0x70, 0x00, 0xbc, 0x25, 0x00, 0x7b, 0xff}
};

static CHAR16 g_var_auto_bad[]    = L"Bc250AutoBadMask";
static CHAR16 g_var_last_status[] = L"Bc250LastStatus";

typedef enum {
    DISABLE_MODE_AUTO = 0,     // Default: auto-disable non-default factory-harvested bad core
    DISABLE_MODE_NONE = 1,     // Force all 8 cores enabled (no MADT disable)
    DISABLE_MODE_EXPLICIT = 2  // Explicitly disable core indices listed in bc250-unlock.cfg
} disable_mode_t;

typedef struct {
    disable_mode_t mode;
    unsigned char disable_bits;
    int force;
    unsigned int delay_sec;    // Countdown before continuing (default 5s, press any key to skip; delay=0 for instant)
} unlock_config_t;

static int is_space(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static int starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s != *prefix) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static unsigned int parse_uint(const char *s) {
    unsigned int val = 0;
    while (*s >= '0' && *s <= '9') {
        val = val * 10U + (unsigned int)(*s - '0');
        s++;
    }
    return val;
}

static void parse_config_buf(const char *buf, UINTN len, unlock_config_t *cfg) {
    UINTN i = 0;
    while (i < len) {
        char line[128];
        UINTN n = 0;
        while (i < len && buf[i] != '\n' && buf[i] != '\r') {
            if (n + 1 < sizeof(line)) line[n++] = buf[i];
            i++;
        }
        while (i < len && (buf[i] == '\n' || buf[i] == '\r')) i++;
        line[n] = '\0';

        char *p = line;
        while (*p && is_space(*p)) p++;
        if (*p == '\0' || *p == '#') continue;

        if (starts_with(p, "disable=")) {
            char *q = p + 8;
            while (*q && is_space(*q)) q++;
            if (starts_with(q, "auto")) {
                cfg->mode = DISABLE_MODE_AUTO;
                cfg->disable_bits = 0;
            } else if (starts_with(q, "none")) {
                cfg->mode = DISABLE_MODE_NONE;
                cfg->disable_bits = 0;
            } else {
                cfg->mode = DISABLE_MODE_EXPLICIT;
                cfg->disable_bits = 0;
                while (*q && *q != '#') {
                    if (*q >= '1' && *q <= '7') {
                        cfg->disable_bits |= (unsigned char)(1U << (*q - '0'));
                    }
                    q++;
                }
            }
        } else if (starts_with(p, "force=1")) {
            cfg->force = 1;
        } else if (starts_with(p, "delay=")) {
            char *q = p + 6;
            while (*q && is_space(*q)) q++;
            unsigned int d = parse_uint(q);
            if (d > 30U) d = 30U;
            cfg->delay_sec = d;
        }
    }
}

static void load_config(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable, unlock_config_t *cfg) {
    cfg->mode = DISABLE_MODE_AUTO;
    cfg->disable_bits = 0;
    cfg->force = 0;
    cfg->delay_sec = 5;

    EFI_GUID lip_guid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_LOADED_IMAGE_PROTOCOL *lip = NULL;
    if (EFI_ERROR(SystemTable->BootServices->HandleProtocol(ImageHandle, &lip_guid, (VOID **)&lip)) || !lip) {
        return;
    }

    EFI_GUID sfsp_guid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfsp = NULL;
    if (EFI_ERROR(SystemTable->BootServices->HandleProtocol(lip->DeviceHandle, &sfsp_guid, (VOID **)&sfsp)) || !sfsp) {
        return;
    }

    EFI_FILE_PROTOCOL *root = NULL;
    if (EFI_ERROR(sfsp->OpenVolume(sfsp, &root)) || !root) {
        return;
    }

    static CHAR16 *paths[] = {
        L"\\EFI\\BOOT\\bc250-unlock.cfg",
        L"\\bc250-unlock.cfg"
    };

    EFI_FILE_PROTOCOL *file = NULL;
    for (unsigned int p = 0; p < 2; p++) {
        if (!EFI_ERROR(root->Open(root, &file, paths[p], EFI_FILE_MODE_READ, 0)) && file) {
            break;
        }
        file = NULL;
    }

    if (file) {
        char buf[512];
        UINTN sz = sizeof(buf) - 1;
        if (!EFI_ERROR(file->Read(file, &sz, buf)) && sz > 0) {
            buf[sz] = '\0';
            parse_config_buf(buf, sz, cfg);
        }
        file->Close(file);
    }

    root->Close(root);
}

static int read_nvram_auto_bad(EFI_SYSTEM_TABLE *SystemTable, unsigned char *out_mask) {
    UINTN sz = 1;
    UINT32 attr = 0;
    unsigned char val = 0;
    EFI_STATUS st = SystemTable->RuntimeServices->GetVariable(
        g_var_auto_bad, &g_bc250_var_guid, &attr, &sz, &val);
    if (!EFI_ERROR(st) && sz == 1) {
        *out_mask = val;
        return 1;
    }
    return 0;
}

static void save_nvram_auto_bad(EFI_SYSTEM_TABLE *SystemTable, unsigned char bad_mask) {
    unsigned char existing = 0;
    if (read_nvram_auto_bad(SystemTable, &existing) && existing == bad_mask) {
        return; // Avoid redundant NVRAM writes
    }
    UINT32 attr = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
    SystemTable->RuntimeServices->SetVariable(g_var_auto_bad, &g_bc250_var_guid, attr, 1, &bad_mask);
}

static void save_nvram_status(EFI_SYSTEM_TABLE *SystemTable, const char *msg, UINTN len) {
    if (!msg || len == 0 || len > 192) return;

    char existing[192];
    UINTN ex_sz = sizeof(existing);
    UINT32 attr = 0;
    EFI_STATUS st = SystemTable->RuntimeServices->GetVariable(
        g_var_last_status, &g_bc250_var_guid, &attr, &ex_sz, existing);
    if (!EFI_ERROR(st) && ex_sz == len) {
        int same = 1;
        for (UINTN i = 0; i < len; i++) {
            if (existing[i] != msg[i]) {
                same = 0;
                break;
            }
        }
        if (same) return; // Avoid redundant NVRAM writes
    }

    UINT32 new_attr = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
    SystemTable->RuntimeServices->SetVariable(g_var_last_status, &g_bc250_var_guid, new_attr, len, (VOID *)msg);
}

static unsigned int popcount8(unsigned char x) {
    unsigned int c = 0;
    for (unsigned int i = 0; i < 8; i++) {
        if (x & (1U << i)) c++;
    }
    return c;
}

static void print_dec(EFI_SYSTEM_TABLE *SystemTable, unsigned int n) {
    CHAR16 buf[12];
    int idx = 0;
    if (n == 0) {
        buf[idx++] = L'0';
    } else {
        CHAR16 tmp[12];
        int t = 0;
        while (n > 0 && t < 10) {
            tmp[t++] = (CHAR16)(L'0' + (n % 10));
            n /= 10;
        }
        while (t > 0) buf[idx++] = tmp[--t];
    }
    buf[idx] = L'\0';
    print(SystemTable, buf);
}

static void wait_key_or_timeout(EFI_SYSTEM_TABLE *SystemTable, unsigned int seconds) {
    if (seconds == 0) return;

    print(SystemTable, L"Press any key to continue (");
    print_dec(SystemTable, seconds);
    print(SystemTable, L"s)...\r\n");

    if (!SystemTable->ConIn) {
        SystemTable->BootServices->Stall((UINTN)seconds * 1000000U);
        return;
    }

    SystemTable->ConIn->Reset(SystemTable->ConIn, EFI_FALSE);

    EFI_EVENT timer_ev = NULL;
    EFI_STATUS st = SystemTable->BootServices->CreateEvent(EVT_TIMER, TPL_APPLICATION, NULL, NULL, &timer_ev);
    if (EFI_ERROR(st) || !timer_ev) {
        SystemTable->BootServices->Stall((UINTN)seconds * 1000000U);
        return;
    }

    st = SystemTable->BootServices->SetTimer(timer_ev, TimerRelative, (UINT64)seconds * 10000000ULL);
    if (!EFI_ERROR(st)) {
        EFI_EVENT events[2];
        events[0] = SystemTable->ConIn->WaitForKey;
        events[1] = timer_ev;
        UINTN idx = 0;
        st = SystemTable->BootServices->WaitForEvent(2, events, &idx);
        if (!EFI_ERROR(st) && idx == 0) {
            EFI_INPUT_KEY key;
            SystemTable->ConIn->ReadKeyStroke(SystemTable->ConIn, &key);
        }
    } else {
        SystemTable->BootServices->Stall((UINTN)seconds * 1000000U);
    }

    SystemTable->BootServices->CloseEvent(timer_ev);
}

// Tiny freestanding ASCII string builder for Bc250LastStatus
typedef struct {
    char buf[192];
    UINTN len;
} strbuf_t;

static void sb_str(strbuf_t *sb, const char *s) {
    while (*s && sb->len + 1 < sizeof(sb->buf)) {
        sb->buf[sb->len++] = *s++;
    }
}

static void sb_dec(strbuf_t *sb, unsigned int n) {
    char tmp[12];
    int t = 0;
    if (n == 0) {
        tmp[t++] = '0';
    } else {
        while (n > 0 && t < 10) {
            tmp[t++] = (char)('0' + (n % 10));
            n /= 10;
        }
    }
    while (t > 0 && sb->len + 1 < sizeof(sb->buf)) {
        sb->buf[sb->len++] = tmp[--t];
    }
}

static void sb_hex(strbuf_t *sb, unsigned int val, int digits) {
    static const char hex[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; i--) {
        if (sb->len + 1 < sizeof(sb->buf)) {
            sb->buf[sb->len++] = hex[(val >> (i * 4)) & 0xFU];
        }
    }
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    unsigned int before = smn_rd(MASK_REG);
    unsigned char mask = (unsigned char)(before & 0xFFU);

    unlock_config_t cfg;
    load_config(ImageHandle, SystemTable, &cfg);

    if (mask == 0xFFU) {
        // Hardware unlocked to 8 cores. Unlock SMU & apply firmware patches before OS boot.
        EFI_STATUS status = unlock_smu(SystemTable);
        if (EFI_ERROR(status)) {
            print(SystemTable, L"Error: Failed to unlock SMU secure access!\r\n");
            wait_key_or_timeout(SystemTable, 5);
            return status;
        }

        status = apply_smu_patches(SystemTable);
        if (EFI_ERROR(status)) {
            print(SystemTable, L"Error: Failed to apply SMU firmware patches!\r\n");
            wait_key_or_timeout(SystemTable, 5);
            return status;
        }

        // Determine which physical core(s) (if any) to hide from the OS via ACPI MADT
        unsigned char disable_mask = 0;
        int nv_ok = 0;
        if (cfg.mode == DISABLE_MODE_EXPLICIT) {
            disable_mask = cfg.disable_bits;
        } else if (cfg.mode == DISABLE_MODE_AUTO) {
            unsigned char saved = 0;
            if (read_nvram_auto_bad(SystemTable, &saved)) {
                nv_ok = 1;
                disable_mask = saved;
            }
        }
        // Never allow disabling Core 0 (BSP)
        disable_mask &= (unsigned char)(~0x01U);

        madt_result_t mres;
        memset(&mres, 0, sizeof(mres));
        unsigned int disabled_threads = 0;
        if (disable_mask != 0) {
            disabled_threads = madt_disable_cores(SystemTable, disable_mask, &mres);
            print(SystemTable, L"BC-250 Core Unlock: MADT disabled mask=");
            print_hex(SystemTable, disable_mask);
            print(SystemTable, L" (");
            print_dec(SystemTable, disabled_threads);
            print(SystemTable, L" threads hidden -> ");
            print_dec(SystemTable, 8U - popcount8(disable_mask));
            print(SystemTable, L" active cores) [sdt=");
            print_dec(SystemTable, mres.sdt_found); print(SystemTable, L"/"); print_dec(SystemTable, mres.sdt_disabled);
            print(SystemTable, L" sup=");
            print_dec(SystemTable, mres.sup_found); print(SystemTable, L"/"); print_dec(SystemTable, mres.sup_disabled);
            print(SystemTable, L" mem=");
            print_dec(SystemTable, mres.mem_flags); print(SystemTable, L"/"); print_dec(SystemTable, mres.mem_disabled);
            print(SystemTable, L" hook=");
            print_dec(SystemTable, mres.hook_flags);
            print(SystemTable, L"]\r\n");
        } else {
            print(SystemTable, L"BC-250 Core Unlock: 8 cores active\r\n");
        }

        // Record concise human-readable diagnostic status in UEFI NVRAM
        strbuf_t sb;
        sb.len = 0;
        sb_str(&sb, "boot2 mask=0x"); sb_hex(&sb, mask, 2);
        sb_str(&sb, " mode=");
        if (cfg.mode == DISABLE_MODE_AUTO) sb_str(&sb, "auto");
        else if (cfg.mode == DISABLE_MODE_NONE) sb_str(&sb, "none");
        else sb_str(&sb, "cfg");
        sb_str(&sb, " nv="); sb_dec(&sb, (unsigned int)nv_ok);
        sb_str(&sb, " dis=0x"); sb_hex(&sb, disable_mask, 2);
        sb_str(&sb, " sdt="); sb_dec(&sb, mres.sdt_found); sb_str(&sb, "/"); sb_dec(&sb, mres.sdt_disabled);
        sb_str(&sb, " sup="); sb_dec(&sb, mres.sup_found); sb_str(&sb, "/"); sb_dec(&sb, mres.sup_disabled);
        sb_str(&sb, " mem="); sb_dec(&sb, mres.mem_flags); sb_str(&sb, "/"); sb_dec(&sb, mres.mem_disabled);
        sb_str(&sb, " hook="); sb_dec(&sb, mres.hook_flags);
        sb_str(&sb, " apics="); sb_dec(&sb, mres.madt_apic_count);
        sb_str(&sb, " madt=0x"); sb_hex(&sb, mres.madt_addr_lo, 8);
        sb_str(&sb, " active="); sb_dec(&sb, 8U - popcount8(disable_mask)); sb_str(&sb, "c\n");
        save_nvram_status(SystemTable, sb.buf, sb.len);

        if (cfg.delay_sec > 0) {
            wait_key_or_timeout(SystemTable, cfg.delay_sec);
        }

#if TEST_MODE
        print(SystemTable, L"Verification successful! Halting...\r\n");
        while (1) {
            __asm__ __volatile__("hlt");
        }
#endif
        return EFI_SUCCESS;
    } else {
        // Cold boot (mask != 0xFF). Detect any non-default factory-harvested defective core(s).
        // Default stock mask is 0x77 (bits 3 & 7 off). Any OTHER clear bit is a harvested bad core.
        unsigned char auto_bad = (unsigned char)((~mask) & (unsigned char)(~SPARE_CORES_MASK));
        save_nvram_auto_bad(SystemTable, auto_bad);

        print(SystemTable, L"BC-250 Core Unlock: stock mask=");
        print_hex(SystemTable, mask);
        print(SystemTable, L" auto_bad=");
        print_hex(SystemTable, auto_bad);
        print(SystemTable, L"\r\n");

        if (!cfg.force && cfg.mode == DISABLE_MODE_AUTO) {
            if (auto_bad & 0x01U) {
                print(SystemTable, L"Warning: Core 0 (BSP) is factory-disabled; cannot hide via MADT. Staying on 6 cores.\r\n");
                strbuf_t sb; sb.len = 0;
                sb_str(&sb, "boot1 mask=0x"); sb_hex(&sb, mask, 2);
                sb_str(&sb, " auto_bad=0x"); sb_hex(&sb, auto_bad, 2);
                sb_str(&sb, " skip=bsp_bad active=6c\n");
                save_nvram_status(SystemTable, sb.buf, sb.len);
                wait_key_or_timeout(SystemTable, 5);
                return EFI_SUCCESS;
            }
            if (popcount8(auto_bad) >= 2) {
                print(SystemTable, L"Notice: 2+ factory-defective cores detected; no spare core available. Staying on 6 cores.\r\n");
                strbuf_t sb; sb.len = 0;
                sb_str(&sb, "boot1 mask=0x"); sb_hex(&sb, mask, 2);
                sb_str(&sb, " auto_bad=0x"); sb_hex(&sb, auto_bad, 2);
                sb_str(&sb, " skip=multi_bad active=6c\n");
                save_nvram_status(SystemTable, sb.buf, sb.len);
                wait_key_or_timeout(SystemTable, 5);
                return EFI_SUCCESS;
            }
        }

        EFI_STATUS status = unlock_smu(SystemTable);
        if (EFI_ERROR(status)) {
            print(SystemTable, L"Error: Failed to unlock SMU secure access!\r\n");
            wait_key_or_timeout(SystemTable, 5);
            return status;
        }

        // Write 0xFF (AGESA requires symmetric CCX core counts in SMN 0x5A870)
        unsigned int new_val = (before & ~0xFFU) | 0xFFU;
        int st = smn_write32(SystemTable, SMN_CORE_MASK_ADDR, new_val);
        if (st != 0x01) {
            print(SystemTable, L"Error: Failed to write core mask 0xFF via SMN write!\r\n");
            wait_key_or_timeout(SystemTable, 5);
            return EFI_LOAD_ERROR;
        }

        unsigned int after = smn_rd(MASK_REG);
        if ((after & 0xFFU) != 0xFFU) {
            print(SystemTable, L"Error: Core mask write failed! Read back: ");
            print_hex(SystemTable, after & 0xFFU);
            print(SystemTable, L"\r\n");
            wait_key_or_timeout(SystemTable, 5);
            return EFI_LOAD_ERROR;
        }

        print(SystemTable, L"Core mask set to 0xFF! Triggering warm reset...\r\n");
        if (cfg.delay_sec > 0) {
            wait_key_or_timeout(SystemTable, cfg.delay_sec);
        }
        SystemTable->RuntimeServices->ResetSystem(EfiResetWarm, EFI_SUCCESS, 0, NULL);

        while (1) {
            __asm__ __volatile__("hlt");
        }
    }
}
