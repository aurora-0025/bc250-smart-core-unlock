# BC-250 Smart Core Unlock (UEFI 8-Core & Auto 7-Core Bad-Core Disabler)

A freestanding UEFI application that unlocks the disabled CPU cores on the AMD BC-250 APU at boot time **and automatically detects and hides factory-harvested defective cores via ACPI MADT**—so boards with one defective core boot cleanly with **7 healthy cores (14 threads)** across Linux, Windows, and BSD without OS-level offlining scripts or BIOS flashing.

> [!IMPORTANT]
> **BIOS P3.00 required:** The bundled SMU patches (`bc250-smu-unlock`) target **BIOS P3.00** (12/09/2021). BIOS 5 uses different SMU firmware offsets.

## Credits
- Original EFI unlocker by [Hexxeh/bc250-efi-core-unlock](https://github.com/Hexxeh/bc250-efi-core-unlock)
- Core unlock & SMU exploit by [rw-r-r-0644/bc250-core-unlock](https://github.com/rw-r-r-0644/bc250-core-unlock) and `bc250-smu-unlock`
- Minimal UEFI headers by `yoppeh-efi` (MIT)

---

## Why Auto Bad-Core Detection + ACPI MADT?

Standard BC-250 boards ship with stock core mask **`0x77`** (`0b0111_0111`, spare cores at bit 3 and bit 7 disabled), and unlock cleanly to 8 cores (`0xFF`).

However, some BC-250 dies were **factory-harvested** with a genuinely defective core (e.g. mask **`0x7B`** = `0b0111_1011`, where physical Core 2 has a faulty L1 instruction cache and Core 7 is a healthy spare). Unlocking those boards straight to `0xFF` causes random crashes, `SIGSEGV`, and Machine Check Exceptions (MCEs) whenever the OS schedules work on the bad core.

Furthermore, **P3.00 AGESA rejects asymmetric hardware core masks** in SMN `0x5A870` (writing `0xFB` for 3+4 cores causes AGESA to silently trim CCX 1 back to 3 cores, yielding only 6 cores).

This utility solves both cleanly at the EFI level:

1. **Boot 1 (Cold Boot, `mask != 0xFF`):**
   - Reads the stock core mask from SMN `0x0115A870`.
   - Computes `auto_bad = (~mask) & ~0x88` (any disabled core *other than* the two standard spare slots, bits 3 & 7).
   - Saves `auto_bad` to a 1-byte UEFI NVRAM variable (`Bc250AutoBadMask`).
   - Safety guard: if Core 0 (BSP) is bad or 2+ cores are bad, safely stays on 6 cores unless overridden with `force=1`.
   - Unlocks SMU secure access, writes **`0xFF`** (symmetric 4+4 so AGESA enables all healthy cores), and triggers a **warm reboot**.
2. **Boot 2 (After Warm Reboot, `mask == 0xFF`):**
   - Unlocks SMU secure access and applies the SMU firmware patches.
   - Reads `Bc250AutoBadMask` (or explicit overrides from `bc250-unlock.cfg`).
   - If a core needs to be disabled:
     - Updates the ACPI `APIC` (MADT) table via UEFI ACPI protocols (`EFI_ACPI_SDT_PROTOCOL` / `EFI_ACPI_SUPPORT_PROTOCOL`) and direct table verification, setting `Flags = 0` on the bad core's LAPIC/x2APIC entries (`ApicId >> 1`) and recalculating the ACPI checksum.
     - Installs a tiny (~1.9 KB) position-independent `EfiBootServicesCode` callback on **`ReadyToBoot`** and **`ExitBootServices`** so firmwares like AMI Aptio V that regenerate MADT when launching the next boot entry still hand off the patched 7-core MADT to the OS.
   - Writes a plain-text summary to UEFI NVRAM (`Bc250LastStatus`) and returns `EFI_SUCCESS` so UEFI boots your normal OS bootloader (Limine, GRUB, systemd-boot, Windows Boot Manager, etc.).

### Supported Stock Masks (`disable=auto`)

| Stock Mask | Binary | Factory-Bad Core(s) | Result |
| :--- | :--- | :--- | :--- |
| `0x77` | `0111_0111` | None (standard) | **8 cores / 16 threads** |
| `0x7B` | `0111_1011` | Core 2 (APIC 4, 5) | **7 cores / 14 threads** (Core 2 hidden) |
| `0x7D` | `0111_1101` | Core 1 (APIC 2, 3) | **7 cores / 14 threads** (Core 1 hidden) |
| `0xB7` | `1011_0111` | Core 6 (APIC 12, 13) | **7 cores / 14 threads** (Core 6 hidden) |
| `0xD7` | `1101_0111` | Core 5 (APIC 10, 11) | **7 cores / 14 threads** (Core 5 hidden) |
| `0xE7` | `1110_0111` | Core 4 (APIC 8, 9) | **7 cores / 14 threads** (Core 4 hidden) |
| `0x7E` | `0111_1110` | Core 0 (BSP) | Safely stays on **6 cores** (BSP cannot be hidden via MADT) |
| 2+ bad bits | e.g. `0xBB` | 2+ defective cores | Safely stays on **6 cores** |

> [!TIP]
> **Have a `0x77` board where one unlocked spare core (Core 3 or Core 7) is unstable?**
> Create `\EFI\BOOT\bc250-unlock.cfg` with `disable=3` or `disable=7` to boot stably with 7 cores!

---

## Optional Configuration (`bc250-unlock.cfg`)

Place an optional plain-text file at `\EFI\BOOT\bc250-unlock.cfg` (or `\bc250-unlock.cfg`) on your EFI System Partition. See [bc250-unlock.cfg.example](bc250-unlock.cfg.example):

```ini
# disable=auto (default), disable=none, or core indices 1-7 (e.g. disable=3 or disable=2,7)
disable=auto

# Seconds to show status before continuing (0 = instant boot, default = 5; press any key to skip)
delay=5

# Optional: bypass Core 0 / 2+ bad-core safety guards
# force=1
```

---

## Compilation

Clone with submodules initialized:
```bash
git clone --recurse-submodules https://github.com/aurora-0025/bc250-smart-core-unlock.git
cd bc250-smart-core-unlock
```

### Linux (Clang + LLD — Recommended)
```bash
# Arch / CachyOS
sudo pacman -S clang lld make python

# Debian / Ubuntu / Proxmox
sudo apt install clang lld make python3

# Build
make clang
```

### Linux (MinGW-w64)
```bash
# Debian / Ubuntu / Proxmox
sudo apt install gcc-mingw-w64-x86-64 make python3

# RHEL / Fedora / AlmaLinux
sudo dnf install mingw64-gcc make python3

# Build
make mingw
```

### macOS
```bash
brew install llvm   # or: brew install mingw-w64
make clang          # or: make mingw
```

---

## Installation (NVMe / Internal ESP — Recommended)

`CoreUnlock` **must be first in `BootOrder`** (not just `BootNext`) so it runs on both Boot 1 (unlock `0xFF` + warm reset) and Boot 2 (apply SMU patches + hide bad core via MADT → fall through to your OS bootloader). If anything ever fails, it returns cleanly to UEFI and falls through to your normal OS entry.

1. Copy the built binary to your EFI System Partition (adjust `/boot` if your ESP is mounted at `/boot/efi`):
   ```bash
   sudo install -D -m 0700 bc250-unlock.efi /boot/EFI/BOOT/COREUNLOCK.EFI
   ```
2. Create the UEFI boot entry (adjust `--disk` / `--part` to your ESP):
   ```bash
   sudo efibootmgr --create --disk /dev/nvme0n1 --part 1 --label "CoreUnlock" --loader '\EFI\BOOT\COREUNLOCK.EFI'
   ```
3. Verify `CoreUnlock` is **first** in `BootOrder`:
   ```bash
   efibootmgr -v
   ```
   If needed, reorder with `sudo efibootmgr -o <CoreUnlockID>,<YourOSBootloaderID>,...`.

## Installation (USB)

1. Copy `bc250-unlock.efi` to a FAT32 USB stick at `EFI/BOOT/BOOTX64.EFI`.
2. Set the USB stick first in BIOS boot order (with your OS drive second).

---

## Verifying After Reboot (Linux)

1. **Check the EFI status log** (plain text stored in UEFI NVRAM):
   ```bash
   cat /sys/firmware/efi/efivars/Bc250LastStatus-*
   ```
   Example output on a `0x7B` board:
   ```text
   boot2 mask=0xFF mode=auto nv=1 dis=0x04 sdt=0/0 sup=1/2 mem=3/0 hook=7 apics=16 madt=0x7DE40C98 active=7c
   ```
2. **Verify CPU topology & APIC IDs:**
   ```bash
   lscpu -e
   cat /sys/devices/system/cpu/present /sys/devices/system/cpu/offline
   ```
   On a 7-core board, `present` will be `0-13`, `offline` will be empty, and the defective core's APIC IDs will be completely absent from `/proc/cpuinfo`.

---

## Linux GPU Clock / MangoHud Note (8-Core SMU Metrics)

Because the SMU hardware runs with `0xFF` (all 8 core slots active in SMU telemetry, even when 1 bad core is hidden via MADT), Linux's `amdgpu` driver must decode the **8-core SMU metrics layout** instead of the stock 6-core layout—otherwise tools like MangoHud or `pp_dpm_sclk` can report bogus GPU clocks (e.g., `100 MHz` or `5300 MHz`).

- **On `linux-cachyos-bc250`:** The patch is already built in—simply add **`amdgpu.cs_eight_core_map=1`** to your kernel command line (e.g. `/etc/default/limine` + `sudo limine-update`, or GRUB/systemd-boot).
- **On other Linux kernels:** Apply the community 8-core Cyan Skillfish metrics patch (`bc250-cyan-skillfish-8core-metrics.patch` for `drivers/gpu/drm/amd/pm/swsmu/smu11/cyan_skillfish_ppt.c`).
