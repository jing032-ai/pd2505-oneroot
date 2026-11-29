# CVE-2026-99491 — wacom HID sibling `touch_input` UAF

English | [简体中文](README.zh-CN.md)

## CVE information

| Field | Value |
| --- | --- |
| CVE | CVE-2026-99491 |
| Component | drivers/hid/wacom_wac.c (vendor 6.12.58) |
| Class / primitive | use-after-free → controlled kernel write |
| Impact | shell domain → uid 0 (temporary root); KernelSU can be loaded |
| Surface | /dev/uhid + wacom HID, available to shell |
| Fix | upstream ef32877368a7; 6.12 backport 1178927ffa54 (fixed in 6.12.117+) |
| Target status | unfixed |
| Verified device | YLP-W00 (MagicOS 11.0.0.117 SP4) |
| Verified kernel | 6.12.58-android16-6-g142ddad31e60-abogki576095858-4k |

## Build

Requirements: Android NDK r29

```bash
make                # exp (default)
make build-all      # poc + exp + 98499 leak harness
make profile-check  # validate data/profile.json
make help
```

## Run

Host wrapper (deploys the binary, profile and exact-release ko-syms table):

```bash
scripts/run_adb.sh                                  # real_cred
scripts/run_adb.sh --ksu                            # real_cred + KernelSU
scripts/run_adb.sh --mode=tracefs --ksu             # non-mainline
scripts/run_adb.sh --mode=no-tracefs --ksu          # non-mainline
scripts/run_adb.sh --reboot --cpu 0 --spread 4096 300
```

Direct invocation on the device:

```bash
adb shell /data/local/tmp/cve99491/exp --mode=real_cred \
    --profile /data/local/tmp/cve99491/profile.json
```

Main options:

| Option | Meaning |
|---|---|
| `--mode=real_cred\|tracefs\|no-tracefs` | exploit path (default `real_cred`) |
| `--ksu` | load KernelSU per mode |
| `--cache` | extract/cache `ksud` + `kernelsu.ko` only |
| `--pm-backend=auto\|pm\|binder` | manager discovery; `binder` must be selected explicitly |
| `--profile PATH` / `--workdir PATH` | JSON profile / runtime directory |
| `--spray N`, `--spread N MS`, `--cpu N` | reclaim burst geometry |
| `--force-fire` | bypass the one-fire-per-boot guard (`PARKED` still refuses) |

Every run fires a real UAF. After a `PARKED` marker you must reboot before
trying again; root and the holder are temporary.

### Expected output (`real_cred`)

Successful runs print these milestones (addresses and order vary slightly by
mode):

```text
[+] oracle hit: target slot reclaimed by our skb (depth 64)
[+] self cell 0xffffff...
[+] uinput trigger armed (grab=0xffffff...)
[+] task pointer verified through comm
[+] SELinux permissive (policy live)
[+] forged cred 0xffffff... (usage 0x70000000)
[*] swap 1: uid=0 gid=0
[+] ksu ready
```

## Modes

| Mode | Role | Endgame |
|---|---|---|
| `real_cred` | mainline, verified | forged cred → `setcon` shell → inline KSU |
| `tracefs` | non-mainline, verified | tracefs cred leak → direct cred/caps writes + uinput carrier |
| `no-tracefs` | non-mainline, verified | `real_cred` variant that only swaps `task->cred`; fork/exec delivery |

The default/recommended path is `real_cred`.

- **`real_cred`**: anchor read (CVE-2026-98499) → oracle-verified pad reclaim →
  uinput-carried fake chain → forge a cred from `init_cred` → repair
  `real_cred` → `setcon` to the profile's shell domain; `--ksu` loads KernelSU
  inline.
- **`tracefs`**: the kmem tracepoint leaks the `cred` of the exec'd child; the
  same bootstrap/uinput carrier writes uid/gid, `cap_bset`/`cap_permitted` and
  SELinux state directly to that cred. No forged cred or `setcon`. `--ksu`
  runs the inline loader in the child.
- **`no-tracefs`**: the `real_cred` read/forgery path, but only `task->cred` is
  swapped; shell and KSU are delivered through fork/exec. The first bootstrap
  reclaim is blind and is the residual risk; after the uinput carrier is armed
  all accesses go through uinput, and a miss parks.

## Known failure modes

Exploitation is probabilistic. Each outcome below has a clear cause and is not
a build or environment error; classify it from the log first, then decide
whether to rerun or reboot.

| Symptom | Trigger | Nature | Handling |
|---|---|---|---|
| qspinlock UBSAN panic (`queued_spin_lock_slowpath`) | blind bootstrap, or oracle unavailable and the spray misses so the pad report lands on an unrelated object | probabilistic DoS; the UAF fired, but the fake `input_dev` is not ours | kernel state is no longer trustworthy; reboot and rerun |
| cred swap panic | `pchain_re` respray did not cover the target slot (old issue) | mitigated by the all-CPU 4096 first burst; not seen in the verified blocks | if it recurs, keep dmesg and reboot |
| `oracle miss` / `close ev=0` | trace capture false negative; slot ownership cannot be confirmed | expected; never triggers blindly | runs the verified fallback automatically; if still unconfirmed, prints `PARKED` |
| `PARKED` | bootstrap or armed-write verification failed; under `no-tracefs`, uinput unavailable or 4 retries failed | protective stop, not a crash | this boot will not try again; reboot and rerun |

`PARKED` blocks further runs in the same boot; `--force-fire` only bypasses the
boot-id check and cannot bypass `PARKED`.

## JSON profile

`data/profile.json` is the single source of truth for kernel symbols, struct
offsets, chain layout, spray defaults and device/manager strings.

```bash
make profile RELEASE_DIR=/path/to/vmlinux-dir   # regenerate + validate
make profile-check                              # validate the checked-in profile
python3 scripts/adapt.py --explain               # show every key's meaning
```

## Limitations

- Temporary root only; the holder keeps the armed descriptors until reboot.
- No partition writes, no persistence/autostart; permissive windows are
  restored.
- The repository only ships the profile for the verified release; other
  releases must be generated.

## Repository layout

```text
.
├── src/                    # exp.c (three modes), poc.c, ksu_boot.c,
│                           # ko_patch.c, profile.h
├── data/                   # profile.json, exact-release ko-syms table
├── scripts/                # adapt.py, run_adb.sh, ksu_matrix.sh, leak/
├── Makefile                # build / push / run / profile entry points
├── README.md / README.zh-CN.md
├── LICENSE
├── .editorconfig / .gitignore
└── build/ logs/ dump/      # runtime artifacts
```

## License

GPL-2.0-only

## Disclaimer

This project is provided for authorized security research, defensive analysis
and education only. Use it only on devices you own or have explicit written
permission to test. Exploitation triggers a real UAF and can panic or reboot
the device; root is temporary and no persistence is provided. The authors are
not responsible for misuse, damage, or legal consequences.

## Donate

If this work helped you, you can buy the author a drink:

<img src="assets/donate.jpg" width="320" alt="donate QR code">
