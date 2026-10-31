# DexCheck — probes and design

Detail behind the short [README](README.md).

## What it checks

Windows (`DexCheck.ps1` — 42 probes, +2 in `-Deep`):

- Identity and clock (clock-rollback heuristic), Windows install age
- USN journal state and a deleted-file timeline (raw USN journal reader via P/Invoke)
- USN journal **deleted then recreated** (`fsutil usn deletejournal` + `createjournal` wipes the deletion history but leaves an active journal): the journal ID is its creation time (FILETIME). A system-drive journal created in the last 7 days on a Windows installed long before is WARN
- Rename-before-delete is covered: the old name of a renamed file (`USN_REASON_RENAME_OLD_NAME`) is matched like a deleted name, so `engineowning.exe` renamed to `a.tmp` then deleted is still caught
- Execution/existence evidence that survives deletion of the binary and reboots: Prefetch, BAM/DAM, UserAssist, Shimcache (AppCompatCache, parsed from the raw registry blob), PCA `PcaAppLaunchDic` (Win11 22H2+, also catches launches from USB / network shares) and `PcaGeneralDb0/1.txt` (same folder, UTF-16: path + **product name + publisher** from the exe metadata, so a loader renamed to `a.exe` still carries its product name; measured on Win11 back to 04/2025)
- Live outbound TCP connections + owning process (name and path), matched against the known-cheat provider list — catches a cheat loader / licensing client talking to the internet during the session
- Processes, persistence (Run keys incl. the 32-bit view, scheduled tasks with their arguments, Startup folders resolved to the shortcut target, Windows services and permanent WMI event subscriptions running from a user profile), injection/hijack vectors (AppInit_DLLs, AppCertDLLs, IFEO Debugger), event-log clearing (1102/104, rollover-aware)
- Anti-forensic / secure-wipe tools, browser history against known cheat domains (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Firefox including its `-wal` file, which holds the recent visits not yet merged). Each history is read whole, in chunks, however large: it used to be cut at 50 MB without saying so
- **Every Windows account, not only the one running the check**: browser history, PowerShell history, WER crash reports and the known-cheat folder scan read each user profile on the machine (admin needed for the other accounts). UserAssist, user Run keys, RecentDocs, RunMRU and MuiCache are read for every signed-in account (`HKEY_USERS<SID>`). An account that is not signed in has no loaded hive: reading it would mean loading one, which the check never does, so the report names those accounts as not read (BAM/DAM still covers them)
- DNS resolver cache (catches a cheat domain resolved by *any* process, not just the browser) and the `hosts` file (static redirects), matched against the known cheat-domain list — WARN at most (resolving a domain is not using a cheat), never an auto-verdict; the DNS cache is ephemeral (clears on reboot / TTL)
- Hardware: DMA cards, FTDI USB3 bridges, capture cards, virtual-pad drivers
- PCIe enumeration: a card announcing the **stock pcileech-fpga config space** (`VEN_10EE&DEV_0666` — a PCIe identity, not a renamable file name) is FLAG; any other Xilinx device (`VEN_10EE`, legit FPGA dev-boards) or a driverless PCIe device with an *unknown* vendor ID is WARN (dual-use), never an auto-verdict. A started **NVMe controller with no disk behind it** is WARN: a real SSD always exposes its disk, while DMA firmware disguised as an NVMe SSD has no namespace. A device from a mass-market vendor whose **driver is present but fails to start** (CM error 10/12/31/43 — exactly what happens when a DMA card clones a Realtek/Intel NIC ID and gets the real driver) is WARN; a merely driverless mass-market device (code 28, e.g. a Wi-Fi card on a fresh build) stays INFO so a new PC doesn't raise a false DMA WARN. Phantom (unplugged) devices are never classified. Read-only, so a firmware-spoofed card that clones a real device's identity *and* behaves like it evades it (see Limits)
- **Hardware identity / HWID spoof**: compares what Windows *presents* (WMI SMBIOS serials, board model/vendor, BIOS version; NIC MAC) with what it *recorded* (the `HARDWARE\DESCRIPTION\System\BIOS` hive filled by the kernel at boot; the NIC's burned-in `PermanentAddress`; a forced `NetworkAddress` in the driver key), and dates the `MachineGuid` key against the Windows install date (a key rewritten long after install is the classic spoofer footprint). Any gap is WARN, never FLAG — a Wi-Fi "random hardware address" is INFO only, and empty registry values are never compared (measured: a clean MSI board leaves them blank)
- **Code Integrity log** (`Microsoft-Windows-CodeIntegrity/Operational`, events 3001/3004/3033/3076/3077): every kernel driver Windows *refused* to load, with its path and date — written by the kernel itself, survives deletion of the `.sys`. A refused `.sys` is WARN (BYOVD / kdmapper pattern, especially from a user folder; old legit utility drivers also trip HVCI), a distinctive cheat name is FLAG and counts as an independent anti-wipe artifact for the ROUGE corroboration. Refused DLLs are ignored (measured noise: Bonjour). Paths are parsed, not the localized message text
- Kernel drivers (BYOVD): running drivers with an invalid Authenticode signature or a known-abusable name (`rtcore64`, `iqvw64e`, `gdrv`, …), plus **every registered driver service whose image lives under `\Users\`** (Temp/Downloads = the residue kdmapper leaves when its cleanup fails). `\ProgramData` is not a user zone — Battle.net's `randgrid.sys` lives there
- System security: Secure Boot, `testsigning` / `nointegritychecks` (read from `SystemStartOptions`, language-independent, and `bcdedit`), TPM. FLAG, never ROUGE alone: driver developers use test mode
- Known cheat providers, input-manipulation / anti-recoil devices (Cronus, XIM, Titan, ...)
- USB history: a Cronus / XIM / kmbox that was plugged in and **unplugged before the check**, when the registry device history carries its name (a box seen as a plain `USB Input Device` does not). The live probe also reads the name the firmware announces on the bus, for what is connected now
- Windows Defender detection history (`Get-MpThreat`): a cheat the antivirus already caught — a Microsoft-signed verdict that survives deletion of the binary; generic HackTool categories (Cheat Engine, solo-game trainers) stay WARN, not FLAG
- **Explorer memory**: the heap of every running `explorer.exe` (one per signed-in account) is read with `PROCESS_VM_READ` only, and every string around a distinctive cheat name is pulled out and judged by the same name rule as the rest of the tool. Explorer keeps the full paths of files opened, downloaded or launched since boot, even after they are deleted: the screensharers' favourite source. The **DPS service** is read too: it keeps one `!!name.exe!compile-date!size!` string per program launched since boot. DPS runs as SYSTEM, so the check enables SeDebugPrivilege (already held by an admin token) in its own process only; nothing on the machine changes. Measured: 167 programs, 0.8 s. WARN at most, since a string in memory carries no date and may come from a mere folder preview; names under 5 characters are not searched there (`xim` would fill the cap with `maxim`). Measured: 422 MB in 2.7 s
- **Amcache** (`Windows\AppCompat\Programs\Amcache.hve`): every executable the machine has seen, with its path, kept after the file is deleted. Opened with a shared read-only handle as admin (no `reg load`, no shadow copy); the UTF-16 paths are read straight from the hive bytes. It proves **presence, not execution** (Microsoft IR), so its FLAG stays out of the execution corroboration that can make ROUGE
- **Defender internal log (MPLog)**: `ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log` (UTF-16, ~10 days) names every process Defender saw running (`ProcessImageName`, and the `Process:` of scan lines; the scanned file itself is not an execution and is ignored), even when nothing was detected, and a Prefetch or registry clean-up does not touch it. The active log is held open by Defender, so it is read with a shared read-only handle. FLAG on a distinctive name counts as an independent anti-wipe artifact for the ROUGE corroboration
- Running-process **command lines** (not just names): a cheat launched via a renamed executable but a distinctive argument
- `.gpc` Cronus scripts, detected by their **content** (GPC keywords `set_val` / `combo` / `event_press`), not just the extension
- Windows Error Reporting (WER) crash history: a cheat that crashed left its name behind (execution evidence that survives binary deletion)
- Recently opened files, Run-dialog commands and **launched executables** (RecentDocs, RunMRU, the `Recent` folder shortcuts of every profile, whose target path stays written after the file itself is deleted, the Jump Lists of every program (AutomaticDestinations / CustomDestinations, same property), MuiCache — MuiCache keeps the full path of every exe launched through the shell and is never purged by Windows)
- **Download provenance (Mark-of-the-Web)**: the `Zone.Identifier` stream records the URL a file was downloaded from — a file pulled from a known cheat domain is flagged, and this provenance **survives wiping the browser history**
- DMA protection posture (VBS / Kernel DMA Protection availability) — INFO only, context for the PCIe probe
- **Freshness-wall timeline**: correlates the oldest artifact of each long-baseline source against the Windows install date — an innocent PC has old, desynchronized history; a wiped one has everything starting in a narrow window on an old install. Presentation only (INFO, never affects the verdict); rolling-window sources (USN, saturated Prefetch, Shimcache) are excluded from the calculation
- **Recycle Bin**: every $I record on every fixed drive (all accounts) gives the original full path and the deletion time, even though the file in the bin has a random name; same FLAG/WARN naming rule as USN/PCA. Survives the USN journal wrapping
- **Aimbot by vision** (2025-26 meta, invisible to a kernel anti-cheat because it never touches game memory): every Python site-packages on the machine (python.org, roaming, conda, and venvs found in the profile, Desktop, Documents, Downloads) is listed. FLAG only when the *same* environment holds fast screen capture (ettercam/dxcam) + a YOLO detector (ultralytics) + a mouse-injection library (makcu, kmnet, interception); two pieces, or a kmbox/makcu library alone, is WARN. mss, 	orch, onnxruntime, pyserial are deliberately ignored (too common)
- Volume Shadow Copies: lists restore points and flags a recent `vssadmin delete shadows` command in the history (anti-forensic tell) — listing is not deleting, so `vssadmin list` is ignored
- `-Deep`: full USN deletion dump to CSV + free-space signature carving

macOS (`DexCheck-Mac.command`): capture cards, FTDI/DMA bridges, remote-control
tools, known cheat names, persistence, SIP/Gatekeeper status, third-party kexts;
and with Full Disk Access (`--deep`) the screen-recording permission (the main
aimbot-by-vision signal), accessibility (input injection), browser history and
download quarantine.

## Design

- Generic words never fire on a known innocent phrase: "cheat sheet" (a study aid) and "anti-cheat" are removed before matching, in PowerShell and in the raw USN reader alike. The Windows account name in a path never counts, and a video, image or document never reaches FLAG on its title.
- A major Windows update resets the install date: a matching `Source OS (Updated on ...)` key makes it INFO, not a fresh-reinstall WARN.
- ROUGE by corroboration needs the same product (variants of a brand count as one) on two independent anti-wipe artifacts, at least one proving execution. A deleted name or a Shimcache entry corroborates but proves nothing alone.
- 100% native, zero dependencies. PowerShell 5.1+ / bash 3.2+.
- Read-only. Every probe is isolated in `try/catch`; one failing probe never aborts the run.
- Severity model `OK / INFO / WARN / FLAG`, rolled up to a verdict `CLEAN / A VERIFIER / SUSPECT / ROUGE`.
- Every `WARN`/`FLAG` states what it *shows* and — plainly — what it does **not** prove (found ≠ proven), on screen and in the report. The verdict carries a short reasoning line: what fired, whether it's explained by gaming optimization, and the standing caveat that a clean result never proves the absence of a DMA / second-PC / browser-radar cheat.
- Evasion correlation: co-occurring clean-up signals are surfaced together, and the verdict is bumped `A VERIFIER → SUSPECT` only when a *strong* signal not explained by gaming optimization (clock rollback, Defender disabled, real wipe tool, cleared logs) co-occurs with corroboration — so a debloated gaming PC (USN off + empty prefetch + recent reinstall) is never falsely escalated.
- Dual-use tooling (G HUB, DS4Windows, ...) is listed, not auto-flagged — the moderator keeps the final call.
- Name matching: short names match as whole words to kill substring false positives (`xim` is not `Maxim`, `zen` is not `Ryzen`); a long distinctive brand (8+ characters) matches anywhere in the name, unless it is also a piece of a gamer's everyday word (`coldware` is in `ColdWarEdit.mp4`: whole word only), so `EngineOwningLoader.exe` is caught by every probe, the raw USN reader included (before 08/10/2026 only the live-process and persistence probes caught a glued brand).
- Terminal: one line per probe with a `i/N` progress counter and OK/INFO/WARN/FLAG/NA colours, verdict + action boxed at the end.
- Output: the verdict, the action and the detail of every WARN/FLAG are printed in the window. A `.txt` + `.html` trace is also written to `%TEMP%\DexCheck` (never the player's Desktop); the HTML puts the verdict, the action and the script fingerprint first, expands every FLAG/WARN with its "shows / does not prove" lines, and folds the OK/INFO/NA probes under a collapsible section. The saved report is an ordinary file that can be edited: it is a trace, not a proof. The script fingerprint is printed at the start of the run and in the report; a hostile script could print the official one, so it exposes a careless edit and lets a moderator verify an honest run. Trust comes from the moderator supplying the script (or verifying its hash) and watching the live output — a player should not vet themselves with a script they brought.
- Live proof: `-Nonce "<word>"` on the command line prints a word the moderator dictates, on screen and in the report. The double-click launcher asks no question, so it does not use it. Seeing the run scroll live is the proof.

## DMA, in detail

On DMA specifically: "undetectable client-side" is a nuance, not an absolute. A
DMA cheat is an FPGA PCIe card on a second machine reading game memory. The
*stock* pcileech firmware still carries the Xilinx vendor ID (`VEN_10EE`) and
lazy setups leave a PCIe device with no driver — the `Cartes PCIe / DMA` probe
flags exactly those (WARN, dual-use). But a *firmware-spoofed* card clones the
config space of a legitimate device (an NVMe/SATA SSD, a NIC), so a read-only
user-mode scan sees only the benign identity the card chooses to present. Real
DMA defense today is kernel + IOMMU, done server-side by anti-cheats
(Vanguard/Ricochet 2024–2026), not by a screenshare script. So the probe catches
the careless DMA user and gives the moderator the PCIe inventory to eyeball — it
does not claim to catch a determined one. The visual setup check
(`CHECK-CONSOLE-SETUP.txt`) is the required complement, not an optional extra.

