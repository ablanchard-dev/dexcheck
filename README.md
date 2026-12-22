<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/ablanchard-dev/ablanchard-dev/853e09f7b20396080fbace644822a79ba9302100/assets/motion-hd/dexcheck-mobile.gif">
  <img src="https://raw.githubusercontent.com/ablanchard-dev/ablanchard-dev/853e09f7b20396080fbace644822a79ba9302100/assets/motion-hd/dexcheck.gif" alt="DexCheck · An inspection ring sweeps across a disk" width="100%">
</picture>

<sub>[DXT Research](https://github.com/ablanchard-dev) &nbsp; / &nbsp; Windows · PowerShell &nbsp; · &nbsp; [3D animation](https://raw.githubusercontent.com/ablanchard-dev/ablanchard-dev/853e09f7b20396080fbace644822a79ba9302100/assets/motion-hd/dexcheck.gif) &nbsp; · &nbsp; [Still image](https://raw.githubusercontent.com/ablanchard-dev/ablanchard-dev/cd426122b922af6f1e0abc06374e0a621677ce43/assets/titanium/dexcheck.jpg)</sub>

[Authorized use](#authorized-use) &nbsp; · &nbsp; [Limits](#limits) &nbsp; · &nbsp; [Tests](#tests)

[![CI](https://github.com/ablanchard-dev/dexcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/ablanchard-dev/dexcheck/actions/workflows/ci.yml)

DexCheck helps a moderator review a Call of Duty or Warzone PC during an authorized screen share. The player runs it locally. It reads Windows traces, displays the evidence and writes only its report in `%TEMP%\DexCheck`. It makes no network requests.

Built for the Warzup community to vet players reported for cheating: the player
runs it while a moderator watches the output scroll by.

<details>
<summary><strong>From local evidence to review</strong> · Diagram and example</summary>

```mermaid
flowchart TD
A[Player consent] --> B[Local inspection]
B --> C[Evidence and verdict]
C --> D[Moderator review]
E[Visual setup check] --> D
classDef core fill:#191920,stroke:#FF509E,color:#FFF7FB
class D core
```

Read the [sample report](#what-the-moderator-sees) before a supervised session. A clean software report leaves questions about external hardware unresolved. The moderator still has to review the setup with the player.

**Suggested next check**  
Run the [test suite](#tests) and review both a clean case and a planted positive before changing a verdict rule.

</details>

## Lancer (Windows)

1. Télécharger la [dernière version](https://github.com/ablanchard-dev/dexcheck/releases/latest) : **Source code (zip)**.
2. Clic droit sur le `.zip` → **Extraire tout**.
3. Dans le dossier extrait, double-clic sur **`LANCER-LE-CHECK.bat`**, puis **Oui** sur la fenêtre bleue.

Aucune question. Le check complet tourne (environ 1 à 2 minutes), puis le verdict
et ce qui a été trouvé s'affichent dans la fenêtre. Lancé depuis l'intérieur du
`.zip`, le launcher le dit et explique comment extraire.

Guide joueur : `LANCER-LE-CHECK.txt`. Vérification visuelle du setup (DMA, 2e PC) :
`CHECK-CONSOLE-SETUP.txt`.

## What the moderator sees

End of a real run on a clean gaming PC (`-Deep`), copied as printed:

```
  ------------------------------------------------------------------
   BILAN   : 33 OK | 11 INFO | 0 WARN | 0 FLAG | 0 NA   (44 sondes)
  ==================================================================
   VERDICT : CLEAN
  ==================================================================
   ACTION  : Rien de suspect cote logiciel. Poursuivre le check visuel (DMA / 2e PC / OS reimage non couverts) : un verdict propre ne prouve pas l'absence de triche.
   Aucune sonde n'a leve de drapeau : rien de suspect dans ce qu'un check logiciel peut voir.
```

On a flagged PC, the same screen lists the FLAG findings first, then WARN, each with
what the alert means and its last pieces of evidence (file name, date, source).

## What it looks at

42 read-only probes, grouped (plus 2 more with `-Deep`, for 44 in total):

- **Traces that survive deletion**: USN journal (deleted files), Prefetch, BAM/DAM,
  UserAssist, Shimcache, PCA, Amcache, MuiCache, WER crashes, Defender detection history and its internal log (MPLog: every process Defender saw over ~10 days, even without a detection),
  download provenance (Mark-of-the-Web), the Recycle Bin (original path and deletion time).
- **Aimbot by vision**: a local Python holding fast screen capture + a YOLO detector +
  a mouse-injection library (makcu, kmbox, Interception). It never touches game memory,
  so a kernel anti-cheat does not see it, but the stack stays on disk.
- **What runs now**: processes and command lines, the memory of Explorer (paths of files opened, downloaded or launched since boot, even if deleted since), outbound connections, persistence
  (Run keys, scheduled tasks with their arguments, Startup folders, services, WMI
  subscriptions), injection vectors, kernel drivers (BYOVD), refused drivers (Code Integrity log).
- **Every Windows account, not only the one running the check**: a second account used to
  cheat is read too (files of every profile, registry of every signed-in account). Accounts
  that are signed out are named in the report as not read, since reading them would mean
  loading their registry hive.
- **Hardware**: DMA cards by PCIe identity, capture cards, Cronus / XIM / kmbox
  (by name, including unplugged before the check when Windows kept that name), HWID spoofing.
- **Clean-up signals**: cleared event logs, wipe tools, deleted shadow copies,
  clock rollback, fresh reinstall.

Full list and design notes: [PROBES.md](PROBES.md).

## How the verdict works

Each probe returns `OK / INFO / WARN / FLAG`, rolled up to
`CLEAN / A VERIFIER / SUSPECT / ROUGE`.

- **A clean PC must come out clean.** Generic words (`loader`, `cheat`) only count on
  files that can run; source files, .NET assemblies and ordinary `irm | iex`
  installers do not raise the verdict.
- **FLAG needs a distinctive product name** (a known cheat provider), never a
  category word: `aimbot-remover.exe` is not a cheat.
- **ROUGE** comes from a critical signal (a known cheat running or installed, Security,
  System or Application event log cleared in the last 7 days; an older clearing stays
  SUSPECT at most) or from corroboration: the same product on two independent anti-wipe
  artifacts, one of them proving execution, or one execution trace plus a strong clean-up
  signal. Any other FLAG stays SUSPECT, including a mere folder with a cheat's name.
- Every WARN/FLAG says what it shows **and what it does not prove**.

## Limits

No client-side check is conclusive. DexCheck catches the careless cheater and the
player who wiped just before the check. It does not see a second PC, a DMA card
with spoofed firmware, a radar in a browser tab, or a freshly imaged OS. An aimbot
by vision is only caught while its Python stack sits on this PC: run from a second
PC through a capture card and a kmbox/makcu, it leaves nothing here but the USB
device. The visual setup check is required, not optional.

## Tests

`Test-DexCheck.ps1`, run in CI on Windows PowerShell 5.1 (400+ cases): detection
logic, verdict mapping, real runs, and for each advanced probe a planted
true-positive plus a clean-PC case built from values measured on a real machine.
The deleted-file detection is proven end to end: the test deletes a uniquely named
bait file and checks the raw USN reader finds it, including when the file is renamed
to a neutral name before being deleted.

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-DexCheck.ps1
```

## Security

The tool runs as administrator on a machine whose owner may want to fool it, and its report
is opened by someone else. So:

- No network access, no write outside its report, no `reg load`.
- Whatever comes from the checked PC (file names, registry values, command lines, machine
  name) is treated as hostile: control characters are stripped so it cannot forge a report
  line, and it is escaped in the HTML report.
- The launcher calls PowerShell by full path. The macOS script uses private temp files and
  refuses a report folder another account planted in `/tmp`.
- CI actions are pinned to a commit, and the workflow token is read-only.

**Not defended:** the player controls the machine. A modified script or a tampered system
can print anything, including the expected fingerprint. That is why the moderator supplies
the script and watches the run live.

## Command line

```
powershell -NoProfile -ExecutionPolicy Bypass -File DexCheck.ps1 -Deep
bash DexCheck-Mac.command            # macOS, light
sudo bash DexCheck-Mac.command --deep
```

## Authorized use

Run with the player's consent, in a supervised screen-share.

## License

MIT, see [LICENSE](LICENSE). © 2026 Alexandre Blanchard (DrDexter).

---

<a href="https://github.com/ablanchard-dev"><img width="100%" src="https://raw.githubusercontent.com/ablanchard-dev/ablanchard-dev/edb1c33353f4785d3991c06272c768fb8bdbb7b2/assets/motion-hd/signature.gif" alt="DXT Research · Alexandre Blanchard"></a>

[Profile](https://github.com/ablanchard-dev) &nbsp; / &nbsp; [DrDXT](https://github.com/ablanchard-dev/drdxt#readme) &nbsp; · &nbsp; [Warzone AI Montage](https://github.com/ablanchard-dev/warzone-ai-montage#readme) &nbsp; / &nbsp; [All repositories](https://github.com/ablanchard-dev?tab=repositories)
