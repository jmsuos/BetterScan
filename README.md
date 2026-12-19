<div align="center">

<img src="docs/readme/logo.png" alt="BetterScan" width="200">

# BetterScan

**On-demand malware scanner for Windows, set up like Malwarebytes.**
<br>
No license, subscription, service, tray icon or autostart. It only runs while its window is open.

[![Latest release](https://img.shields.io/github/v/release/jmsuos/BetterScan?label=release&color=e8452c&style=for-the-badge)](https://github.com/jmsuos/BetterScan/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/jmsuos/BetterScan/total?color=ff7a45&style=for-the-badge)](https://github.com/jmsuos/BetterScan/releases)
[![License](https://img.shields.io/badge/license-MIT-2a1414?style=for-the-badge)](LICENSE)
<br>
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-1a0f0f?style=flat-square&logo=windows11&logoColor=white)
![.NET 8](https://img.shields.io/badge/.NET-8-1a0f0f?style=flat-square&logo=dotnet&logoColor=white)
![WPF](https://img.shields.io/badge/UI-WPF-1a0f0f?style=flat-square&logo=windows&logoColor=white)
![Engines](https://img.shields.io/badge/engines-ClamAV%20%C2%B7%20YARA%20%C2%B7%20MalwareBazaar-1a0f0f?style=flat-square&logo=virustotal&logoColor=white)
[![Database mirror](https://img.shields.io/github/actions/workflow/status/jmsuos/BetterScan/mirror.yml?label=database%20mirror&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/jmsuos/BetterScan/actions/workflows/mirror.yml)

### [⬇️ Download the latest version](https://github.com/jmsuos/BetterScan/releases/latest)

[Download](#-download) ·
[Getting started](#-getting-started) ·
[Features](#-features) ·
[What's new](#-whats-new) ·
[Building](#-building-from-source) ·
[🇳🇱 Nederlands](#-nederlands)

</div>

---

## ✨ At a glance

<table>
<tr>
<td width="33%" valign="top">

### 🧬 Four engines
MalwareBazaar hashes, YARA with signature-base, ClamAV with about 3.6 million signatures and its own heuristics, all in one scan.

</td>
<td width="33%" valign="top">

### 🔍 Looks beyond files
Run keys, Winlogon, IFEO, scheduled tasks, services, browser extensions, the hosts file, Defender exclusions and running processes.

</td>
<td width="33%" valign="top">

### ♻️ Everything can be undone
Everything goes to an encrypted quarantine first, with backups of registry values, tasks and extensions. One click puts it back.

</td>
</tr>
<tr>
<td valign="top">

### 💤 Nothing in the background
No service, no tray icon, no autostart, no automatic updater. Close the window and everything stops, helper programs included.

</td>
<td valign="top">

### 🔓 No account needed
Hashes and YARA rules come from BetterScan's own signed mirror, updated daily. An abuse.ch key is only a fallback.

</td>
<td valign="top">

### ⌨️ Command line too
`bscan` does everything the app does: update, scan, clean and manage the quarantine.

</td>
</tr>
</table>

<p align="center">
  <img src="docs/readme/screenshot.png" alt="BetterScan: the dashboard with the detection engines" width="100%">
</p>

## 📦 Download

| Platform | File |
|---|---|
| 🪟 Windows 10/11 (64-bit) | `BetterScan-Setup-<version>.exe` installer |
| 🗜️ Windows 10/11, portable | `BetterScan-<version>-portable.zip`: unzip and start `BetterScan.exe` |

Both are on the [Releases](https://github.com/jmsuos/BetterScan/releases/latest) page, together with `SHA256SUMS.txt`. .NET does not need to be installed.

> [!NOTE]
> The installer adds nothing to autostart and installs no service. When you uninstall, you choose whether the databases and quarantine go too. See also the [code signing policy](CODE_SIGNING.md) and the [privacy policy](PRIVACY.md).

## 🚀 Getting started

1. Start `BetterScan.exe` and accept the UAC prompt. Administrator rights are needed for system locations and cleaning.
2. **No account needed:** hashes and YARA rules come from the BetterScan mirror (a GitHub Release that is updated daily). Your own abuse.ch Auth-Key (<https://auth.abuse.ch/>) is only needed as a fallback, or if you switch the mirror off in Settings.
3. **Dashboard → Update databases.** BetterScan downloads YARA, ClamAV and all databases (about 400 MB the first time).
4. Scan. 🎉

> [!TIP]
> Updates only happen when you press the button. There is no automatic updater.

## 🧭 Features

<p align="center">
  <img src="docs/readme/banner-wide.jpg" alt="" width="100%">
</p>

### 🧬 Engines

| Part | How |
|---|---|
| 🔑 **Hash database** | SHA256 lists of known malware from [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch). Add your own hashes in `db\custom_hashes.txt`. |
| 📜 **YARA** | `yara64.exe` (VirusTotal) with Florian Roth's [signature-base](https://github.com/Neo23x0/signature-base) rules. Put your own rules in `db\yara\custom`. |
| 🦠 **ClamAV** | `clamd` and `freshclam` (Cisco Talos). About 3.6 million signatures, and it also scans inside archives. `clamd` only starts during a scan, scans with several clients at once and is always stopped afterwards. If it crashes it is restarted; after two restarts it falls back to `clamscan`. |
| 🧠 **Heuristics** | Double extensions (`invoice.pdf.exe`), file names with a right-to-left override (RLO) and scripts in the Startup folder. |
| 🛠️ **System checks** | Run keys, the Startup folder, Winlogon (Shell/Userinit), IFEO debuggers, AppInit_DLLs, policies that block Task Manager, Regedit or Defender, scheduled tasks, services and drivers, browser extensions and browser policies (Chrome, Edge, Brave, Vivaldi), the hosts file, Defender exclusions, known PUPs and running processes. |
| 💾 **Memory** | Optional: a YARA scan of the memory of all processes. |

### 🎯 Scan types
- **Quick scan:** processes, startup items and the usual malware locations.
- **Full scan:** all fixed drives.
- **Custom scan:** chosen folders or files, also from the right-click menu.

### 🧹 Cleaning
Everything goes to the quarantine first. Files are stored XOR-encrypted. Registry values, keys, tasks and extensions are backed up first. Everything can be restored. Running malware is stopped first. Locked files are removed at the next restart.

### ⌨️ Command line

```
bscan update                     update databases and tools
bscan status                     engine status
bscan quick | full               quick or full scan
bscan scan <path> [<path>…]      custom scan
bscan … --clean                  quarantine selected detections right away
bscan quarantine list | restore <id> | delete <id>
```

### ➕ More
Exclusions (by path, hash or detection), scan history with export to text, and an optional right-click menu entry. That entry is only a registry line: nothing runs.

### ⚡ Speed
Measured on a PC with 16 threads: a quick scan looks at about 13,600 files. YARA takes about 50 seconds for that, ClamAV most of the rest. In a quick scan ClamAV skips files larger than 20 MB; hash and YARA still check them. A full scan takes half an hour to a few hours, depending on the drive.

## 🆕 What's new

### 1.0.2
- **Signed database mirror:** the mirror manifest carries an ECDSA P-256 signature, and the app only accepts a manifest signed by a built-in key. See [Security and privacy](#-security-and-privacy).

<details>
<summary><b>Earlier versions (1.0.0 – 1.0.1)</b></summary>

### 1.0.1
- **MIT license**, a [privacy policy](PRIVACY.md) and a [code signing policy](CODE_SIGNING.md), with SignPath signing in the release workflow.
- **Fixed:** the radar and progress animations no longer fail with "Sweep name cannot be found".

### 1.0.0
- First release: four engines, system checks, quarantine with backups, the `bscan` command line, an Inno Setup installer and a portable zip.

</details>

## 🔐 Security and privacy

| What | How |
|---|---|
| Database mirror | The manifest lists the SHA256 and size of every file and is signed with ECDSA P-256. The app only accepts a manifest signed by a key from [`mirror-signing-keys.pem`](src/BetterScan.Core/Updates/mirror-signing-keys.pem), which is built in. A manifest older than the last one seen is refused. |
| Downloads | Every mirror file is checked for size and SHA256. On a problem, BetterScan falls back to abuse.ch (if you have a key). |
| Quarantine | Files are stored XOR-encrypted. Registry values, tasks and extensions are backed up before removal. |
| Background | Nothing: no service, scheduled task, tray icon or updater. `clamd` only runs during a scan. |
| Privacy | No telemetry, account or analytics. BetterScan only goes online when you update the databases, and then only downloads. See [`PRIVACY.md`](PRIVACY.md). |

Everything is stored in `%LOCALAPPDATA%\BetterScan`:

| Folder / file | Contents |
|---|---|
| `db` | databases |
| `tools` | yara, clamav |
| `quarantine` | quarantine |
| `reports` | scan history |
| `settings.json` | settings |

Removing BetterScan means deleting that folder. Nothing is left behind in services or tasks. If you switched the right-click menu on, switch it off first.

## 🚧 Known limitations

Malwarebytes has its own closed detection: machine learning, behavior analysis and a team that writes signatures every day. That can't be rebuilt. BetterScan combines the best **open** sources. It finds known malware, many PUPs and common persistence tricks well. Brand-new or heavily disguised malware is more likely to slip through.

> [!IMPORTANT]
> System checks in the "Suspicious" category are **not** ticked by default. Review them yourself: on a work computer, enforced browser extensions or Defender exclusions can simply be company policy.

- ClamAV databases are deliberately not on the mirror: Cisco does not allow public mirrors. They come from `freshclam` directly.

## 🔨 Building from source

```powershell
.\publish.ps1                  # needs the .NET 8 SDK
.\publish.ps1 -SelfContained   # if .NET 8 isn't installed on the target PC
```

Everything ends up in `dist\`; start `dist\BetterScan.exe`.

<details>
<summary><b>🏷️ Publishing a release</b></summary>

<br>

```powershell
git tag v1.0.3; git push origin v1.0.3
```

The `release.yml` workflow then builds the programs, has them signed through SignPath, makes the installer and the portable zip, and publishes the release.

</details>

<details>
<summary><b>🪞 Database mirror (for maintainers)</b></summary>

<br>

The `.github/workflows/mirror.yml` workflow runs daily and publishes the `mirror` release:

| File | Contents |
|---|---|
| `manifest.json` | versions, counts, SHA256 and size of every file |
| `manifest.json.sig` | ECDSA P-256 signature over the manifest |
| `hashes-full.bin` | all MalwareBazaar SHA256s (fully refreshed weekly) |
| `hashes-delta.bin` | hashes added since the last full version |
| `rules.yarc` | signature-base YARA rules, precompiled for the YARA version in the manifest |

One-time setup: store your abuse.ch key as the repository secret `ABUSECH_AUTH_KEY` and the private signing key as `MIRROR_SIGNING_KEY`. Then run the workflow once by hand (*Actions → Database-mirror bijwerken → Run workflow*). Building locally also works:

```powershell
$env:ABUSECH_AUTH_KEY = "..."; $env:MIRROR_SIGNING_KEY = Get-Content -Raw key.pem
bscan build-mirror out --full     # --unsigned for a test without a key
bscan mirror-verify out\manifest.json
```

Because the manifest holds the SHA256 of every file, that one signature covers the whole mirror: someone who takes over the GitHub Release can't spread their own hashes or YARA rules. Make a new key pair with `bscan mirror-keygen key.pem`. For your own mirror, put its public key in `settings.json` as `MirrorPublicKey`.

</details>

## 📜 License

BetterScan is released under the **MIT license**. See [`LICENSE`](LICENSE) for the full text. Also: [code signing policy](CODE_SIGNING.md) · [privacy](PRIVACY.md).

| Third-party source | License |
|---|---|
| YARA | BSD-3-Clause |
| signature-base | Detection Rule License 1.1 (free to use, with attribution) |
| ClamAV | GPLv2 (run as a separate program, not linked) |
| MalwareBazaar data | CC0, used under the abuse.ch terms |

---

## 🇳🇱 Nederlands

<p align="center">
  <img src="docs/readme/banner.jpg" alt="" width="100%">
</p>

**BetterScan** is een on-demand malwarescanner voor Windows 10/11, opgezet zoals Malwarebytes. Geen licentie, abonnement, service, tray-icoon of autostart: hij draait alleen zolang jij het venster open hebt. Hij combineert MalwareBazaar-hashes, YARA, ClamAV en eigen heuristiek, en controleert ook opstartitems, geplande taken, browserextensies, het hosts-bestand en Defender-uitsluitingen.

### 📦 Downloaden
Download `BetterScan-Setup-<versie>.exe` (installer) of `BetterScan-<versie>-portable.zip` (uitpakken en `BetterScan.exe` starten) bij [Releases](https://github.com/jmsuos/BetterScan/releases/latest). .NET hoeft niet geïnstalleerd te zijn.

### 🚀 Aan de slag
1. Start `BetterScan.exe` en accepteer de UAC-vraag.
2. Klik op **Dashboard → Databases bijwerken** (eerste keer ongeveer 400 MB). Een account is niet nodig: hashes en YARA-regels komen van de eigen, ondertekende mirror.
3. Kies een snelle, volledige of aangepaste scan. Alles wat je opschoont gaat eerst naar een versleutelde quarantaine en is met één klik terug te zetten.

Op de commandoregel doet `bscan` hetzelfde: `bscan update`, `bscan quick`, `bscan scan <pad>`, `bscan quarantine list`.

> [!IMPORTANT]
> BetterScan vindt bekende malware, veel PUP's en veelvoorkomende persistence-trucs goed, maar gloednieuwe of sterk vermomde malware mist hij eerder. Controles in de categorie "Verdacht" staan standaard uit: kijk die zelf na.

### 📜 Licentie
[MIT](LICENSE). Zie ook het [code signing-beleid](CODE_SIGNING.md) en de [privacyverklaring](PRIVACY.md).

<div align="center">

<br>

<img src="docs/readme/logo.png" alt="" width="64">

<sub>Copyright © 2026 J.M. Suos · [MIT license](LICENSE)</sub>

</div>
