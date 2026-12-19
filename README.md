<div align="center">

<img src="branding/BetterScan-banner.jpg" alt="BetterScan" width="100%">

# BetterScan

**On-demand malwarescanner voor Windows, opgezet zoals Malwarebytes.**
<br>
Geen licentie, abonnement, service, tray-icoon of autostart. Hij draait alleen zolang jij het venster open hebt.

[![Nieuwste release](https://img.shields.io/github/v/release/jmsuos/BetterScan?label=release&color=e8452c&style=for-the-badge)](https://github.com/jmsuos/BetterScan/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/jmsuos/BetterScan/total?color=ff7a45&style=for-the-badge)](https://github.com/jmsuos/BetterScan/releases)
[![Licentie](https://img.shields.io/badge/licentie-MIT-2a1414?style=for-the-badge)](LICENSE)
<br>
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-1a0f0f?style=flat-square&logo=windows11&logoColor=white)
![.NET 8](https://img.shields.io/badge/.NET-8-1a0f0f?style=flat-square&logo=dotnet&logoColor=white)
![WPF](https://img.shields.io/badge/UI-WPF-1a0f0f?style=flat-square&logo=windows&logoColor=white)
![Engines](https://img.shields.io/badge/engines-ClamAV%20%C2%B7%20YARA%20%C2%B7%20MalwareBazaar-1a0f0f?style=flat-square&logo=virustotal&logoColor=white)
[![Database-mirror](https://img.shields.io/github/actions/workflow/status/jmsuos/BetterScan/mirror.yml?label=database-mirror&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/jmsuos/BetterScan/actions/workflows/mirror.yml)

### [⬇️ Download de nieuwste versie](https://github.com/jmsuos/BetterScan/releases/latest)

[Installeren](#-installeren) ·
[Wat hij doet](#-wat-hij-doet) ·
[Eerste keer](#-eerste-keer) ·
[Commandoregel](#%EF%B8%8F-commandoregel) ·
[Eerlijk over detectie](#%EF%B8%8F-eerlijk-over-detectie) ·
[Bouwen](#%EF%B8%8F-zelf-bouwen)

</div>

---

## ✨ In één oogopslag

<table>
<tr>
<td width="33%" valign="top">

### 🧬 Vier engines
MalwareBazaar-hashes, YARA met signature-base, ClamAV met zo'n 3,6 miljoen signatures en eigen heuristiek, in één scan.

</td>
<td width="33%" valign="top">

### 🔍 Kijkt verder dan bestanden
Run-sleutels, Winlogon, IFEO, geplande taken, services, browserextensies, hosts-bestand, Defender-uitsluitingen en draaiende processen.

</td>
<td width="33%" valign="top">

### ♻️ Alles terug te draaien
Alles gaat eerst naar een versleutelde quarantaine, met back-ups van register, taken en extensies. Eén klik en het staat er weer.

</td>
</tr>
<tr>
<td valign="top">

### 💤 Draait niet op de achtergrond
Geen service, geen tray-icoon, geen autostart, geen automatische updater. Venster dicht is alles uit, ook de hulpprogramma's.

</td>
<td valign="top">

### 🔓 Geen account nodig
Hashes en YARA-regels komen van de eigen, ondertekende mirror, die dagelijks wordt bijgewerkt. Een abuse.ch-sleutel is alleen een terugval.

</td>
<td valign="top">

### ⌨️ Ook vanaf de commandoregel
`bscan` doet alles wat de app doet: bijwerken, scannen, opschonen en quarantaine beheren.

</td>
</tr>
</table>

## 📦 Installeren

| Bestand | Wat |
|---|---|
| 🪟 `BetterScan-Setup-<versie>.exe` | Installer voor Windows 10/11 |
| 🗜️ `BetterScan-<versie>-portable.zip` | Zonder installatie: uitpakken en `BetterScan.exe` starten |

Beide staan op de [Releases](https://github.com/jmsuos/BetterScan/releases/latest)-pagina. .NET hoeft niet geïnstalleerd te zijn.

> [!NOTE]
> De installer zet niets in autostart en installeert geen service. Bij verwijderen kun je kiezen of databases en quarantaine ook weg moeten. Zie ook het [code signing-beleid](CODE_SIGNING.md) en de [privacyverklaring](PRIVACY.md).

## 🧬 Wat hij doet

| Onderdeel | Hoe |
|---|---|
| 🔑 **Hash-database** | SHA256-lijsten van bekende malware van [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch). Eigen hashes kun je toevoegen in `db\custom_hashes.txt`. |
| 📜 **YARA** | `yara64.exe` (VirusTotal) met de [signature-base](https://github.com/Neo23x0/signature-base)-regels van Florian Roth. Eigen regels zet je in `db\yara\custom`. |
| 🦠 **ClamAV** | `clamd` en `freshclam` (Cisco Talos). Ongeveer 3,6 miljoen signatures en scant ook in archieven. `clamd` start alleen tijdens een scan, scant met meerdere clients tegelijk en wordt daarna altijd gestopt. Crasht hij, dan wordt hij herstart. Na twee herstarts valt hij terug op `clamscan`. |
| 🧠 **Heuristiek** | Dubbele extensies (`factuur.pdf.exe`), bestandsnamen met een omkeerteken (RLO) en scripts in de map Opstarten. |
| 🛠️ **Systeemcontroles** | Run-sleutels, map Opstarten, Winlogon (Shell/Userinit), IFEO-debuggers, AppInit_DLLs, beleid dat Taakbeheer, Regedit of Defender blokkeert, geplande taken, services en drivers, browserextensies en browserbeleid (Chrome, Edge, Brave, Vivaldi), het hosts-bestand, Defender-uitsluitingen, bekende PUP's en draaiende processen. |
| 💾 **Geheugen** | Optioneel: YARA-scan van het geheugen van alle processen. |

#### 🎯 Scantypes
- **Snelle scan:** processen, opstartitems en de gebruikelijke malwarelocaties.
- **Volledige scan:** alle vaste schijven.
- **Aangepaste scan:** gekozen mappen of bestanden, ook via het rechtermuismenu.

#### 🧹 Opschonen
Alles gaat eerst naar de quarantaine. Bestanden worden XOR-versleuteld opgeslagen. Van registerwaarden, sleutels, taken en extensies wordt eerst een back-up gemaakt. Alles is te herstellen. Draaiende malware wordt eerst gestopt. Vergrendelde bestanden worden bij de volgende herstart verwijderd.

#### ➕ Verder
Uitsluitingen (pad, hash of detectie), scangeschiedenis met export naar tekst en een optioneel rechtermuismenu. Dat menu-item is alleen een registerregel: er draait niets.

## 🚀 Eerste keer

1. Start `BetterScan.exe` en accepteer de UAC-vraag. Adminrechten zijn nodig voor systeemlocaties en opschonen.
2. **Geen account nodig:** hashes en YARA-regels komen van de BetterScan-mirror (een GitHub Release die dagelijks wordt bijgewerkt). Een eigen abuse.ch Auth-Key (<https://auth.abuse.ch/>) is alleen nodig als terugval, of als je bij Instellingen de mirror uitzet.
3. **Dashboard → Databases bijwerken.** BetterScan downloadt YARA, ClamAV en alle databases (eerste keer ongeveer 400 MB).
4. Scannen. 🎉

> [!TIP]
> Bijwerken gaat alleen als jij op de knop drukt. Er is geen automatische updater.

## ⌨️ Commandoregel

```
bscan update                     databases en tools bijwerken
bscan status                     status van de engines
bscan quick | full               snelle of volledige scan
bscan scan <pad> [<pad>…]        aangepaste scan
bscan … --clean                  geselecteerde detecties direct in quarantaine
bscan quarantine list | restore <id> | delete <id>
```

## 📁 Gegevens

Alles staat in `%LOCALAPPDATA%\BetterScan`:

| Map / bestand | Inhoud |
|---|---|
| `db` | databases |
| `tools` | yara, clamav |
| `quarantine` | quarantaine |
| `reports` | scangeschiedenis |
| `settings.json` | instellingen |

Verwijderen is die map weggooien. Er blijft niets achter in services of taken. Heb je het rechtermuismenu aangezet, zet het dan eerst uit.

## ⚡ Snelheid

Gemeten op een pc met 16 threads: een snelle scan bekijkt ongeveer 13.600 bestanden. YARA doet daar zo'n 50 seconden over, ClamAV het grootste deel van de rest. Bij de snelle scan slaat ClamAV bestanden groter dan 20 MB over. Hash en YARA controleren die wel. Een volledige scan duurt afhankelijk van de schijf een half uur tot enkele uren.

## ⚖️ Eerlijk over detectie

Malwarebytes heeft eigen, gesloten detectie: machine learning, gedragsanalyse en een team dat dagelijks signatures maakt. Dat is niet na te bouwen. BetterScan combineert de beste **open** bronnen. Daarmee vindt hij bekende malware, veel PUP's en veelvoorkomende persistence-trucs goed. Gloednieuwe of sterk vermomde malware mist hij eerder.

> [!IMPORTANT]
> Systeemcontroles in de categorie "Verdacht" staan standaard **niet** aangevinkt. Kijk die zelf na: op een werkcomputer kunnen bijvoorbeeld afgedwongen browserextensies of Defender-uitsluitingen gewoon bedrijfsbeleid zijn.

## 🛠️ Zelf bouwen

```powershell
.\publish.ps1                  # vereist .NET 8 SDK
.\publish.ps1 -SelfContained   # als .NET 8 niet geïnstalleerd is op de doel-pc
```

Daarna staat alles in `dist\`; start `dist\BetterScan.exe`.

<details>
<summary><b>🏷️ Een nieuwe versie uitbrengen</b></summary>

<br>

```powershell
git tag v1.0.2; git push origin v1.0.2
```

De workflow `release.yml` bouwt dan de programma's, laat ze ondertekenen via SignPath, maakt de installer en de portable zip, en zet de release klaar.

</details>

<details>
<summary><b>🪞 Database-mirror (voor de beheerder)</b></summary>

<br>

De workflow `.github/workflows/mirror.yml` draait dagelijks en zet de release `mirror` klaar:

| Bestand | Inhoud |
|---|---|
| `manifest.json` | versies, aantallen, SHA256 en grootte van elk bestand |
| `manifest.json.sig` | ECDSA P-256-handtekening op het manifest |
| `hashes-full.bin` | alle MalwareBazaar-SHA256's (wekelijks volledig vernieuwd) |
| `hashes-delta.bin` | hashes die sinds de laatste volledige versie zijn bijgekomen |
| `rules.yarc` | signature-base YARA-regels, voorgecompileerd voor de YARA-versie in het manifest |

Eenmalig: zet je abuse.ch-sleutel als repository-secret `ABUSECH_AUTH_KEY` en de privésleutel voor de handtekening als `MIRROR_SIGNING_KEY`. Start daarna de workflow één keer handmatig (Actions → *Database-mirror bijwerken* → *Run workflow*). Lokaal bouwen kan ook:

```powershell
$env:ABUSECH_AUTH_KEY = "..."; $env:MIRROR_SIGNING_KEY = Get-Content -Raw sleutel.pem
bscan build-mirror out --full     # --unsigned voor een test zonder sleutel
bscan mirror-verify out\manifest.json
```

**Handtekening.** De client accepteert alleen een manifest met een geldige handtekening van een sleutel uit [`mirror-signing-keys.pem`](src/BetterScan.Core/Updates/mirror-signing-keys.pem), die in de app is ingebakken. Omdat het manifest de SHA256 van elk bestand bevat, dekt die ene handtekening de hele mirror: wie de GitHub Release overneemt, kan geen eigen hashes of YARA-regels verspreiden. Een ouder manifest dan het laatst geziene wordt ook geweigerd. Een nieuw sleutelpaar maak je met `bscan mirror-keygen sleutel.pem`. Bij een eigen mirror kun je de publieke sleutel als `MirrorPublicKey` in `settings.json` zetten.

De client controleert elk bestand op grootte en SHA256 en valt bij problemen terug op abuse.ch (als er een sleutel is). ClamAV-databases staan bewust niet op de mirror: Cisco staat publieke mirrors niet toe.

</details>

## 📚 Licenties van gebruikte bronnen

| Bron | Licentie |
|---|---|
| YARA | BSD-3-Clause |
| signature-base | Detection Rule License 1.1 (vrij te gebruiken, met naamsvermelding) |
| ClamAV | GPLv2 (wordt als los programma aangeroepen, niet meegelinkt) |
| MalwareBazaar-data | CC0, gebruik volgens de voorwaarden van abuse.ch |

## 📜 Licentie

BetterScan is vrijgegeven onder de **MIT-licentie**. Zie [`LICENSE`](LICENSE) voor de volledige tekst. Verder: [Code signing-beleid](CODE_SIGNING.md) · [Privacy](PRIVACY.md).

<div align="center">

<br>

<img src="branding/BetterScan-logo.png" alt="" width="96">

Copyright © 2026 J.M. Suos

</div>
