# BetterScan

On-demand malwarescanner voor Windows, opgezet zoals Malwarebytes maar zonder licentie, abonnement, service, tray-icoon of autostart. Hij draait alleen zolang jij het venster open hebt. Sluit je hem, dan stopt alles, inclusief de hulpprogramma's.

[Code signing policy](CODE_SIGNING.md) · [Privacy](PRIVACY.md) · [MIT-licentie](LICENSE)


## Installeren

Download de nieuwste `BetterScan-Setup-x.y.z.exe` van [Releases](https://github.com/jmsuos/betterscan/releases/latest) en voer hem uit, of neem de portable zip. .NET hoeft niet geïnstalleerd te zijn. De installer zet niets in autostart en installeert geen service; bij verwijderen kun je kiezen of databases en quarantaine ook weg moeten.

Nieuwe versie uitbrengen: `git tag v1.0.1; git push origin v1.0.1`. De workflow `release.yml` bouwt dan de installer en maakt de release aan.

## Wat hij doet

| Onderdeel | Hoe |
|---|---|
| **Hash-database** | SHA256-lijsten van bekende malware van [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch). Eigen hashes kun je toevoegen in `db\custom_hashes.txt`. |
| **YARA** | `yara64.exe` (VirusTotal) met de [signature-base](https://github.com/Neo23x0/signature-base)-regels van Florian Roth. Eigen regels zet je in `db\yara\custom`. |
| **ClamAV** | `clamd` en `freshclam` (Cisco Talos). Ongeveer 3,6 miljoen signatures en scant ook in archieven. `clamd` start alleen tijdens een scan, scant met meerdere clients tegelijk en wordt daarna altijd gestopt. Crasht hij, dan wordt hij herstart. Na twee herstarts valt hij terug op `clamscan`. |
| **Heuristiek** | Dubbele extensies (`factuur.pdf.exe`), bestandsnamen met een omkeerteken (RLO) en scripts in de map Opstarten. |
| **Systeemcontroles** | Run-sleutels, map Opstarten, Winlogon (Shell/Userinit), IFEO-debuggers, AppInit_DLLs, beleid dat Taakbeheer, Regedit of Defender blokkeert, geplande taken, services en drivers, browserextensies en browserbeleid (Chrome, Edge, Brave, Vivaldi), het hosts-bestand, Defender-uitsluitingen, bekende PUP's en draaiende processen. |
| **Geheugen** | Optioneel: YARA-scan van het geheugen van alle processen. |

**Scantypes:** snelle scan (processen, opstartitems en de gebruikelijke malwarelocaties), volledige scan (alle vaste schijven) en aangepaste scan (gekozen mappen of bestanden, ook via het rechtermuismenu).

**Opschonen:** alles gaat eerst naar de quarantaine. Bestanden worden XOR-versleuteld opgeslagen. Van registerwaarden, sleutels, taken en extensies wordt eerst een back-up gemaakt. Alles is te herstellen. Draaiende malware wordt eerst gestopt. Vergrendelde bestanden worden bij de volgende herstart verwijderd.

**Verder:** uitsluitingen (pad, hash of detectie), scangeschiedenis met export naar tekst en een optioneel rechtermuismenu. Dat menu-item is alleen een registerregel: er draait niets.

## Eerste keer

1. Bouwen: `.\publish.ps1` (of `.\publish.ps1 -SelfContained` als .NET 8 niet geïnstalleerd is).
2. Start `dist\BetterScan.exe` en accepteer de UAC-vraag. Adminrechten zijn nodig voor systeemlocaties en opschonen.
3. **Geen account nodig:** hashes en YARA-regels komen van de BetterScan-mirror (een GitHub Release die dagelijks wordt bijgewerkt). Een eigen abuse.ch Auth-Key (<https://auth.abuse.ch/>) is alleen nodig als terugval, of als je bij Instellingen de mirror uitzet.
4. **Dashboard → Databases bijwerken.** BetterScan downloadt YARA, ClamAV en alle databases (eerste keer ongeveer 400 MB).
5. Scannen.

Bijwerken gaat alleen als jij op de knop drukt. Er is geen automatische updater.

## Commandoregel

```
bscan update                     databases en tools bijwerken
bscan status                     status van de engines
bscan quick | full               snelle of volledige scan
bscan scan <pad> [<pad>…]        aangepaste scan
bscan … --clean                  geselecteerde detecties direct in quarantaine
bscan quarantine list | restore <id> | delete <id>
```

## Gegevens

Alles staat in `%LOCALAPPDATA%\BetterScan`: `db` (databases), `tools` (yara, clamav), `quarantine`, `reports` en `settings.json`. Verwijderen is die map weggooien. Er blijft niets achter in services of taken. Heb je het rechtermuismenu aangezet, zet het dan eerst uit.

## Snelheid

Gemeten op een pc met 16 threads: een snelle scan bekijkt ongeveer 13.600 bestanden. YARA doet daar zo'n 50 seconden over, ClamAV het grootste deel van de rest. Bij de snelle scan slaat ClamAV bestanden groter dan 20 MB over. Hash en YARA controleren die wel. Een volledige scan duurt afhankelijk van de schijf een half uur tot enkele uren.

## Eerlijk over detectie

Malwarebytes heeft eigen, gesloten detectie: machine learning, gedragsanalyse en een team dat dagelijks signatures maakt. Dat is niet na te bouwen. BetterScan combineert de beste **open** bronnen. Daarmee vindt hij bekende malware, veel PUP's en veelvoorkomende persistence-trucs goed. Gloednieuwe of sterk vermomde malware mist hij eerder.

Systeemcontroles in de categorie "Verdacht" staan standaard **niet** aangevinkt. Kijk die zelf na: op een werkcomputer kunnen bijvoorbeeld afgedwongen browserextensies of Defender-uitsluitingen gewoon bedrijfsbeleid zijn.

## Licenties van gebruikte bronnen

- YARA: BSD-3-Clause
- signature-base: Detection Rule License 1.1 (vrij te gebruiken, met naamsvermelding)
- ClamAV: GPLv2 (wordt als los programma aangeroepen, niet meegelinkt)
- MalwareBazaar-data: CC0, gebruik volgens de voorwaarden van abuse.ch

## Database-mirror (voor de beheerder)

De workflow `.github/workflows/mirror.yml` draait dagelijks en zet de release `mirror` klaar:

| Bestand | Inhoud |
|---|---|
| `manifest.json` | versies, aantallen, SHA256 en grootte van elk bestand |
| `hashes-full.bin` | alle MalwareBazaar-SHA256's (wekelijks volledig vernieuwd) |
| `hashes-delta.bin` | hashes die sinds de laatste volledige versie zijn bijgekomen |
| `rules.yarc` | signature-base YARA-regels, voorgecompileerd voor de YARA-versie in het manifest |

Eenmalig: zet je abuse.ch-sleutel als repository-secret `ABUSECH_AUTH_KEY`, en start de workflow één keer handmatig (Actions → *Database-mirror bijwerken* → *Run workflow*). Lokaal bouwen kan ook:

```powershell
$env:ABUSECH_AUTH_KEY = "..."; bscan build-mirror out --full
```

De client controleert elk bestand op grootte en SHA256 en valt bij problemen terug op abuse.ch (als er een sleutel is). ClamAV-databases staan bewust niet op de mirror: Cisco staat publieke mirrors niet toe.
