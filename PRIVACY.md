# Privacy

BetterScan verstuurt geen gegevens over jou, je computer of je scans. Er is geen telemetrie, geen account en geen analytics. Scanresultaten, quarantaine en rapporten blijven op je eigen pc (`%LOCALAPPDATA%\BetterScan`).

BetterScan maakt alleen verbinding met internet als jij op **Databases bijwerken** klikt (of `bscan update` draait). Dan worden uitsluitend bestanden **gedownload**, van:

| Dienst | Wat | Wanneer |
|---|---|---|
| GitHub (`github.com`, `api.github.com`, `objects.githubusercontent.com`) | database-mirror, YARA-programma, ClamAV-programma, YARA-regels | altijd bij bijwerken |
| abuse.ch MalwareBazaar (`mb-api.abuse.ch`) | malware-hashlijsten | alleen als de mirror uitstaat of onbereikbaar is én je zelf een Auth-Key hebt ingevuld |
| ClamAV-databaseservers (`database.clamav.net`) | ClamAV-handtekeningen | alleen als de ClamAV-engine aanstaat |

Deze diensten zien daarbij, zoals bij elke download, je IP-adres en een User-Agent (`BetterScan/1.0`). Er worden geen bestanden, hashes of scanresultaten naar hen gestuurd.

Uitschakelen: zet engines uit bij **Instellingen**, of maak het mirror-adres leeg. Zonder bijwerken werkt BetterScan volledig offline met de databases die er al zijn.

---

**English summary:** BetterScan does not transfer any information to other networked systems unless specifically requested by the user. It only downloads databases and tools (from GitHub, and optionally abuse.ch and the ClamAV database servers) when the user clicks *Update databases*. No files, hashes, scan results or telemetry are ever uploaded.
