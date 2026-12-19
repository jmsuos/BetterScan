# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Wat wordt ondertekend

Alleen bestanden die in deze repository uit de broncode worden gebouwd, op GitHub-runners via [`.github/workflows/release.yml`](.github/workflows/release.yml):

- `BetterScan.exe` en `bscan.exe`
- de installer `BetterScan-Setup-<versie>.exe`

Programma's die BetterScan bij het bijwerken downloadt (YARA van VirusTotal, ClamAV van Cisco Talos) worden niet door ons ondertekend; die komen rechtstreeks van hun eigen makers.

## Rollen

| Rol | Wie |
|---|---|
| Committers en reviewers | [leden van de repository](https://github.com/jmsuos/betterscan/graphs/contributors) — momenteel [@jmsuos](https://github.com/jmsuos) |
| Approvers (keuren elke ondertekening handmatig goed) | eigenaar: [@jmsuos](https://github.com/jmsuos) |

Wijzigingen van anderen dan de committers worden altijd eerst gereviewd. Alle teamleden gebruiken tweestapsverificatie op GitHub en SignPath.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Zie [PRIVACY.md](PRIVACY.md) voor welke diensten BetterScan bij het bijwerken gebruikt.
