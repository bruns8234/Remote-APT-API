# Changelog

## 1.1.0 - 2026-12-18

- Optionales `REMOUNT_PATHS`: APT-Aktionen hängen die genannten Mounts vorher beschreibbar und danach wieder nur lesbar ein. Abfragen tun das nicht.
- `update_available` enthält `version`. Bei konfigurierten Mounts zusätzlich `filesystem` mit `ro`, `rw` oder `mixed`.
- Schlägt das Beschreibbar-Machen fehl, startet apt nicht (`remount_rw_failed`). Schlägt nur das Zurückschalten fehl, endet die Aktion mit `success: false` und `remount_ro_failed`, auch wenn apt selbst erfolgreich war.

## 1.0.0 - 2026-12-18

- Erste öffentliche Fassung: Abfrage verfügbarer APT-Updates und asynchrone Aktionen `run_update`, `run_upgrade` und `run_autoremove` mit Bearer-Token.
