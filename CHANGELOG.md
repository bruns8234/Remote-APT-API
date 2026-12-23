# Changelog

## 1.2.0 - 2026-12-23

- `PRE_ACTION_1`, `PRE_ACTION_2`, `POST_ACTION_1` und `POST_ACTION_2` laufen um `run_update`, `run_upgrade` und `run_autoremove`. Abfragen führen sie nicht aus.
- Schlägt ein Pre-Schritt fehl, startet apt nicht (`pre_action_failed`). Die Post-Schritte laufen trotzdem. Schlägt ein Post-Schritt fehl, endet die Aktion mit `success: false` und `post_action_failed`.
- `FILESYSTEM_PATHS` meldet in `update_available` weiter `filesystem`, ohne Mounts umzuhängen.
- `REMOUNT_PATHS` entfällt. Ist die alte Zeile noch gesetzt, startet der Dienst nicht.

## 1.1.0 - 2026-12-18

- Optionales `REMOUNT_PATHS`: APT-Aktionen hängen die genannten Mounts vorher beschreibbar und danach wieder nur lesbar ein. Abfragen tun das nicht.
- `update_available` enthält `version`. Bei konfigurierten Mounts zusätzlich `filesystem` mit `ro`, `rw` oder `mixed`.
- Schlägt das Beschreibbar-Machen fehl, startet apt nicht (`remount_rw_failed`). Schlägt nur das Zurückschalten fehl, endet die Aktion mit `success: false` und `remount_ro_failed`, auch wenn apt selbst erfolgreich war.

## 1.0.0 - 2026-12-18

- Erste öffentliche Fassung: Abfrage verfügbarer APT-Updates und asynchrone Aktionen `run_update`, `run_upgrade` und `run_autoremove` mit Bearer-Token.
