# Remote-APT-API

Autor: [bruns8234](https://github.com/bruns8234) · Co-Autor: Grok 4.7 · Lizenz: [GPL-3.0-only](LICENSE)

Kleiner Dienst für Raspberry Pi OS. Home Assistant fragt damit verfügbare APT-Updates ab und stößt `apt-get update`, `upgrade` und `autoremove` an. Jeder Aufruf braucht ein Bearer-Token. Der Dienst läuft als root, weil dpkg das verlangt, und führt nur diese festen apt-Befehle aus.

`apt-check` bleibt das Kommandozeilen-Skript und nutzt dieselbe Auswertung wie die API.

## Installation

```bash
sudo apt-get install python3-apt
sudo install -d -m 0755 /opt/linux-remote-updater /etc/linux-remote-updater
sudo install -m 0644 apt_status.py apt_api.py VERSION /opt/linux-remote-updater/
sudo install -m 0755 apt-check /opt/linux-remote-updater/apt-check
sudo ln -sfn /opt/linux-remote-updater/apt-check /usr/local/bin/apt-check
sudo install -m 0644 config.env.example /etc/linux-remote-updater/config.env
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/linux-remote-updater/token'
sudo install -m 0644 linux-remote-updater.service /etc/systemd/system/linux-remote-updater.service
sudo systemctl daemon-reload
sudo systemctl enable --now linux-remote-updater.service
```

Das Token steht nur in `/etc/linux-remote-updater/token` (Modus `0600`, eine Zeile, ohne Anführungszeichen). `config.env` enthält den Pfad, nicht das Token. Nach einem Token-Wechsel den Dienst neu starten.

`LISTEN` und `PORT` stehen in `/etc/linux-remote-updater/config.env`. Voreinstellung ist `0.0.0.0:9477`.

## API

Header bei jedem Aufruf: `Authorization: Bearer <token>`. Ohne gültiges Token antwortet der Dienst mit HTTP 401.

`POST` mit `{success: true}` heißt nur: die Aktion wurde gestartet. Ob apt durchgelaufen ist, steht danach in `operation` von `GET /v1/update_available`.

| Methode | Pfad | Bedeutung |
| --- | --- | --- |
| GET | `/v1/update_available` | Anzahl Updates, Autoremove, `kept_back`, Reboot-Flag, Cache-Alter, Programmversion, letzte Aktion |
| GET | `/v1/list_updates` | Paketliste (`name`, `current`, `candidate`, `is_sec`, `reason`) |
| POST | `/v1/run_update` | `apt-get update` |
| POST | `/v1/run_upgrade` | `apt-get upgrade` oder, mit `{"full_upgrade": true}`, `full-upgrade` |
| POST | `/v1/run_autoremove` | `apt-get autoremove` ohne `--purge` |

`full_upgrade` fehlt heißt `false`. Ein anderer Typ als Bool oder ein unbekanntes Feld wird mit HTTP 400 abgelehnt. Läuft schon apt (auch `unattended-upgrades`), antwortet POST mit HTTP 409.

Vor und nach `run_update`, `run_upgrade` und `run_autoremove` kann `config.env` je zwei Befehle nennen. Abfragen führen diese Befehle nicht aus. Leere Slots werden übersprungen. Die Reihenfolge ist fest: `PRE_ACTION_1`, `PRE_ACTION_2`, apt, `POST_ACTION_1`, `POST_ACTION_2`.

```
PRE_ACTION_1=/usr/local/sbin/before-apt
POST_ACTION_1="/usr/local/bin/apt-check --save /etc/apt/updateinfo.txt"
POST_ACTION_2=/usr/local/sbin/after-apt
```

Jeder Befehl beginnt mit einem absoluten Programmpfad. Der Dienst startet das Programm direkt, ohne Shell. `|`, `;`, `&&` und Umleitungen sind deshalb keine Shell-Syntax. Ein Befehl mit Leerzeichen steht in Anführungszeichen. Jeder Hook hat 120 Sekunden Zeit. Die Ausgabe steht in `operation.log`.

Schlägt ein Pre-Schritt fehl, startet apt nicht (`pre_action_failed`). Die Post-Schritte laufen trotzdem, auch wenn apt fehlgeschlagen ist. Schlägt ein Post-Schritt fehl, ist `operation.success` `false` (`post_action_failed`), auch wenn apt selbst durchgelaufen ist. `POST_ACTION_2` läuft auch dann, wenn `POST_ACTION_1` fehlschlägt.

Soll `update_available` den Mount-Zustand melden, nennt `FILESYSTEM_PATHS` die Mountpoints, getrennt durch Doppelpunkte. Der Dienst hängt sie dafür nicht um. Das Feld `filesystem` ist dann `ro`, `rw`, `mixed` oder `unknown`.

`REMOUNT_PATHS` aus Version 1.1.0 gibt es nicht mehr. Ist die Zeile noch gesetzt, startet der Dienst nicht.

Security-Updates sind Pakete, deren Archive oder Origin `security` enthält, auf Raspberry Pi OS also das Debian-Pocket `bookworm-security`. Pakete nur aus `archive.raspberrypi.com` zählen als reguläre Updates. `kept_back` sind Pakete, die ein normales Upgrade nicht mitnimmt.

Beispiel:

```bash
curl -sS -H "Authorization: Bearer $(sudo cat /etc/linux-remote-updater/token)" \
  http://127.0.0.1:9477/v1/update_available
```

## Home Assistant

Pro Pi ein REST-Sensor und drei `rest_command`-Einträge. In `secrets.yaml`:

```yaml
pi_wohnzimmer_apt_token: "Bearer generated-token"
```

```yaml
rest:
  - resource: http://192.168.1.10:9477/v1/update_available
    scan_interval: 30
    headers:
      Authorization: !secret pi_wohnzimmer_apt_token
    sensor:
      - name: Pi Wohnzimmer Updates
        unique_id: pi_wohnzimmer_updates
        value_template: "{{ value_json.updates }}"
        json_attributes:
          - regular
          - security
          - autoremove
          - autoremove_count
          - kept_back
          - reboot_required
          - cache_age_seconds
          - hostname
          - os_version
          - version
          - busy
          - operation

rest_command:
  pi_wohnzimmer_run_update:
    url: http://192.168.1.10:9477/v1/run_update
    method: POST
    content_type: application/json
    payload: "{}"
    timeout: 15
    headers:
      Authorization: !secret pi_wohnzimmer_apt_token
  pi_wohnzimmer_run_upgrade:
    url: http://192.168.1.10:9477/v1/run_upgrade
    method: POST
    content_type: application/json
    payload: '{"full_upgrade": false}'
    timeout: 15
    headers:
      Authorization: !secret pi_wohnzimmer_apt_token
  pi_wohnzimmer_run_autoremove:
    url: http://192.168.1.10:9477/v1/run_autoremove
    method: POST
    content_type: application/json
    payload: "{}"
    timeout: 15
    headers:
      Authorization: !secret pi_wohnzimmer_apt_token
```

`scan_interval` lädt den Sensor nach. `wait_template` sieht nur diese Sensorwerte, nicht die API direkt. Der Vergleich von `started_at` verhindert, dass das Ergebnis der vorigen Aktion als fertig gilt. Das Skript lässt sich von einem Button oder einer Automation aufrufen.

```yaml
script:
  pi_wohnzimmer_upgrade:
    alias: Pi Wohnzimmer aktualisieren
    sequence:
      - variables:
          before: "{{ state_attr('sensor.pi_wohnzimmer_updates', 'operation')['started_at'] }}"
      - action: rest_command.pi_wohnzimmer_run_upgrade
        response_variable: apt_start
      - condition: template
        value_template: "{{ apt_start['status'] == 202 }}"
      - wait_template: >-
          {{ state_attr('sensor.pi_wohnzimmer_updates', 'operation')['started_at'] != before
             and state_attr('sensor.pi_wohnzimmer_updates', 'operation')['state']
                in ['succeeded', 'failed'] }}
        timeout: "02:00:00"
      - condition: template
        value_template: "{{ state_attr('sensor.pi_wohnzimmer_updates', 'operation')['success'] }}"
```

Schlägt die letzte Condition fehl, stehen Grund und apt-Ausgabe in `operation.error` und `operation.log`. Für ein Full-Upgrade den Payload auf `{"full_upgrade": true}` setzen. Die Paketliste von `/v1/list_updates` nicht im schnellen Takt pollen, sondern nur bei Bedarf als zweiten REST-Sensor mit großem `scan_interval` anlegen.

Beim Stoppen wartet systemd, bis ein laufendes apt beendet ist, damit dpkg nicht mitten in der Installation abgebrochen wird.

## Sicherheit

Das Token ist ein Root-Ersatz für apt auf diesem Pi. Den Port nicht ins Internet weiterleiten. Im vertrauenswürdigen LAN reicht HTTP. Geht der Weg über ein unsicheres Netz, den Pi per Tailscale oder einen Reverse-Proxy mit TLS erreichen. Die API nimmt keine Paketnamen entgegen.

Adressen, Secret-Namen und `generated-token` in den Beispielen sind Platzhalter. Die Token-Datei entsteht erst auf dem Pi und gehört nicht in dieses Repository. `config.env` enthält nur den Pfad zur Token-Datei.

## Lizenz

Copyright (C) 2026 bruns8234  
Copyright (C) 2026 Grok 4.7

Dieses Programm ist freie Software unter der GNU General Public License, Version 3, ohne die Option einer späteren Version (`GPL-3.0-only`). Der vollständige Text steht in [LICENSE](LICENSE).
