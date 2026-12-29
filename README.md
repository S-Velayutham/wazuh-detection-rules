# Wazuh detection rules

Custom Wazuh 4.x rules for data exfiltration, USB and Bluetooth use, Rubber Ducky-style keyboards, persistence and privilege escalation. Rule IDs 119920 to 119997.

| File | Covers | Needs |
|---|---|---|
| `rules/119920-exfiltration.xml` | Linux: `/dev/tcp`, curl/wget uploads, scripts and renamed tools connecting out | `audit/60-wazuh-exfil.rules` |
| `rules/119940-endpoint-detections.xml` | Linux persistence and privilege escalation, SSH login after brute force, Mac startup items and commands | `audit/61-wazuh-endpoint.rules`; `mac_exec` events for the Mac part |
| `rules/119960-devices.xml` | Mac: USB, Bluetooth, Thunderbolt, screens and mirroring, files copied to drives | `mac_device` and `mac_file` events |
| `rules/119980-windows-devices.xml` | Windows: the same, plus commands run after a new keyboard | Security events 6416, 4663 and 4688; `win_net` and `win_drive` events |
| `rules/119995-exfil-response.xml` | Results of an automatic response named `exfil-stop` | Your own response script, not included |

## Install

1. Copy `rules/*.xml` to `/var/ossec/etc/rules/` (owner `wazuh:wazuh`, mode 660). Check first that the IDs are free.
2. On Linux hosts, copy `audit/*.rules` to `/etc/audit/rules.d/` and run `augenrules --load`. Edit program paths that differ, such as `/usr/bin/python3.14`.
3. Have the agent read `/var/log/audit/audit.log` with `log_format` `audit`.
4. Run `/var/ossec/bin/wazuh-analysisd -t`, then restart the manager.

## Notes

- Built-in rule 92600 is level 0 and hides every Python command recorded by auditd. These rules attach to it so they are logged.
- The Mac rules expect JSON events from your own collector, with the objects `mac_exec`, `mac_net`, `mac_device` and `mac_file`, plus `mac_host`. The collector is not included.
- On Windows, turn on auditing for Removable Storage, Plug and Play, and Process Creation. The agent's default configuration drops event 4663, so remove that exclusion.
- The Linux exfiltration rules were tested live.
- Mirroring on Windows needs a collector that writes to the Application log as source `WazuhDisplay`; it is not included.
- The Windows rules were tested only with sample events. The USB rules have not been tested with real devices.
- Expect to tune levels for your environment.

## Credits

Written by Velayutham Selvaraj and Claude (co-author).

Some Linux and file-change checks were adapted from packs listed in [wazuh-community-rulesets](https://github.com/mjvmsteixeira/wazuh-community-rulesets): the Wazuh blog, captainobvious-sec and Jeremy-Burgos.
