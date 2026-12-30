# Wazuh detection rules

Custom Wazuh 4.x rules for data exfiltration, USB and Bluetooth use, Rubber Ducky-style keyboards, persistence, privilege escalation, attempts to stop or remove the agent, file changes, movies, music or torrents saved on work computers, and AI tool use. Rule IDs 119920 to 119997 and 120600 to 120625.

| File | Covers | Needs |
|---|---|---|
| `rules/119920-exfiltration.xml` | Linux: `/dev/tcp`, curl/wget uploads, scripts and renamed tools connecting out | `audit/60-wazuh-exfil.rules` |
| `rules/119940-endpoint-detections.xml` | Linux persistence and privilege escalation, SSH login after brute force, Mac startup items and commands | `audit/61-wazuh-endpoint.rules`; `mac_exec` events for the Mac part |
| `rules/119960-devices.xml` | Mac: USB, Bluetooth, Thunderbolt, screens and mirroring, files copied to drives | `mac_device` and `mac_file` events |
| `rules/119980-windows-devices.xml` | Windows: the same, plus commands run after a new keyboard | Security events 6416, 4663 and 4688; `win_net` and `win_drive` events |
| `rules/119999-agent-tamper.xml` | Windows: Wazuh agent stopped, disabled or uninstalled. IDs 119935 to 119939, 119947, 119959 and 119967; the file name makes it load after the rules it depends on | Event 4688; `win_agent` and `agent_watch` JSON events for some rules |
| `rules/120600-files-and-media.xml` | Windows startup programs, `hosts`, Run keys and Wazuh's own files; large videos, torrents and adult-named files on Windows and Mac | `agent-config/windows-file-monitoring.xml`; `mac_file` events with `via` set to `download` |
| `rules/120620-ai-use.xml` | AI apps, browser extensions, commands, local models and calls to AI services | `ai_watch` events for rule 120620; `mac_exec` events (Mac) or event 4688 (Windows) for the rest. Load with `119940` and `119980` |
| `rules/119995-exfil-response.xml` | Results of an automatic response named `exfil-stop` | `active-response/` |

## Install

1. Copy `rules/*.xml` to `/var/ossec/etc/rules/` (owner `wazuh:wazuh`, mode 660). Check first that the IDs are free.
2. On Linux hosts, copy `audit/*.rules` to `/etc/audit/rules.d/` and run `augenrules --load`. Edit program paths that differ, such as `/usr/bin/python3.14`.
3. Have the agent read `/var/log/audit/audit.log` with `log_format` `audit`.
4. Run `/var/ossec/bin/wazuh-analysisd -t`, then restart the manager.

## Automatic response

`exfil-stop` checks an exfiltration alert, kills the program if the signs are clearly malicious, and leaves unclear cases running. On Linux it also blocks the address for 1 hour with nftables.

1. Linux and macOS: copy `active-response/exfil-stop` to `active-response/bin/` in the agent's folder (owner `root:wazuh`, mode 750). It needs `jq`. Set `ADMIN_PORTS` to include your SSH port.
2. Windows: copy `exfil-stop.cmd` and `exfil-stop.ps1` to `active-response\bin\` in the agent's folder.
3. Add `active-response/ossec-snippet.xml` to the manager's configuration, then restart the manager and the agents.

**It kills processes, so try it on a test machine first.** Very fast uploads can finish before it acts. The Linux and macOS script was tested live; the Windows one was tested only with sample input. On macOS, agent 4.14.9 stopped receiving server-sent responses after a shared configuration reload until it was fully restarted.

## Notes

- Built-in rule 92600 is level 0 and hides every Python command recorded by auditd. These rules attach to it so they are logged.
- The Mac rules expect JSON events from your own collector, with the objects `mac_exec`, `mac_net`, `mac_device` and `mac_file`, plus `mac_host`. The collector is not included.
- On Windows, turn on auditing for Removable Storage, Plug and Play, and Process Creation. The agent's default configuration drops event 4663, so remove that exclusion.
- The Linux exfiltration rules were tested live.
- Mirroring on Windows needs a collector that writes to the Application log as source `WazuhDisplay`; it is not included.
- The Windows rules were tested only with sample events. The Mac USB drive and file-copy rules were tested with a real drive; the Windows ones were not.
- Drive, file-copy and Bluetooth transfer rules are labelled "DLP alert", have the group `dlp`, and always send an email. Set `maild.full_subject=1` in `local_internal_options.conf` to show the rule text in the subject.
- Copies from a drive onto a computer are not covered on Macs.
- Rules 119947, 119959 and 119967 expect a script on the manager that writes JSON lines with an `agent_watch` object (`event` of `STOPPED`, `MISSING` or `SILENT`, plus `computer` and `last_seen`); it is not included.
- Media rules look only at file type, size and name in user folders. Long meeting recordings can look like movies. Tell staff in writing that work devices are monitored, and check your local privacy law.
- The Mac media rules were tested live; the Windows file rules were tested only with sample events.
- Rule 120620 expects a script on the manager that reads the Wazuh inventory and writes JSON lines with an `ai_watch` object (`status`, `tool`, `computer`, `found`); it is not included. AI websites opened in a browser are not detected.
- The AI app rule was tested live with Macs; the Mac command rules were tested only with sample events, and the Windows ones were not tested.
- Expect to tune levels for your environment.

## Credits

Written by Velayutham Selvaraj and Claude (co-author).

Some Linux and file-change checks were adapted from packs listed in [wazuh-community-rulesets](https://github.com/mjvmsteixeira/wazuh-community-rulesets): the Wazuh blog, captainobvious-sec and Jeremy-Burgos.
