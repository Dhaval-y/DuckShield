# DuckShield

DuckShield is a Windows tool, written in Python, that detects **USB keystroke-injection attacks** such as the USB Rubber Ducky and similar "BadUSB" devices. These devices pretend to be a keyboard and type malicious commands far faster than a person could.

DuckShield watches keyboard activity, scores suspicious behaviour, records incidents, and can terminate the process an attack is using. A separate desktop dashboard lets you review what was found.

> **Scope:** DuckShield detects *injected keystrokes*. It does not scan for, detect, or remove keylogger software, and it does not block keystrokes or disable USB devices. It is a learning and demonstration project, not a replacement for antivirus or endpoint protection.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Using each feature](#using-each-feature)
- [How threats are scored](#how-threats-are-scored)
- [Where data is stored](#where-data-is-stored)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Known issues and limitations](#known-issues-and-limitations)
- [Troubleshooting](#troubleshooting)
- [Privacy and responsible use](#privacy-and-responsible-use)

## Features

| Feature | What it does |
|---|---|
| Typing-speed detection | Flags 20 or more keystrokes within one second |
| Suspicious-command detection | Checks each typed line for 22 keywords, such as `powershell`, `certutil` and `-enc` |
| Win+R detection | Flags use of the Windows Run dialog, a common first step in these attacks |
| Threat correlation | Raises the score when these signals occur within 30 seconds of each other |
| Threat levels | Classifies each event as LOW, MEDIUM, HIGH or CRITICAL |
| Alert popup | Shows an always-on-top warning with **TERMINATE** and **IGNORE** buttons |
| Automatic termination | On CRITICAL threats, terminates the target process after 10 seconds without a response |
| Incident logging | Saves every incident to SQLite, CSV and TXT |
| Dashboard | Shows statistics and incident history, with search, filter and export |

## Requirements

- Windows (process termination uses the Windows `taskkill` command)
- Python 3 (developed with Python 3.11), including Tkinter, which the standard Windows installer provides
- The [`keyboard`](https://pypi.org/project/keyboard/) package (developed with 0.13.5)

Everything else comes from the Python standard library.

## Installation

In PowerShell:

```powershell
git clone https://github.com/Dhaval-y/DuckShield.git
cd DuckShield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install keyboard==0.13.5
```

`requirement.txt` is currently empty, so install `keyboard` directly as shown.

If PowerShell refuses to run the activation script, skip activation and use `.\.venv\Scripts\python.exe` in place of `python` in every command.

## Quick start

Run all commands **from the project root**, because the database and log paths are relative to it.

1. Start the monitor:

   ```powershell
   python main.py
   ```

2. Leave it running while you use the computer. Press **Esc**, in any window, to stop it.

3. To review incidents, open a second terminal in the project root and run:

   ```powershell
   python -m UI.dashboard
   ```

Run the monitor at least once before opening the dashboard. The monitor creates the database that the dashboard reads.

### Try it safely

With the monitor running, open Notepad, type `iex test` and press Enter. This only types text and runs nothing, but it scores 50 (HIGH) and opens the alert popup. Click **IGNORE** to dismiss it.

> **Warning:** Clicking **TERMINATE** closes *every* running instance of the target process, not just the one involved. In this test that means every `powershell.exe` window, possibly including the one running DuckShield. Save your work before testing.

## Using each feature

The detectors all run automatically while `main.py` is running.

### Typing-speed detection

Counts the keys pressed in the last second (KPS). Shift, Ctrl, Alt and Caps Lock are not counted.

| Speed | Severity | Score |
|---|---|---|
| Below 20 KPS | NORMAL | 0 |
| 20 to 49 KPS | WARNING | 30 |
| 50 KPS or more | CRITICAL | 50 |

This severity describes speed only. The overall threat level is calculated separately.

### Suspicious-command detection

Typed characters are collected in memory and checked when **Enter** is pressed. Backspace is handled, and the buffer holds the last 500 characters. If a line contains several keywords, only the highest-scoring one counts.

| Category | Keywords (score) |
|---|---|
| Shells | `cmd` (25), `powershell` (20) |
| Download utilities | `certutil` (35), `bitsadmin` (35), `curl` (20), `wget` (20) |
| Payload download and execution | `downloadstring` (50), `iex` (50), `invoke-webrequest` (40), `start-bitstransfer` (40) |
| Encoded PowerShell | `-enc` (60), `encodedcommand` (60) |
| Reconnaissance | `net user` (30), `wmic` (25), `netsh` (25), `whoami` (10), `ipconfig` (10) |
| Registry and persistence | `reg add` (30) |
| Process manipulation | `taskkill` (25) |
| Built-in Windows tools often abused | `mshta` (40), `rundll32` (40) |
| System impact | `shutdown` (20) |

### Win+R detection

Pressing the Windows key followed immediately by `R` scores 30. The `R` is left out of the command buffer so it doesn't corrupt the next command.

### Alert popup and process termination

The popup appears when a **suspicious command** is entered *and* the overall level is HIGH or CRITICAL. Speed or Win+R alone is logged but never opens a popup.

| Level | Popup behaviour |
|---|---|
| HIGH | Waits for you to choose |
| CRITICAL | Counts down from 10 seconds, then terminates the target automatically unless you click **IGNORE** |

- **TERMINATE** force-closes the target process by name.
- **IGNORE** closes the popup and takes no action. The incident is still logged.
- The window's close button and Alt+F4 are disabled, so you must choose one of the two.

The target process depends on the keyword:

| Keyword | Process terminated |
|---|---|
| `powershell`, `-enc`, `encodedcommand`, `invoke-webrequest`, `downloadstring`, `iex`, `start-bitstransfer` | `powershell.exe` |
| `cmd` | `cmd.exe` |
| `mshta` | `mshta.exe` |
| `rundll32` | `rundll32.exe` |
| `certutil` | `certutil.exe` |
| `bitsadmin` | `bitsadmin.exe` |
| `taskkill` | `taskkill.exe` |
| Any other keyword | None. The popup shows "Unknown Process" or "None" |

### Console output

The monitor prints each threat with its level, score and reasons, plus the full text of any line that matched a keyword. Lines starting with `[DEBUG]` are development messages and can be ignored.

### Dashboard

| Control | How to use it |
|---|---|
| Statistics | Shows the number of incidents, the latest level and score, and a count per level. These reflect the **current search and filter**, not always the full history |
| Search | Type to match text in the Reasons column, for example `powershell` or `Win+R` |
| Filter | Choose ALL, LOW, MEDIUM, HIGH or CRITICAL. Works together with Search |
| Refresh | Reloads data. The dashboard does not update by itself, so click this to see new incidents |
| Export CSV / Export TXT | Copies the full log file to `exports/incidents_<date>_<time>.csv` or `.txt`. Search and filter are not applied |
| Clear Database | Currently does not work. See [Known issues](#known-issues-and-limitations) for a workaround |

## How threats are scored

The score is the sum of the individual detections and any correlation bonuses.

| Correlation rule (30-second window) | Bonus |
|---|---|
| Win+R and a suspicious command | +40 |
| High speed and a suspicious command | +30 |
| All three: Win+R, high speed and a suspicious command | +50, in addition to both bonuses above |
| Three or more suspicious commands, each within 30 seconds of the last | +30 |

| Total score | Level |
|---|---|
| 1 to 29 | LOW |
| 30 to 49 | MEDIUM |
| 50 to 69 | HIGH |
| 70 or more | CRITICAL |

Any score above 0 is recorded as an incident.

### Examples

| Activity | Calculation | Result |
|---|---|---|
| Type `cmd` at normal speed | 25 | LOW |
| Win+R only | 30 | MEDIUM |
| Win+R, then `cmd` at normal speed | 25 + 40 | 65, HIGH |
| Win+R, then `mshta x` at normal speed | 40 + 40 | 80, CRITICAL |
| Win+R, then a `powershell` command injected at 20 to 49 KPS | 30 + 20 + 40 + 30 + 50 | 170, CRITICAL |

### Processing flow

```text
Key press
   |
   +--> Speed detector ----+
   +--> Win+R detector ----+--> Threat score --> score > 0?
   +--> Command detector --+                         |
                                                     +--> Save to SQLite
                                                     +--> Append to CSV and TXT
                                                     +--> Command + HIGH/CRITICAL?
                                                             |
                                                             +--> Popup --> Terminate or ignore
```

## Where data is stored

| Location | Contents |
|---|---|
| `database/incidents.db` | SQLite database read by the dashboard |
| `logs/incident_log.csv` | Running CSV log |
| `logs/incident_log.txt` | Running human-readable log |
| `exports/` | Copies made with the dashboard's export buttons |

The database has one table, `incidents`:

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER | Auto-incrementing primary key |
| `timestamp` | TEXT | Local time, `YYYY-MM-DD HH:MM:SS` |
| `threat_level` | TEXT | LOW, MEDIUM, HIGH or CRITICAL |
| `threat_score` | INTEGER | Total score |
| `reasons` | TEXT | Comma-separated detection reasons |

The database and logs are independent, so clearing one does not clear the other. There is no log rotation; delete or archive the log files yourself while the monitor is stopped.

## Configuration

There is no settings file yet (`config.py` is empty). Change these values in the source and restart the monitor:

| Setting | Default | Location |
|---|---|---|
| Speed thresholds | 20 and 50 KPS | `WARNING_THRESHOLD`, `CRITICAL_THRESHOLD` in `Detectors/speed_detector.py` |
| Keywords and scores | See above | `suspicious_commands` in `Detectors/command_detector.py` |
| Command buffer size | 500 characters | `MAX_BUFFER_SIZE` in `Detectors/command_detector.py` |
| Correlation window | 30 seconds | `CORRELATION_WINDOW` in `Detectors/threat_score.py` |
| Bonuses and level cut-offs | See above | `calculate()` in `Detectors/threat_score.py` |
| Keyword-to-process mapping | See above | `blocked_processes` and `handle_threat()` in `response/process_killer.py` |
| Countdown length | 10 seconds | `self.remaining` in `response/threat_popup.py` |

## Project structure

```text
DuckShield/
├── main.py                    Starts the monitor
├── config.py                  Empty placeholder
├── requirement.txt            Empty placeholder
├── incident_export.txt        Sample export
├── Detectors/
│   ├── keystroke_monitor.py   Captures keys and coordinates everything else
│   ├── speed_detector.py      Typing-speed detection
│   ├── command_detector.py    Suspicious-keyword detection
│   ├── winr_detector.py       Win+R detection
│   ├── threat_score.py        Scoring and correlation
│   └── test_keyboard.py       Manual check that prints key names
├── response/
│   ├── process_killer.py      Decides on the response and terminates processes
│   ├── threat_popup.py        Alert window
│   └── alert_manager.py       Console alerts with a cooldown (not connected yet)
├── database/
│   └── db_manager.py          SQLite storage
├── logs/
│   └── export_manager.py      Writes the CSV and TXT logs
├── UI/
│   └── dashboard.py           Dashboard application
└── exports/                   Exported reports
```

## Known issues and limitations

### Bugs

- **Clear Database fails.** After you confirm, the console shows a `NameError` and nothing is deleted. To clear the database, run this from the project root:

  ```powershell
  python -c "from database.db_manager import DBManager; DBManager().clear_database()"
  ```

- **Repeated incidents.** During fast typing, each key press above the threshold is saved as its own incident. After three suspicious commands, *every* key press is saved as a MEDIUM incident until 30 seconds after the last command. Logs can grow quickly.
- **Terminating an unknown process does nothing.** For a HIGH threat with no mapped process, **TERMINATE** tries to close a process named "None".
- **Termination is not verified.** The console prints `[ACTION] Terminated` even if `taskkill` failed.
- **The monitoring status is not live.** The dashboard always shows "ACTIVE", even when the monitor is stopped.

### Limitations

- Detection is reactive. Keystrokes still reach Windows, and a command has already been submitted by the time it is analysed.
- Only typed text is checked. Commands that are pasted, run from scripts, or completed with Tab can be missed.
- Keywords match anywhere in a line, so ordinary text such as "cmdlet" triggers `cmd`.
- Holding a key down can look like fast typing because Windows repeats the key.
- A slow injection that avoids the listed keywords can go undetected.
- Termination affects all processes with the target name.
- Keys are processed one at a time, so analysis pauses while a popup is open.
- Pressing Esc anywhere stops the monitor, including Esc sent by an injection device.

## Troubleshooting

| Problem | Solution |
|---|---|
| `ModuleNotFoundError: No module named 'keyboard'` | Run `pip install keyboard==0.13.5` in the environment you are using |
| `no such table: incidents` | Start `python main.py` once, then open the dashboard |
| `unable to open database file` | Run the command from the project root |
| Dashboard shows no new incidents | Click **Refresh**, set Filter to ALL and clear Search |
| Export error about a missing log file | Run the monitor first. The TXT log is only created after the first incident |
| Keys are missed in an administrator window, or a process will not close | Run the terminal as administrator, then start the monitor |
| Unsure whether keys are being captured | Run `python Detectors/test_keyboard.py`, which prints each key name. Press Esc to stop |

## Privacy and responsible use

DuckShield installs a global keyboard hook, so it sees everything typed while it runs, including passwords.

- Typed text is held in memory (up to 500 characters) and cleared when Enter is pressed.
- The database and log files store the matched keyword, not the full text you typed.
- The full line **is printed to the console** when it contains a keyword.
- The code sends nothing over the network.

Run it only on computers you own or have permission to monitor. Because it uses a keyboard hook, security software may flag it.
