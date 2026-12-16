# DFIR Timeline Builder

Turn the output of your forensic parsers into **one sorted, tagged, searchable timeline**, then review it in an
interactive viewer.

| | |
|---|---|
| **Input** | CSV / timeline output from parsers such as [WAP](https://github.com/SanketBaraiya/WAP), Eric Zimmerman's tools, RECmd |
| **Output** | `timeline.csv`, `timeline_tagged.csv` and a web viewer |
| **Needs** | Python 3.8+ (standard library only, nothing to install). Tested on Python 3.12 |
| **Runs on** | Windows and Linux (macOS should work but is untested) |

## Contents

1. [What it does (and does not do)](#1-what-it-does-and-does-not-do)
2. [Quick start in 3 steps](#2-quick-start-in-3-steps)
3. [Using WAP output](#3-using-wap-output)
4. [Supported input](#4-supported-input)
5. [Command cheat sheet](#5-command-cheat-sheet)
6. [The viewer](#6-the-viewer)
7. [Tags](#7-tags)
8. [Writing tagging rules](#8-writing-tagging-rules) - full field reference and cookbook
9. [IOC matching (optional)](#9-ioc-matching-optional)
10. [All command-line options](#10-all-command-line-options)
11. [Output files](#11-output-files)
12. [Adding another parser](#12-adding-another-parser)
13. [Security and privacy](#13-security-and-privacy)
14. [Limitations - read before relying on results](#14-limitations---read-before-relying-on-results)
15. [Troubleshooting](#15-troubleshooting)
16. [Repository layout, credits, license](#16-repository-layout-credits-license)
- [Appendix A - Built-in tag reference](#appendix-a---built-in-tag-reference)
- [Appendix B - What Object and Details contain](#appendix-b---what-object-and-details-contain-per-source)

---

## 1. What it does (and does not do)

| It does | It does **not** |
|---|---|
| Read the **CSV / timeline output** of parsers | Parse raw evidence (`$MFT`, `.evtx`, registry hives, `.pf` ...) |
| Convert every timestamp to **UTC** and merge everything into one timeline | Fix wrong timestamps in the parser output |
| Add **tags** such as `RDP-Outbound`, `LogCleared`, `SoftwareInstalled` | Prove anything: tags are hints, you confirm the evidence |
| Let you search, filter and zoom through **millions of rows** | Scan the actual files (IOC matching sees only the parsed text) |

**How the pieces fit together**

```
 raw artifacts ──► parser (WAP, MFTECmd, EvtxECmd, RECmd ...) ──► CSV files
                                                                     │
                                                       dfir_timeline.py  (this tool)
                                                                     │
                    timeline.csv  ·  timeline_tagged.csv  ·  interactive viewer
```

---

## 2. Quick start in 3 steps

> **Download the whole repository.** `dfir_timeline.py` reads its tagging rules from the `rules/` folder next to it.

### Step 1 - Parse your artifacts

**Recommended: use WAP (Windows Artifact Parser)** - <https://github.com/SanketBaraiya/WAP>

WAP parses many Windows artifacts automatically. Download `WAP.exe` from its
[Releases page](https://github.com/SanketBaraiya/WAP/releases) and run it from an **administrator** Command Prompt:

```powershell
WAP.exe --zip "C:\case01\collection.zip"                          # a ZIP file
WAP.exe --zip "C:\case01\collection.zip" --password "<password>"  # password-protected ZIP
WAP.exe --directory "C:\case01\collection"                        # a folder
```

**Where WAP writes its results** (from WAP's README):

| Input | Results folder |
|---|---|
| ZIP file | `WAP_Extraction_<ZIP name>\Results` (the extracted files are in `WAP_Extraction_<ZIP name>\Extracted_Data`) |
| Directory | `Results_<directory name>` (in a sample run the artifact folders were inside a `Results` sub-folder, so point this tool at the folder that contains `Amcache`, `Browser_Data`, ...; it searches sub-folders anyway) |

**Good to know about WAP** (from its README): it needs the .NET Framework (for Eric Zimmerman's tools); some of the binaries it
uses are unsigned and may be removed by antivirus, so run it where they are not; its author has tested it with collections made
by CyLR, Magnet Response and artifactcollector. Questions about WAP itself belong in its repository.

You can also use any other parser that writes CSV (see [Supported input](#4-supported-input)).

### Step 2 - Build the timeline

Point this tool at the parser's output folder (sub-folders are searched automatically):

```powershell
python dfir_timeline.py "C:\case01\WAP_Extraction_collection\Results" -o C:\case01\timeline --ignore APT-Hunter PECmd_Output_Timeline _PackageIDs
```

At the end it prints a summary and a **Skipped** list. Read both: skipped files were **not** added to the timeline.

### Step 3 - Review it

```powershell
python dfir_timeline.py --serve C:\case01\timeline
```

Your browser opens the viewer. The first run builds an index (`timeline_index.db`); later runs reuse it.

**What you get**

| File | Use |
|---|---|
| `timeline.csv` | Every event, sorted by time |
| `timeline_tagged.csv` | Only events with a triage tag - **start here** |
| `timeline_view.html` | Small offline viewer (for large timelines it holds tagged rows only) |
| `timeline_tagmeta.json` | Which tags are red / context in this timeline (read by `--serve`) |

---

## 3. Using WAP output

[WAP](https://github.com/SanketBaraiya/WAP) is a separate project by Sanket Baraiya. This tool does not include or
modify it; it only reads the files WAP produces. According to WAP's README it handles Amcache, browser data
(Chrome, Firefox, Edge), Jumplist, MFT, UsnJournal and LogFile, Prefetch, Recent Files, Recycle Bin, Shellbags,
registry hives and Windows event logs.

How a WAP `Results` folder maps to the timeline (folder names as seen in a sample run - yours may differ):

| WAP `Results` folder | Becomes in the timeline | Notes |
|---|---|---|
| `Amcache\` | `Amcache`, `AmcacheProg` | Extra tables (DeviceContainers, DevicePnps, DriveBinaries, DriverPackages, ShortCuts) are **not** mapped yet |
| `Browser_Data\` | `Browser`, `BrowserDownload` | Empty files are reported; history has the **last visit per URL** only |
| `Prefetch_Files\` | `Prefetch` | Ignore `*_Timeline.csv` (duplicates the main file) |
| `Registry_Hives\` | `RegPlugin` | RegRipper `.txt` reports are **not** parsed |
| `WindowsTimeline\` | `WindowsTimeline` | Ignore `*_PackageIDs.csv` (lookup table, no times) |
| `Windows_Event_Logs\` | `EVTX` | Ignore the `APT-Hunter` CSVs (`--ignore APT-Hunter`) |

> **Not verified:** WAP's output for MFT, UsnJournal / `$LogFile`, Jumplist, Recent Files, Recycle Bin, Shellbags and
> Firefox. If those CSVs use the standard EZ-tools column names they are picked up automatically; otherwise they show
> in the **Skipped** list. `$LogFile` and Firefox files are not mapped. To add one, see
> [Adding another parser](#12-adding-another-parser).

---

## 4. Supported input

Files are recognised by their **column headers**, so renamed files still work.

| Source label | Produced by | Notes |
|---|---|---|
| `MFT` | MFTECmd (`$MFT`) | `$STANDARD_INFORMATION` and `$FILE_NAME` times in plain English; `SI<FN` flagged `Timestomp?` |
| `USN` | MFTECmd (`$J`) | One event per change; update reasons shown |
| `EVTX` | EvtxECmd | Event meaning from the map description. The **remote machine** (source IP / workstation) is shown as `Remote=` in Details, and the channel is kept at the end of Details |
| `Prefetch` | PECmd (main output) | Last run + previous runs |
| `Amcache`, `AmcacheProg` | AmcacheParser | Key last-write is not a guaranteed execution time |
| `ShimCache` | AppCompatCacheParser | The time is the **file's last-modified time, not execution** |
| `JumpList`, `LNK` | JLECmd, LECmd | Entry and target created / modified / accessed |
| `Shellbags` | SBECmd | Folder times, first / last interacted |
| `SRUM` | SrumECmd | Record time, bytes sent / received |
| `RecycleBin` | RBCmd | Deletion time |
| `Browser` | BrowsingHistoryView; Chrome / Edge `urls` exports | Chrome / Edge timestamps converted to UTC |
| `BrowserDownload` | Chrome / Edge `downloads` exports | Start, end, last access; state, referrer, danger flag |
| `WindowsTimeline` | WxTCmd (`*_Activity.csv`) | Clipboard text is included - treat as sensitive |
| `Registry` | RECmd batch output (Kroll / DFIR) | Key last-write times; overlapping batches de-duplicated; UserAssist names ROT13-decoded |
| `RegPlugin` | RECmd plugin files named `results_*.csv` | Time columns are **detected by name and value** - check the `[+] RegPlugin` lines |
| `RegRipper` | RegRipper TLN output (`.tln`) | `time\|source\|host\|user\|description` |

<details>
<summary>Example commands for producing this input with the individual tools (check each tool's <code>-h</code>)</summary>

```powershell
MFTECmd.exe -f C:\case\$MFT --csv out
MFTECmd.exe -f C:\case\$J --csv out
EvtxECmd.exe -d C:\case\Logs --csv out
PECmd.exe -d C:\case\Prefetch --csv out
AmcacheParser.exe -f Amcache.hve -i --csv out
AppCompatCacheParser.exe -f SYSTEM --csv out
JLECmd.exe -d AutomaticDestinations --csv out
LECmd.exe -d Recent --csv out
SBECmd.exe -d <hive folder> --csv out
SrumECmd.exe -f SRUDB.dat -r SOFTWARE --csv out
RBCmd.exe -d '$Recycle.Bin' --csv out
RECmd.exe --bn BatchExamples\Kroll_Batch.reb -d <hive folder> --csv out --nl
WxTCmd.exe -f ActivitiesCache.db --csv out
```

Keep registry `.LOG1` / `.LOG2` files next to dirty hives so RECmd can replay them.
</details>

---

## 5. Command cheat sheet

| I want to... | Command |
|---|---|
| Build a timeline | `python dfir_timeline.py <folder> -o timeline` |
| Build from several folders | `python dfir_timeline.py <folder1> <folder2> -o timeline` |
| Open the full viewer | `python dfir_timeline.py --serve timeline` |
| Only a time window | `... --start "2026-01-13 06:00" --end "2026-01-13 09:00"` |
| Skip noisy files | `... --ignore APT-Hunter _PackageIDs` |
| Skip a whole source | `... --exclude MFT USN` |
| Keep only rows with a word | `... --keyword evil.exe 192.168.3.97` |
| Browser times are local, not UTC | `... --local-offset 5.5` (your UTC offset in hours) |
| Flag known-bad hashes, IPs, domains | `... --ioc iocs.txt` |
| Viewer on this PC only | `--serve timeline --host 127.0.0.1` |

---

## 6. The viewer

Start it with `python dfir_timeline.py --serve <prefix>`. It reads **all** rows from the CSV files.

| Feature | How to use it |
|---|---|
| **Search** | Type words (all must match). `-word` excludes. `"exact phrase"`. `*` = any text, `?` = one character. Plain words already match anywhere. Press `/` to jump to the box |
| **Column filters** | The box under each column title uses the same search rules for that column only |
| **Excel-style filters** | Click `▾` on a column: tick values (with counts), choose *Include only checked* or *Exclude checked*, then **Apply** |
| **Source / Tags** | Click chips to filter. Tag chips show only tags from the selected sources |
| **Tagged only** | Hides rows without a triage tag |
| **Time range** | Calendar plus `hh : mm : ss` boxes (UTC). A date alone means the whole day. Click a timeline bar to zoom in |
| **Resize columns** | Drag the edge of a column title. Widths are remembered. **Reset widths** restores them |
| **Collapse panels** | Click `▾ Source`, `▾ Tags` or `▾ Timeline` |
| **Wrap text** | Shows long values in full |
| **Find a remote machine** | Type its IP in the search box, or put `*Remote=10.0.0.5*` in the Details column filter |
| **Row details** | Click a row for the complete record and its source file / row |
| **Export** | **Export filtered CSV** downloads exactly what you see |

---

## 7. Tags

Tags are **hints to help you triage - not findings**. Always confirm in the underlying artifact.

| Category | Example tags |
|---|---|
| Remote desktop | `RDP-Inbound`, `RDP-Outbound`, `Logon-RDP`, `RDP-SessionLogon`, `RDP-Enabled` |
| Log / audit tampering | `LogCleared`, `LogClearCmd`, `EventLogStopped`, `AuditPolicyChanged` |
| Installs and services | `SoftwareInstalled`, `ServiceInstall`, `SuspService`, `DriverInstalled` |
| Persistence | `Persistence`, `PersistenceCmd`, `SchedTaskCreated`, `WMI-Persistence`, `StartupFolder` |
| Credentials | `CredentialTool`, `CredentialDump`, `LsassAccess`, `WDigest-Enabled` |
| Attack tools | `OffensiveTool`, `C2Indicator`, `TunnelingTool`, `ExfilTool`, `RemoteAccessTool` |
| Defender | `DefenderDisabled`, `DefenderExclusion`, `DefenderTamper`, `DefenderDetection` |
| Accounts | `AccountCreated`, `AddedToLocalGroup`, `PrivGroupChange`, `FailedLogon` |
| USB and data movement | `USB-Device`, `USB-Connected`, `HighUpload`, `ArchiveCreate` |
| Browser | `ExecDownload`, `DangerousDownload`, `FileShareSite`, `RemoteAccessSite` |
| Files | `Timestomp?`, `Deleted`, `ExecInSuspPath` |
| Matches (optional) | `IOC-MATCH [value]` |

- Event-log tags depend on the **channel and provider**, not just the event ID (EID 1102 means "log cleared" only in the
  Security channel from the Eventlog provider).
- **Context tags** (`ProcessCreate`, `Logon-Network`, `BAM`, `UserAssist` ...) stay in the Tags column but do **not**
  count as "tagged", so `timeline_tagged.csv` and **Tagged only** stay readable.

Every tag is produced by a **rule** - a few lines of plain text in the `rules/` folder. You can change the built-in
rules or add your own without writing any Python: see [Writing tagging rules](#8-writing-tagging-rules). The complete
list of built-in tags is in [Appendix A](#appendix-a---built-in-tag-reference).

---

## 8. Writing tagging rules

This is the **complete reference** for rule files. If you only want a quick start, read 8.1 and the cookbook (8.7).

### 8.1 A rule in 30 seconds

This rule tags every Windows event-log process-creation row whose command line contains `evil-tool.exe`:

```ini
[my-evil-tool]
description = Our internal tool seen in a process command line
sources = EVTX
events = Security:4688
any_regex = evil-tool\.exe
tag = MyOrg-EvilTool
severity = high
```

1. Save it in a text file ending in `.rules`, for example `my_rules.rules`.
2. Check it: `python dfir_timeline.py --check-rules --rules my_rules.rules`
3. Use it: `python dfir_timeline.py <parsed folders> -o timeline --rules my_rules.rules`
4. In the viewer click the `MyOrg-EvilTool` tag chip, or search for it.

To load a rule file automatically on every run, put it in the `rules/` folder next to `dfir_timeline.py`.

### 8.2 Rule file basics

| Topic | Details |
|---|---|
| **File name** | Files in a folder are loaded only if the name ends in `.rules`. A file you name directly with `--rules file` may have any name |
| **Encoding** | UTF-8 (a BOM is fine) |
| **Format** | INI text: `[section]` lines and `name = value` lines |
| **One rule** | One `[section]`. The section name is the rule's ID |
| **Rule ID** | Any text without `]`. Must be **unique inside its file**. Must not start with `eventset:` (reserved, see 8.6) |
| **Comments** | A line whose first character (after spaces) is `#` or `;` |
| **Names are not case-sensitive** | `Severity`, `severity` and `SEVERITY` are the same field |
| **Spaces** | Spaces around `=` and at the start / end of a value are ignored |
| **Several values** | Put each on its own indented line below `name =` (required for patterns; optional for lists such as `sources`) |
| **Blank lines** | Allowed anywhere; they end nothing |
| **Load order** | Built-in `rules/` files in alphabetical order, then each `--rules` path in the order given. Every rule that matches adds its tags |

**Two gotchas with patterns.** A pattern line must not **start** with `#` or `;` (it would be read as a comment): write
`[#]` or `[;]` instead. And a field's value lines must be **indented** - a line that starts in the first column is read as a
new `[section]` or `name = value`.

### 8.3 Field reference

Every field a rule can have. A rule must have `tag`; everything else is optional.

| Field | Accepted values | Default | What it does |
|---|---|---|---|
| `[rule-id]` | Text without `]`; unique in the file; not starting with `eventset:` | - | Names the rule |
| `tag` | One or more tag names, separated by commas or new lines. Use letters, digits, `-`, `_` or `?`; **no commas inside a tag** | **required** (or use `tags`) | The tag(s) added to every row the rule matches |
| `tags` | Same as `tag` | - | Alternative spelling; if both are present all tags are used |
| `severity` | `high`, `normal` or `context` (not case-sensitive) | `normal` | `high`: red tag, included in `timeline_tagged.csv` and **Tagged only**. `normal`: amber, included. `context`: amber, **not** counted as "tagged". If two rules give the same tag different severities, the higher one wins (`high` > `normal` > `context`) |
| `description` | Any text | none | A note for humans. Not used by the tool |
| `sources` | One or more source names from the table in 8.5, separated by commas or new lines. Not case-sensitive. Labels you gave to `--generic` also work | **all sources** | Limits the rule to rows from these sources. Naming sources makes the rule much faster |
| `events` | One or more of: `Channel:EventID` (for example `Security:4624`) or `@setname` (see 8.6), separated by commas or new lines. Channel is not case-sensitive; the event ID is matched exactly as text | none | Limits the rule to those event-log events. **Only applies to the `EVTX` source.** A rule with `events` runs only on EVTX rows whose Channel and EventId match |
| `provider_contains` | Any text (not case-sensitive) | none | The event-log **Provider** must contain this text. If a row has no Provider value the check passes |
| `any_regex` | One or more regular expressions, one per line | none | The rule matches if **at least one** pattern is found in `Object` + `Details` (the two columns joined by a space) |
| `object_regex` | One or more regular expressions, one per line | none | **Every** pattern must be found in the `Object` column |
| `details_regex` | One or more regular expressions, one per line | none | **Every** pattern must be found in the `Details` column |
| `file_regex` | One or more regular expressions, one per line | none | **Every** pattern must be found in the **name of the input CSV file** (file name only, not the folder). Useful for plugin output such as `results_usbstor.csv` |
| `column.<name>` | A regular expression. `<name>` = a column of the **input CSV**, lower case, spaces and symbols removed (`SI<FN` becomes `sifn`) | none | The value of that column must match the pattern. If the column does not exist the value is empty, so only a pattern that matches an empty value (such as `^$`) can pass. You may write several `column.<name>` lines |
| `column_gt.<name>` | A number (`100`, `1.5`, `104857600`) | none | The value of that column must be a number **strictly greater** than this. An empty value counts as 0; a non-numeric value fails |
| `disabled` | `true`, `1` or `yes` (not case-sensitive) switches the rule off; anything else, or leaving it out, keeps it on | on | Turns a rule off without deleting it |

**Event-set sections** use a different, smaller form - see 8.6.

**Unknown field names are reported** (a warning, the rest of the rule still works), so typos such as `sourcs =` are caught
by `--check-rules`.

### 8.4 How a rule is evaluated

1. For each timeline row the tool selects the rules whose `sources` / `events` fit the row. A rule with neither applies to
   **every row of every source**.
2. A selected rule matches only if **every field it contains is satisfied** (`provider_contains`, `file_regex`, every
   `column.*`, every `column_gt.*`, every `object_regex`, every `details_regex`, and at least one `any_regex`).
3. A rule with **no conditions at all** (only `tag`, perhaps with `sources`) matches every row it is selected for.
   Example: tagging every `RecycleBin` row `Deleted`.
4. Every matching rule adds its tags. The order of rules does not matter; duplicate tags are removed.

**Regular expressions**
- Python `re` syntax: `\d \s \w \b`, groups, `|`, lookahead / lookbehind (`(?<![a-z])`), `{n,m}` and so on.
- The pattern is **searched for** anywhere in the text; it does not have to match the whole value. Use `^` and `$` to anchor.
- **Always case-insensitive.** There is no switch to change that.
- Write the pattern exactly as in any regex tool - **no extra escaping**. A literal backslash is `\\`; a literal dot is `\.`.
- One pattern per line. A pattern cannot span lines. Surrounding spaces are trimmed; use `\s` or `[ ]` to match a space.
- Several lines under `any_regex` mean "this **or** that". For "this **and** that" use `object_regex` / `details_regex` lines,
  or two rules.

**What is searched.** `Object`, `Details` and the input file name are the values you see in the viewer, so the easiest way to
write a pattern is to copy a real value from the viewer. Appendix B lists what each source puts into Object and Details.
`column.*` and `column_gt.*` look at the **original input CSV columns** instead.

### 8.5 Names you can use

**Sources** (`sources =`, not case-sensitive)

| Source | Comes from |
|---|---|
| `EVTX` | EvtxECmd event log CSV |
| `MFT` | MFTECmd `$MFT` |
| `USN` | MFTECmd `$J` |
| `Prefetch` | PECmd |
| `Amcache`, `AmcacheProg` | AmcacheParser (file entries / program entries) |
| `ShimCache` | AppCompatCacheParser |
| `JumpList`, `LNK` | JLECmd, LECmd |
| `Shellbags` | SBECmd |
| `SRUM` | SrumECmd |
| `RecycleBin` | RBCmd |
| `Browser`, `BrowserDownload` | Browser history / downloads exports |
| `WindowsTimeline` | WxTCmd activity CSV |
| `Registry` | RECmd batch output |
| `RegPlugin` | RECmd plugin files `results_*.csv` |
| `RegRipper` | RegRipper `.tln` files |
| your own label | The second word of a `--generic` option |

**Event-log channels** (`events =`): use the `Channel` value from your EvtxECmd CSV. Common ones:
`Security`, `System`, `Application`, `Microsoft-Windows-PowerShell/Operational`,
`Microsoft-Windows-Windows Defender/Operational`, `Microsoft-Windows-TaskScheduler/Operational`,
`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`,
`Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`,
`Microsoft-Windows-TerminalServices-RDPClient/Operational`,
`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`, `Microsoft-Windows-Sysmon/Operational`,
`Microsoft-Windows-WinRM/Operational`, `Microsoft-Windows-WMI-Activity/Operational`.
The same event ID can mean different things in different channels, so always give the channel.

**Column names** (`column.<name>`): open the input CSV, take the header, make it lower case and delete every character that is
not a letter or digit. Examples: `Event Id` becomes `eventid`, `SI<FN` becomes `sifn`, `Update Reasons` becomes `updatereasons`,
`PayloadData1` becomes `payloaddata1`. Columns used by the built-in rules include `eventid`, `channel`, `provider`,
`remotehost`, `payloaddata1`-`payloaddata6`, `sifn`, `updatereasons`, `dangertype`, `state`, `bytessent`.

### 8.6 Event sets

An event set is a named list of events that several rules can share. Write it as a section named `eventset:<name>` with one
field, `events`:

```ini
[eventset:process_and_script]
events =
    Security:4688
    Microsoft-Windows-Sysmon/Operational:1
    Microsoft-Windows-PowerShell/Operational:4104
```

Use it with an `@` in a rule: `events = @process_and_script`. You can mix sets and single events:
`events = @process_and_script, Security:4698`.

- A set can only be used by rules in the **same file** or in a file loaded **later** (files load alphabetically, built-in files
  first). That is why the built-in set lives in `00_event_sets.rules`, and why your own `--rules` files can use it.
- Set names are not case-sensitive.

### 8.7 Cookbook

**1. A tool name anywhere in the timeline** (no `sources`, so it checks every row):

```ini
[anydesk-anywhere]
any_regex = (?<![a-z])anydesk(?![a-z])
tag = RemoteAccessTool
severity = high
```

**2. An event ID alone** - security log cleared (note the provider check):

```ini
[security-log-cleared]
sources = EVTX
events = Security:1102
provider_contains = eventlog
tag = LogCleared
severity = high
```

**3. An event ID plus content** - member added to a privileged group:

```ini
[priv-group-change]
sources = EVTX
events = Security:4728, Security:4732, Security:4756
any_regex = administrators|domain admins|remote desktop users
tag = PrivGroupChange
severity = high
```

**4. Command-line patterns, reusing an event set** - several patterns, any one is enough:

```ini
[download-cradle]
sources = EVTX
events = @process_and_script
any_regex =
    certutil(\.exe)?[^|]*(urlcache|-decode)
    bitsadmin[^|]*/transfer
    Net\.WebClient
tag = DownloadCmd
severity = high
```

**5. Several conditions that must all be true** - an executable created under a Downloads folder:

```ini
[exe-in-downloads]
sources = MFT, USN
object_regex =
    \.(exe|dll|ps1|bat)$
    \\Users\\[^\\]+\\Downloads\\
tag = ExecInDownloads
```

**6. A number threshold** - SRUM record with more than 50 MB sent:

```ini
[srum-upload-50mb]
sources = SRUM
column_gt.bytessent = 52428800
tag = HighUpload50MB
severity = high
```

**7. A column check** - a browser download whose state is 3 or 4 (interrupted):

```ini
[download-interrupted]
sources = BrowserDownload
column.state = ^[34]$
tag = InterruptedDownload
severity = context
```

**8. Two column checks** - an MFT row where the SI times are earlier than the FN times:

```ini
[timestomp]
sources = MFT
column.sifn = ^true$
tag = Timestomp?
severity = high
```

**9. By input file name** - rows from the RECmd USBSTOR plugin file:

```ini
[usbstor-plugin]
sources = RegPlugin
file_regex = ^results_(kroll_)?usbstor\.csv$
tag = USB-Device
```

**10. A registry key** - something written under a Run key:

```ini
[run-key]
sources = Registry, RegRipper
any_regex = \\CurrentVersion\\Run
tag = Persistence
severity = high
```

**11. Two tags from one rule, and a context-only tag:**

```ini
[rdp-session-logon]
sources = EVTX
events = Microsoft-Windows-TerminalServices-LocalSessionManager/Operational:21
tag = RDP-SessionLogon, RemoteSession
severity = normal

[user-assist]
sources = Registry
any_regex = \\UserAssist\\
tag = UserAssist
severity = context
```

**12. Switching a rule off:**

```ini
[noisy-rule]
any_regex = cmd
tag = Noisy
disabled = true
```

### 8.8 Checking your rules

```powershell
python dfir_timeline.py --check-rules --rules my_rules.rules
```

It loads the built-in rules plus yours, prints a summary and every problem, and exits with code `0` (all fine) or `1`
(something to fix). Run it before a long job. The same warnings appear at the start of a normal run as `[rules] WARNING: ...`.

| Message | Meaning | What happens |
|---|---|---|
| `rules path not found: <path>` | A `--rules` path does not exist | Skipped |
| `<file>: cannot read (...)` | The file is not valid INI text (for example a duplicate `[section]` name, text before the first `[section]`, or a wrong encoding). The line number is shown | The **whole file** is ignored |
| `unknown key(s): <names> (check the spelling)` | A field name is not in 8.3 | Warning only; the rule is still used, without that field |
| `rule has no 'tag' - ignored` | Neither `tag` nor `tags` was given | Rule ignored |
| `severity must be high, normal or context - using normal` | Wrong severity value | Rule used with `normal` |
| `unknown event set '@name' ...` | The set is not defined in this file or an earlier-loaded file | Rule ignored |
| `event '<text>' must look like Channel:EventID` | An `events` entry has no colon | Rule ignored |
| `'events' only apply to the EVTX source` | `events` combined with `sources` that do not include `EVTX` | Warning only |
| `bad pattern or number (...) - rule ignored` | A regular expression does not compile, or a `column_gt` value is not a number | Rule ignored |
| `Rules folder not found: <path>` | The `rules/` folder is missing next to the script | The run stops |

### 8.9 Good practice and speed

- **Always give `sources`** (and `events` for event logs). A rule with no `sources` is tested on every row, which is slower.
- **Be specific.** A pattern such as `cmd` matches thousands of rows. Anchor patterns, use `(?<![a-z])word(?![a-z])` for whole words,
  and avoid short common words.
- **Use `severity = context`** for tags that help filtering but would drown the triage view.
- **One idea per rule**, with a short `description` saying what the analyst should check.
- **Test on a small timeline first** and count the rows that carry the new tag.
- Rules that only use `any_regex` are the fastest: the tool checks them together behind one combined pre-filter.
- Tags are hints for the analyst, not findings.

### 8.10 Loading, adding and replacing rules

| I want to | Do this |
|---|---|
| Use the built-in rules only | Nothing |
| Add my rules for one run | `--rules my_rules.rules` (a file or a folder; several allowed) |
| Add my rules permanently | Put the `.rules` file in the `rules/` folder |
| Use only my rules | `--no-default-rules --rules my_rules.rules` |
| Change or remove a built-in rule | Edit it in `rules/` (set `disabled = true` to switch it off) |
| Validate rules | `--check-rules` |

Because the severities of your tags are saved next to the timeline (`<prefix>_tagmeta.json`), `--serve` colours your custom tags
correctly even when you do not pass `--rules` again.

### 8.11 Contributing a rule

Open an issue or pull request with the rule, a one-line reason, and a **redacted** sample row that it should match and one that
it should not.

---

## 9. IOC matching (optional)

Give the tool a list of known-bad indicators and it tags every row that contains one. It works on the **text of each
parsed row** (`Object` + `Details`); it never sees file contents.

```powershell
python dfir_timeline.py <folder> -o timeline --ioc iocs.txt
```

**The list:** one indicator per line. `#` starts a comment; an optional label follows a TAB or ` # `.

| Line looks like | Matched as |
|---|---|
| 32 / 40 / 64 hex characters | MD5 / SHA1 / SHA256 (parsed Amcache contains SHA1) |
| `192.168.3.97` | IPv4 address (whole address only). Also matches the `Remote=` address of event-log rows |
| `evil.example.net` | Domain, including sub-domains and inside URLs |
| anything else, 4+ characters | Case-insensitive text (file name, mutex, path, URL) |

```text
# iocs.txt
3395856ce81f2b7382dee72602f798b642f14140    # sample hash label
192.168.3.97
evil.example.net
mimikatz.exe
```

A matching row gets the tag `IOC-MATCH [label or value]` (red in the viewer, included in `timeline_tagged.csv`).
Entries under 4 characters are ignored. A common word used as an IOC creates noise, so review hits before drawing conclusions.

---

## 10. All command-line options

| Option | Meaning |
|---|---|
| `inputs` | Folders (searched recursively) or CSV files to read |
| `-o, --output PREFIX` | Output name prefix (default `timeline`) |
| `--start`, `--end` | UTC time window, e.g. `"2026-01-13 06:00"` |
| `--sources A B ...` | Only these sources |
| `--exclude A B ...` | Skip these sources |
| `--keyword W ...` | Keep rows whose Object / Details contain any word |
| `--ignore TEXT ...` | Silently skip any file whose path contains the text |
| `--local-offset H` | UTC offset in hours for browser CSVs exported in local time |
| `--date-order auto\|dmy\|mdy` | How to read dates written like `5/12/2026`: `dmy` = day first, `mdy` = month first, `auto` (default) = decide per file from the data (see [Dates](#dates-and-time-zones)) |
| `--split N` | Rows per output file (default 1,000,000; `0` = no split) |
| `--generic CSV SOURCE TSCOL OBJCOL` | Map an unknown CSV (repeatable) |
| `--ioc FILE ...` | Enable IOC matching |
| `--rules PATH ...` | Extra tagging rule files / folders (see [Writing tagging rules](#8-writing-tagging-rules)) |
| `--no-default-rules` | Do not load the built-in `rules/` folder |
| `--check-rules` | Validate the rules and exit |
| `--no-html` | Do not write `<prefix>_view.html` |
| `--html-max N` | Rows embedded in the offline HTML (default 100,000) |
| `--title TEXT` | Title shown in the viewer |
| `--serve PREFIX` | Open the full viewer for an existing timeline |
| `--port N` | Viewer port (default 8765) |
| `--host IP` | Viewer address (default: this machine's LAN IP; `127.0.0.1` = this PC only) |
| `--no-token` | Do not require the access token (not recommended on a network) |
| `--no-browser` | Do not open the browser automatically |

---

## 11. Output files

`timeline.csv` is split into `timeline_part2.csv`, ... every 1,000,000 rows so Excel can open each part.

| Column | Meaning |
|---|---|
| `Timestamp_UTC` | Normalized UTC time |
| `Source` | Which parser output the row came from |
| `EventType` | What happened, e.g. `EID 4624 - Logon`, `SI - File Created, File Modified` |
| `Object` | File, key, URL, executable or command line the event is about |
| `Details` | Extra fields from the original row |
| `User` | When it can be determined (a column or the file name) |
| `Tags` | Comma-separated triage tags |
| `SourceFile`, `SourceRow` | Trace back to the original CSV row |

---

## 12. Adding another parser

If your parser's output is not recognised, its file shows up in the **Skipped** list. You can still add it in one of two ways.

| | **Option A - one command** | **Option B - built-in support** |
|---|---|---|
| Effort | Nothing to edit | Paste one block into `dfir_timeline.py` |
| Works | Immediately | Automatically on every run |
| Extras | Basic | Nicer event label, a User column, tags |
| Start with | **This one** | Only if you will use the parser often |

### What you need to know about the CSV first

Open the CSV and note **three things**. Example file `mytool_output.csv`:

```text
EventTime,FilePath,Action,UserName
2026-01-13 07:01:00,C:\Users\bob\Downloads\tool.exe,Created,bob
2026-01-13 07:05:30,C:\Users\bob\Downloads\tool.exe,Executed,bob
```

| # | What | In the example |
|---|---|---|
| 1 | The **file** | `mytool_output.csv` |
| 2 | The **time column** (when it happened) | `EventTime` |
| 3 | The **object column** (what it happened to: a file, URL, command ...) | `FilePath` |

> **Time format:** the times must already be **UTC**. Written like `2026-01-13 07:01:00` is best; day/month/year and
> 12-hour forms are also read (see [Dates](#dates-and-time-zones)). Raw numbers such as `1768291200` are **not** read, and a
> time zone written inside the text is ignored. Unreadable times are listed in a warning at the end of the run.

### Option A - one command

```powershell
python dfir_timeline.py <your folder> -o timeline --generic mytool_output.csv MyParser EventTime FilePath
```

The four words after `--generic` are, in order:

| Word | Meaning | Example |
|---|---|---|
| 1 | The CSV file (give the full path if it is not in the current folder) | `mytool_output.csv` |
| 2 | A name you choose; it shows in the **Source** column | `MyParser` |
| 3 | The time column | `EventTime` |
| 4 | The object column | `FilePath` |

**What you get** (one timeline row per CSV row; every other column goes into *Details*):

| Timestamp_UTC | Source | EventType | Object | Details |
|---|---|---|---|---|
| 2026-01-13 07:01:00 | MyParser | MyParser event | C:\Users\bob\Downloads\tool.exe | Action=Created; UserName=bob |
| 2026-01-13 07:05:30 | MyParser | MyParser event | C:\Users\bob\Downloads\tool.exe | Action=Executed; UserName=bob |

Have several files? Repeat the `--generic ...` part once per file.

### Option B - make it built-in (small edit)

1. Open `dfir_timeline.py` in a text editor and search for `dict(name="Registry"`.
2. Paste this block **directly above** that line:

```python
    dict(name="MyParser",
         sig={"eventtime", "filepath", "action"},
         ts=[("eventtime", "File Action")],
         obj=lambda v: v("filepath"),
         det=lambda v: kv(v, ("Action", "action")),
         user=lambda v: v("username")),
```

3. Change the words to match your CSV:

| Line | What it does | What to change |
|---|---|---|
| `name="MyParser"` | Name shown in **Source** | Your parser's name |
| `sig={...}` | Column names that identify this kind of file. **All** must be present | Some of your column names |
| `ts=[("eventtime", "File Action")]` | Time column, and the text shown in **EventType** | Your time column and a short label |
| `obj=lambda v: v("filepath")` | The column used for **Object** | Your object column |
| `det=lambda v: kv(v, ("Action", "action"))` | Extra columns shown in **Details** as `Label=value` | Your column names (add more pairs if you like) |
| `user=lambda v: v("username")` | Column used for **User** (delete this line if there is none) | Your user column |

4. Save, then run the tool as usual. Look for a line like `[+] MyParser  ...` in the output.

**Rules for writing column names in the block:** use **lower case with no spaces or symbols**, so `Event Time` becomes
`eventtime` and `File_Path` becomes `filepath`. Keep the comma at the end of the block and the 4-space indentation.

**What you get:**

| Timestamp_UTC | Source | EventType | Object | Details | User |
|---|---|---|---|---|---|
| 2026-01-13 07:01:00 | MyParser | File Action | C:\Users\bob\Downloads\tool.exe | Action=Created | bob |
| 2026-01-13 07:05:30 | MyParser | File Action | C:\Users\bob\Downloads\tool.exe | Action=Executed | bob |

### If it does not work

| Problem | Fix |
|---|---|
| File is still in **Skipped** (Option B) | A name in `sig` is not in the CSV header, or is not written in lower case without spaces |
| `Written: 0 rows` | The times are not in a readable format (for example raw numbers), or the time column name is wrong |
| Times look wrong | The times are not UTC. Convert them in the CSV first |
| Python error after editing | A missing comma or wrong indentation. Compare your block with the one above |

### Asking for support instead

Open an issue with the parser's **name and version**, its CSV **header row**, and **two sample rows** with sensitive data removed.

---

## 13. Security and privacy

- `--serve` listens on this machine's **LAN IP** and requires a random token (the printed URL ends in `?k=...`).
  **Anyone with that URL can read the timeline.** Use `--host 127.0.0.1` to keep it on your PC.
- Timelines can contain usernames, client file paths, URLs and clipboard text. **Never commit case data to Git.**
  `.gitignore` excludes generated files, but check before every push.
- Open the port in your firewall only if you intend to share the viewer.

---

## 14. Limitations - read before relying on results

### Dates and time zones

- **Time zone:** the tool assumes the times in your parser output are already **UTC** (Eric Zimmerman's tools write UTC).
  Browser exports from some tools use local time: use `--local-offset`. A time zone written inside a time value is ignored.
- **Day or month first?** A date such as `5/12/2026` could be 5 December or 12 May. The tool decides **per file** from the data:
  one value like `25/12/2026` proves day-first, one like `12/25/2026` proves month-first. The decision is printed under
  *Date formats* at the end of every run. If every date in a file has both numbers 12 or below, the tool **cannot** tell and
  assumes month-first, and prints a `WARNING` naming the file. If that file is day-first, re-run with `--date-order dmy`
  (or `mdy` to force the other way for all files).
- **Formats read:** `2026-12-05 05:36:19.123`, `2026-12-05T05:36`, `2026-12-05`, `5/12/2026 5:36`, `5/12/2026 5:36:19 PM`,
  `5.12.26 07:00`, `2026/12/05 07:00`. Seconds and fractions are optional.
- **Not read:** raw numbers such as `1768291200` (except the Chrome / Edge timestamps the tool converts itself).
- **Nothing is dropped silently:** any time value that cannot be read is counted and listed under
  *WARNING: time values that could not be read* with an example, because those events are **not** in the timeline.
- Excel often re-saves dates in your regional format and **hides the seconds**. Parse into a fresh CSV rather than editing a
  CSV in Excel before feeding it to this tool.

### Other limitations

- A registry key's **LastWrite** shows when anything under the key last changed, not necessarily when the described
  activity happened. ShimCache and Amcache times are not execution times.
- Chrome / Edge `urls` exports hold only the **last visit per URL**. Export the `visits` table for every visit.
- Column names differ between parser versions. `RegPlugin` time detection is best effort: review the `[+]` lines and
  the **Skipped** list.
- Tags and IOC matches are text based and produce false positives and misses. A clean IOC result does
  **not** mean a file is clean.
- Built and tested mainly on sample and synthetic exports. **Validate against data whose correct result you know before
  relying on it in a case.**

---

## 15. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| A file is under **Skipped** | Its headers match no known layout. Use `--generic`, or [add a mapping](#12-adding-another-parser) |
| Dates look wrong (day and month swapped) | A file's slash dates were ambiguous. See *Date formats* in the run output and use `--date-order dmy` or `mdy` (see [Dates](#dates-and-time-zones)) |
| `WARNING: time values that could not be read` | Those cells are not in a date format the tool understands, so their events are missing. The warning shows the file, column and an example |
| Browser events are hours off | Export was in local time: add `--local-offset <hours>` |
| Other PCs cannot open the viewer | Allow the port in the firewall; check the printed IP is the right adapter (`--host`) |
| First `--serve` is slow | It builds the index once; later starts reuse it |
| `Rules folder not found` | The `rules/` folder must stay next to `dfir_timeline.py`. Download the whole repository, or use `--rules <folder>` |
| `WARNING` lines about rules | A rule has a typo or a bad pattern. Run `--check-rules` and fix what it lists |
| Banner says "showing TAGGED rows only" | Timeline is larger than `--html-max`; use `--serve` to see everything |
| Registry data missing | Only RECmd CSV, `results_*.csv` and RegRipper `.tln` are read; RegRipper `.txt` reports are not |

---

## 16. Repository layout, credits, license

```
dfir_timeline.py    the tool (keep the rules/ folder next to it)
README.md
requirements.txt
rules/              tagging rules (plain text) + rules/README.md (how to write them)
.gitignore
```

**Credits.** This project reads the output of tools written by others and does not include or redistribute them:
[WAP](https://github.com/SanketBaraiya/WAP) (Sanket Baraiya, MIT license), Eric Zimmerman's tools (MFTECmd, EvtxECmd, PECmd,
AmcacheParser, AppCompatCacheParser, JLECmd, LECmd, SBECmd, SrumECmd, RBCmd, RECmd, WxTCmd), RegRipper (Harlan Carvey),
BrowsingHistoryView (NirSoft). Respect each tool's own license.

**License.** _Choose a license before publishing (for example MIT or Apache-2.0) and add a `LICENSE` file._

---

## Appendix A - Built-in tag reference

Generated from the 221 built-in rules (153 distinct tags). *Applies to* shows the sources and, for event logs, the
`channel:event ID` pairs (the first three, then a count). Open the named file in `rules/` for the exact patterns.

| Tag | Severity | Applies to | Rule file |
|---|---|---|---|
| `AccountChangeCmd` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `AccountCreated` | high | EVTX: `security:4720` | 10_eventlog_ids |
| `AccountDeleted` | normal | EVTX: `security:4726` | 10_eventlog_ids |
| `AccountDisabled` | normal | EVTX: `security:4725` | 10_eventlog_ids |
| `AccountEnabled` | normal | EVTX: `security:4722` | 10_eventlog_ids |
| `AccountLockout` | normal | EVTX: `security:4740` | 10_eventlog_ids |
| `AccountModified` | normal | EVTX: `security:4738` | 10_eventlog_ids |
| `AddedToGlobalGroup` | normal | EVTX: `security:4728` | 10_eventlog_ids |
| `AddedToLocalGroup` | normal | EVTX: `security:4732` | 10_eventlog_ids |
| `AddedToUniversalGroup` | normal | EVTX: `security:4756` | 10_eventlog_ids |
| `AntiForensicsCmd` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `AppCompatCache` | context | RegPlugin | 40_registry |
| `AppCrash` | context | EVTX: `application:1000`, `application:1002` | 10_eventlog_ids |
| `AppLockerAudit` | normal | EVTX: `microsoft-windows-applocker/exe and dll:8003` | 10_eventlog_ids |
| `AppLockerBlock` | normal | EVTX: `microsoft-windows-applocker/exe and dll:8004` | 10_eventlog_ids |
| `ArchiveCreate` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `ArchiveDownload` | context | BrowserDownload | 50_files_browser_execution |
| `ASRBlock` | normal | EVTX: `microsoft-windows-windows defender/operational:1121` | 10_eventlog_ids |
| `AuditPolicyChanged` | high | EVTX: `security:4719` | 10_eventlog_ids |
| `BackupDestroy` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `BAM` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `BITS-Job` | normal | EVTX: `microsoft-windows-bits-client/operational:3`, `microsoft-windows-bits-client/operational:59` | 10_eventlog_ids |
| `C2Indicator` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `COMHijack?` | normal | RegPlugin, RegRipper, Registry | 40_registry |
| `ComputerAccountCreated` | normal | EVTX: `security:4741` | 10_eventlog_ids |
| `CredentialDump` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `CredentialTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `DangerousDownload` | high | BrowserDownload | 50_files_browser_execution |
| `DDoSTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `DefenderAction` | normal | EVTX: `microsoft-windows-windows defender/operational:1117` | 10_eventlog_ids |
| `DefenderConfigChanged` | normal | EVTX: `microsoft-windows-windows defender/operational:5007` | 10_eventlog_ids |
| `DefenderDetection` | high | EVTX: `microsoft-windows-windows defender/operational:1116` | 10_eventlog_ids |
| `DefenderDisabled` | high | EVTX: `microsoft-windows-windows defender/operational:5001`, `microsoft-windows-windows defender/operational:5010`, `microsoft-windows-windows defender/operational:5012` | 10_eventlog_ids |
| `DefenderExclusion` | high | EVTX, RegPlugin, RegRipper, Registry: `microsoft-windows-windows defender/operational:5007` | 10_eventlog_ids, 40_registry |
| `DefenderTamper` | high | EVTX, RegPlugin, RegRipper, Registry: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines, 40_registry |
| `Deleted` | normal | RecycleBin, USN | 50_files_browser_execution |
| `DomainPolicyChanged` | normal | EVTX: `security:4739` | 10_eventlog_ids |
| `DownloadCmd` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `DriverInstalled` | normal | EVTX: `system:20001`, `system:20003` | 10_eventlog_ids |
| `EncodedPowerShell` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `ETW-Config` | normal | RegPlugin | 40_registry |
| `EventLogStopped` | high | EVTX: `security:1100` | 10_eventlog_ids |
| `ExecDownload` | high | BrowserDownload | 50_files_browser_execution |
| `ExecInSuspPath` | normal | MFT, USN | 50_files_browser_execution |
| `ExfilTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `ExplicitCredLogon` | normal | EVTX: `security:4648` | 10_eventlog_ids |
| `ExternalOrNetworkFolder?` | normal | Shellbags | 50_files_browser_execution |
| `FailedLogon` | normal | EVTX: `security:4625`, `security:4771` | 10_eventlog_ids |
| `FailedLogon-RDP` | normal | EVTX: `security:4625` | 10_eventlog_ids |
| `FileShareSite` | normal | Browser, BrowserDownload | 50_files_browser_execution |
| `FirewallChangeCmd` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `FirewallRule` | context | RegPlugin | 40_registry |
| `FirewallRuleChange` | normal | EVTX, RegPlugin, RegRipper, Registry: `security:4946`, `security:4947`, `security:4948` +3 more | 10_eventlog_ids, 40_registry |
| `GroupCreated` | normal | EVTX: `security:4727`, `security:4731`, `security:4754` | 10_eventlog_ids |
| `GroupEnumeration` | context | EVTX: `security:4798`, `security:4799` | 10_eventlog_ids |
| `HighUpload` | high | SRUM | 50_files_browser_execution |
| `InterruptedDownload` | context | BrowserDownload | 50_files_browser_execution |
| `KerberosTicket` | context | EVTX: `security:4768`, `security:4769` | 10_eventlog_ids |
| `LocalAccount` | normal | RegPlugin | 40_registry |
| `LocalFileOpen` | context | Browser | 50_files_browser_execution |
| `LogClearCmd` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `LogCleared` | high | EVTX: `security:1102`, `system:104` | 10_eventlog_ids |
| `Logon-CachedInteractive` | normal | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-Interactive` | context | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-Network` | context | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-NetworkCleartext` | normal | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-NewCredentials` | normal | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-RDP` | normal | EVTX: `security:4624` | 10_eventlog_ids |
| `Logon-Unlock` | context | EVTX: `security:4624` | 10_eventlog_ids |
| `LOLBin` | normal | Amcache, AmcacheProg, Prefetch, SRUM, ShimCache | 50_files_browser_execution |
| `LOLBinAbuse` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `LSA-Tamper` | high | RegPlugin, RegRipper, Registry | 40_registry |
| `LsassAccess` | high | EVTX: `microsoft-windows-sysmon/operational:10` | 10_eventlog_ids |
| `NetworkProfile` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `NetworkShare-File` | normal | JumpList, LNK | 50_files_browser_execution |
| `NetworkShareAccess` | context | EVTX: `security:5140` | 10_eventlog_ids |
| `NTLMAuth` | context | EVTX: `security:4776` | 10_eventlog_ids |
| `OffensiveTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `OfficeTrustRecord` | high | RegPlugin, RegRipper, Registry | 40_registry |
| `OpenSaveMRU` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `PasswordChange` | normal | EVTX: `security:4723` | 10_eventlog_ids |
| `PasswordReset` | normal | EVTX: `security:4724` | 10_eventlog_ids |
| `Persistence` | high | RegPlugin, RegRipper, Registry | 40_registry |
| `PersistenceCmd` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `PrivGroupChange` | high | EVTX: `security:4728`, `security:4732`, `security:4756` | 10_eventlog_ids |
| `ProcessCreate` | context | EVTX: `security:4688` | 10_eventlog_ids |
| `ProcessTampering` | high | EVTX: `microsoft-windows-sysmon/operational:25` | 10_eventlog_ids |
| `PS-ScriptBlock` | context | EVTX: `microsoft-windows-powershell/operational:4104` | 10_eventlog_ids |
| `PSEvasionFlags` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `RDP-Auth` | normal | EVTX: `microsoft-windows-terminalservices-remoteconnectionmanager/operational:1149` | 10_eventlog_ids |
| `RDP-Disconnect` | normal | EVTX: `security:4779` | 10_eventlog_ids |
| `RDP-Enabled` | high | RegPlugin, RegRipper, Registry | 40_registry |
| `RDP-Inbound` | normal | EVTX: `microsoft-windows-remotedesktopservices-rdpcorets/operational:131`, `microsoft-windows-remotedesktopservices-rdpcorets/operational:98`, `microsoft-windows-remotedesktopservices-rdpcorets/operational:1102` | 10_eventlog_ids |
| `RDP-Outbound` | normal | EVTX, RegPlugin, RegRipper, Registry: `microsoft-windows-terminalservices-rdpclient/operational:1024`, `microsoft-windows-terminalservices-rdpclient/operational:1102` | 10_eventlog_ids, 40_registry |
| `RDP-Reconnect` | normal | EVTX: `security:4778` | 10_eventlog_ids |
| `RDP-SessionDisconnect` | normal | EVTX: `microsoft-windows-terminalservices-localsessionmanager/operational:24` | 10_eventlog_ids |
| `RDP-SessionLogoff` | context | EVTX: `microsoft-windows-terminalservices-localsessionmanager/operational:23` | 10_eventlog_ids |
| `RDP-SessionLogon` | normal | EVTX: `microsoft-windows-terminalservices-localsessionmanager/operational:21` | 10_eventlog_ids |
| `RDP-SessionReconnect` | normal | EVTX: `microsoft-windows-terminalservices-localsessionmanager/operational:25` | 10_eventlog_ids |
| `RDP-ShellStart` | context | EVTX: `microsoft-windows-terminalservices-localsessionmanager/operational:22` | 10_eventlog_ids |
| `RDPEnableCmd` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `RecentDocs` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `Recon` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `RemoteAccessSite` | normal | Browser | 50_files_browser_execution |
| `RemoteAccessTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `RemoteExecCmd` | high | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `RemoteThreadInjection` | high | EVTX: `microsoft-windows-sysmon/operational:8` | 10_eventlog_ids |
| `RemovableMedia-File` | normal | JumpList, LNK | 50_files_browser_execution |
| `RemovedFromGroup` | normal | EVTX: `security:4729`, `security:4733`, `security:4757` | 10_eventlog_ids |
| `RunMRU` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `ScanningTool` | normal | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `SchedTaskChanged` | normal | EVTX: `security:4700`, `security:4701`, `security:4702` +1 more | 10_eventlog_ids |
| `SchedTaskCreated` | normal | EVTX: `security:4698`, `microsoft-windows-taskscheduler/operational:106` | 10_eventlog_ids |
| `SchedTaskDeleted` | normal | EVTX: `security:4699`, `microsoft-windows-taskscheduler/operational:141` | 10_eventlog_ids |
| `SchedTaskFile` | normal | MFT, USN | 50_files_browser_execution |
| `SchedTaskKey` | context | RegPlugin | 40_registry |
| `ServiceCrashed` | normal | EVTX: `system:7034`, `system:7031` | 10_eventlog_ids |
| `ServiceInstall` | high | EVTX: `security:4697`, `system:7045` | 10_eventlog_ids |
| `ServiceKey` | context | RegPlugin | 40_registry |
| `ServiceStartTypeChanged` | normal | EVTX: `system:7040` | 10_eventlog_ids |
| `ShareCreated` | normal | EVTX: `security:5142` | 10_eventlog_ids |
| `ShareDeleted` | normal | EVTX: `security:5144` | 10_eventlog_ids |
| `ShutdownInitiated` | normal | EVTX: `system:1074` | 10_eventlog_ids |
| `SoftwareInstallCmd` | normal | EVTX: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 20_commandlines |
| `SoftwareInstalled` | normal | AmcacheProg, EVTX, RegPlugin, RegRipper, Registry: `application:1033`, `application:11707` | 10_eventlog_ids, 40_registry, 50_files_browser_execution |
| `SoftwareInstallFailed` | normal | EVTX: `application:11708` | 10_eventlog_ids |
| `SoftwareRemoved` | normal | EVTX: `application:1034`, `application:11724` | 10_eventlog_ids |
| `SpecialPrivLogon` | context | EVTX: `security:4672` | 10_eventlog_ids |
| `StartupFolder` | normal | MFT, USN | 50_files_browser_execution |
| `SuspPath` | normal | Amcache, AmcacheProg, JumpList, LNK, Prefetch, SRUM, ShimCache | 50_files_browser_execution |
| `SuspService` | high | EVTX, RegPlugin, Registry: `system:7045`, `security:4697` | 10_eventlog_ids, 40_registry |
| `Sysmon-Network` | context | EVTX: `microsoft-windows-sysmon/operational:3` | 10_eventlog_ids |
| `Sysmon-ProcessCreate` | context | EVTX: `microsoft-windows-sysmon/operational:1` | 10_eventlog_ids |
| `SystemShutdown` | context | EVTX: `system:6006` | 10_eventlog_ids |
| `SystemStartup` | context | EVTX: `system:6005` | 10_eventlog_ids |
| `SystemTimeChanged` | normal | EVTX: `security:4616`, `system:1` | 10_eventlog_ids |
| `Timestomp?` | high | MFT | 50_files_browser_execution |
| `TimeZoneInfo` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `TunnelingTool` | high | Amcache, AmcacheProg, BrowserDownload, EVTX, JumpList, LNK, MFT, Prefetch, RecycleBin, RegPlugin, SRUM, ShimCache, USN, WindowsTimeline: `microsoft-windows-powershell/operational:4103`, `microsoft-windows-powershell/operational:4104`, `microsoft-windows-sysmon/operational:1` +5 more | 30_tools |
| `TypedPaths` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `UnexpectedReboot` | normal | EVTX: `system:41` | 10_eventlog_ids |
| `UnexpectedShutdown` | normal | EVTX: `system:6008` | 10_eventlog_ids |
| `USB-Connected` | normal | EVTX: `security:6416`, `microsoft-windows-driverframeworks-usermode/operational:2003`, `microsoft-windows-driverframeworks-usermode/operational:2100` | 10_eventlog_ids |
| `USB-Device` | normal | RegPlugin, RegRipper, Registry | 40_registry |
| `UserAssist` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `UserProfile` | context | RegPlugin | 40_registry |
| `WDigest-Enabled` | high | RegPlugin, RegRipper, Registry | 40_registry |
| `WindowsUpdate` | context | EVTX: `microsoft-windows-windowsupdateclient/operational:19` | 10_eventlog_ids |
| `WinRM-Activity` | normal | EVTX: `microsoft-windows-winrm/operational:6`, `microsoft-windows-winrm/operational:91`, `microsoft-windows-winrm/operational:169` | 10_eventlog_ids |
| `WMI-Persistence` | high | EVTX: `microsoft-windows-sysmon/operational:19`, `microsoft-windows-sysmon/operational:20`, `microsoft-windows-sysmon/operational:21` +1 more | 10_eventlog_ids |
| `WMI-Subscription` | normal | EVTX: `microsoft-windows-wmi-activity/operational:5860` | 10_eventlog_ids |
| `WordWheelQuery` | context | RegPlugin, RegRipper, Registry | 40_registry |
| `Workstation-Lock` | context | EVTX: `security:4800`, `security:4801` | 10_eventlog_ids |

---

## Appendix B - What Object and Details contain, per source

Use this when writing `object_regex`, `details_regex` or `any_regex`. Details is a list of `Label=value` items joined by `; `
(event logs use ` | `); empty items are left out.

| Source | `Object` | `Details` items |
|---|---|---|
| `EVTX` | `ExecutableInfo`, otherwise `PayloadData1` | `Host=`, `Remote=` (remote machine / IP), `PayloadData1`-`6`, `Channel=` (always last) |
| `MFT` | Full path (parent path + file name) | `Size=`, `Entry=`, `InUse=`, `Dir=`, `ADS=` |
| `USN` | Full path | `Entry=`, `Attr=` (the update reasons are in the Event column) |
| `Prefetch` | Executable name | `RunCount=`, `PF=`, `Vol=` |
| `Amcache` | Full path, otherwise name | `SHA1=`, `Product=`, `Publisher=`, `Size=` |
| `AmcacheProg` | Program name | `Ver=`, `Publisher=`, `InstallDate=` |
| `ShimCache` | Path | `Executed=`, `CtrlSet=`, `Pos=` |
| `JumpList` | Local path, otherwise path | `App=`, `Host=`, `Interactions=` |
| `LNK` | Local path, otherwise target path | `LNK=` (shortcut file), `Args=`, `Machine=`, `Drive=` |
| `Shellbags` | Absolute path | `Type=`, `Value=` |
| `SRUM` | Executable | `Sent=`, `Recv=`, `FgCycles=` |
| `RecycleBin` | File name | `Size=`, `Src=` |
| `Browser` | URL | `Browser=`, `Title=`, `Visits=`, `Typed=` / `Profile=` (depends on the export) |
| `BrowserDownload` | Target path | `Browser=`, `State=`, `From=`, `Size=`, `Danger=`, `InterruptReason=`, `Opened=`, `MIME=` |
| `WindowsTimeline` | Executable | `Text=`, `Info=`, `Duration=`, `Payload=`, `Clipboard=`, `TZ=` |
| `Registry` | `KeyPath :: ValueName` | `Hive=`, `Type=`, `Data=`, `Data2=`, `Data3=`, `Comment=`, `ROT13(ValueName)=`, `DELETED-KEY` |
| `RegPlugin` | First available of key path / path / name / description ... (see section 4) | Every other column as `Column=value` |
| `RegRipper` | The TLN description (first 300 characters) | `Host=` |
| `--generic` label | The object column you chose | Every other column as `Column=value` |

To see the exact text for a row, click it in the viewer.
