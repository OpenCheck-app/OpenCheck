# Lucid

Lucid is an open-source, read-only Windows app that checks a PC for Roblox cheats: executors, externals, cheat loaders, FastFlag injectors, lag switches and DMA hardware, including cheats that were already deleted. It also catches the ways people try to beat a check: wiped or switched-off records, a tampered checker, sandboxes, VMs and a second copy of Windows. It needs no install and never connects to the internet.

Lucid only reports cheats and tampering. Launchers (Bloxstrap, Fishstrap and others), FastFlag files, macros, VPNs, USB drives and emulators are never reported.

**Not affiliated with Roblox Corporation.**

**Official download:** this repository's [Releases](../../releases) page, or the official website. Lucid never asks you to turn off your antivirus or add an exclusion. If a copy does, it's fake.

## For the person being checked

1. Open `Lucid.exe` and click **Yes** when Windows asks for admin.
2. Type your name and the session code staff gave you, tick **I agree to this check**, and press **Start check**. It takes about 2 minutes.
3. Press **Copy for staff** and paste it where staff asked, or **Save report** to put a `.txt` file on your Desktop.

**What it reads**
- File and folder **names**, compared to the cheat list. File contents are never opened, except: files that matched get a fingerprint (SHA-256), Roblox script files are checked for executor-only functions, and Roblox's own logs are read for game join times.
- Windows' records of programs that ran: Prefetch, BAM, UserAssist, MuiCache, the compatibility cache, the program launch log (PCA), Defender's own log and crash reports.
- Deleted files: the Recycle Bin and the drive's change log (USN journal), filtered to cheat names and to the records a check depends on.
- Programs that ran from outside normal install folders, which are read to fingerprint them (never run).
- Windows Security detections and exclusions, cleared event logs, clock changes, and whether the records above were switched off.
- PowerShell history and logs, only for cheat commands (`irm site | iex`) and record wiping. Only matching lines are kept.
- Windows Firewall's history of Roblox rules, for lag switches.
- Hardware and drives: VMs, PCIe devices that could be DMA cards, and other drives with their own copy of Windows.
- Lucid's own process, to make sure nothing was injected into it and it isn't running in a sandbox.
- **Recent activity (on screen only):** programs that ran in the last 7 days, including ones deleted since, from Prefetch, BAM, UserAssist, running programs and the drive's change log. Staff see it live during the screenshare. It's never copied, saved or put in the report, and the report code doesn't cover it.
- A **PC ID** made from hardware models (no serial numbers), so staff can tell if a different PC was checked.

**What it never does**
- Never deletes, moves or changes anything.
- Never connects to the internet. There is no network code in the app.
- Never reads passwords, browser history, Discord, photos or documents.
- Never installs itself or keeps running after you close it.

Automated tests check these promises on every build (see [SECURITY.md](SECURITY.md)). It asks for admin because Windows only lets admins **read** Prefetch, the change log and the Security event log. The copied and saved report only lists cheats and tampering; your other programs only ever appear in the on-screen activity list. Your Windows user name is replaced with `~` in every path.

## For staff

Read the **[staff guide](STAFF-GUIDE.md)** for how to run a check that can't be faked, and the **[threat model](THREAT-MODEL.md)** for every known way to beat a check and what catches it.

**Reading the result**
- **Flagged:** a cheat was found, ran, was deleted, or is hidden from antivirus.
- **Needs review:** no named cheat, but signs worth asking about: wiped or switched-off records, a second Windows, a VM, a DMA-style device, a tampered check.
- **Clean:** nothing found. Strong evidence, not a guarantee.

Every report has a **report code** (like `4C1E-9A07`) made from its contents. Read it on the player's screen and compare it with the pasted text: if they differ, the text was edited.

A match is evidence, not proof. Several sources agreeing (Prefetch, BAM and a deletion minutes later) is much stronger than one. Make the final call yourself.

## Verify your download
Every release lists the SHA-256 of `Lucid.exe`. Check a copy yourself with:
```
certutil -hashfile Lucid.exe SHA256
```
Each release also carries a **build attestation**, signed proof from GitHub that it was built from this repository's code:
```
gh attestation verify Lucid.exe --repo OWNER/REPO
```

## Building
- **Official releases** are built by GitHub Actions. Every push runs the tests; a tag like `v2.0.0` builds `Lucid.exe`, scans it with Microsoft Defender, attests it and publishes the release.
- **For testing on your own PC**, install the .NET SDK and run `build.bat`. Only share builds from GitHub Releases: a local build has a different fingerprint and no attestation.

The app targets .NET Framework 4.8 and uses Microsoft Edge WebView2. Both ship with Windows 10 and 11.

## Updating the cheat list
Edit `src/PCCheck/signatures.json` and bump `version`. The list is built into the `.exe`, so it can't be edited on the player's PC.
- `match`: name tokens. Spaces, dashes and dots are ignored. Entries are checked in order, so put specific names before generic ones.
- `strict: true`: only exact names. Use it for short or common words.
- `folders`: known install folders.
- `knownBadSha256`: fingerprints of exact cheat builds, to catch renamed copies.

## Antivirus
Lucid has no packing, obfuscation or network code, and detection rules that describe malware commands are stored encoded, so antivirus engines don't mistake the rule text for malware. A test fails the build if that text ever appears in plain form. If an engine still flags a release, report it as a false positive (Microsoft: <https://www.microsoft.com/wdsi/filesubmission>) rather than hiding it.

## License
MIT. See [LICENSE](LICENSE).
