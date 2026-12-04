# Lucid threat model

Lucid is open source, so assume cheaters can read every rule. That's fine: the checks rely on records Windows keeps by itself, and erasing them leaves a bigger trace than the cheat did. Every known bypass is listed with the trace it leaves and what catches it. **Process** means it's covered by how staff run the check (see [STAFF-GUIDE.md](STAFF-GUIDE.md)), because no software on the player's PC can fully cover it.

Coverage: **Strong** = caught in normal cases. **Partial** = caught often, or flagged for review. **Process** = staff procedure. **None** = out of reach for a PC check.

## Hiding the cheat

| Bypass | Trace it leaves | Coverage |
|---|---|---|
| Delete the cheat before the check | Drive change log (USN), Recycle Bin, Prefetch, BAM, ShimCache, PCA launch log, Defender's log, crash reports | Strong |
| Rename the cheat | Same fingerprint; executor folders; file sets; executor-only script functions; download source | Strong |
| Brand-new or private cheat | Unsigned packed program run from a personal folder during a game, then deleted; Roblox anti-cheat kick | Partial |
| Name it after a Windows program | BAM records the real path | Strong |
| Run it from PowerShell (`irm site \| iex`) | PowerShell history and logs | Strong for known sites, otherwise flagged to ask |
| Hide it in a file stream (`notes.txt:loader.exe`) | BAM records the stream path | Strong |
| Run it from a USB stick, virtual disk or RAM disk | BAM path on a drive that isn't connected now | Partial |
| Use another Windows account | Every account is read | Strong |
| Rename it with look-alike or invisible characters (a Cyrillic "а", a zero-width space, right-to-left override) | Names are read with those characters folded back to plain letters; the disguised name itself is flagged | Strong |
| Rename it to look like a picture or text file (`cheat.png`) and run it | BAM and Prefetch record it running as a program | Strong |
| Keep it on a hidden partition with no drive letter | BAM records the letterless volume path; hidden partitions are listed | Strong |
| Launch it from a scheduled task | Task files are read for cheat names and for programs started from Downloads, Desktop, Documents or Temp | Strong |
| Inject a DLL into Roblox | Files loaded into a running Roblox that aren't Roblox, Windows, an installed program, a known overlay or signed | Strong while Roblox is open |
| Load a kernel cheat with a vulnerable signed driver (kdmapper and similar) | The driver's service install, even after it's deleted | Strong |
| Paid loader with a renamed, repacked file | The licence-login library inside it; packed, unsigned, overlay and online traits | Strong for most paid loaders |

## Wiping or switching off the records

| Bypass | Trace it leaves | Coverage |
|---|---|---|
| Clear event logs | Log-cleared events, short logs | Strong |
| Delete the drive change log | Change log newer than Windows | Strong |
| Delete Amcache, the PCA log, PowerShell history, SRUM or event log files | Their deletion is in the drive change log | Strong |
| Wipe Prefetch or Roblox logs | Bulk deletions; Roblox ran with no log covering it | Strong |
| Wipe UserAssist | An account used for weeks with almost no program history | Partial |
| Switch off BAM, event logging, SysMain, PCA or app-launch tracking before cheating | The service or setting is off | Strong (shown for review, since some tweak guides do it too) |
| Turn records off by policy (PCA, recent files) | The policy values | Strong |
| Pause the recording service without stopping it | Lucid checks that Windows recorded Lucid itself running; if not, recording was paused | Strong |
| Lock a folder's permissions so a checker can't read it | Folders in the profile that even an administrator can't open | Strong |
| Change the PC clock | Time-changed event | Strong |
| Turn off Windows Security or add exclusions | Defender events, exclusions | Strong |
| Reset Windows | Install date, new account | Strong (shows the reset; what was there before is gone) |

## Beating the check itself

| Bypass | Trace it leaves | Coverage |
|---|---|---|
| Modified Lucid that hides findings | Different SHA-256. A modified build can lie about its own fingerprint, so staff check it with `certutil` from outside | Process |
| Inject code into Lucid to hide results | Unknown module loaded into Lucid's process (checked before and after the scan) | Strong for normal injection |
| Run Lucid inside a sandbox | Sandbox DLL in Lucid's process | Strong |
| Attach a debugger | Debugger attached | Strong |
| Run the check in a VM | VM hardware and drivers | Strong |
| Cheat on a second Windows install, check on the clean one | Another drive with its own Windows | Strong for installs on visible drives |
| Run the check on a different PC | Different PC ID | Strong if staff note PC IDs |
| Edit the report text | The report code no longer matches the one on screen | Strong if staff read the code live |
| Paste an old report | Wrong session code | Process |
| Kernel-level rootkit that hides files from all of Windows | Usually its driver load (service install event) | Partial |
| Cheat only between checks | Nothing, if the PC is spotless | Process (random rechecks, VODs) |

## Out of reach for any PC check

| Bypass | What to use instead |
|---|---|
| Cheat on a second PC (capture card colorbot) | VOD review, a video of the desk and the back of the PC |
| Custom-firmware DMA card that copies a real device | VOD review. Lucid still flags common DMA cards and driverless PCIe devices |

## About the rumoured bypass
A bypass is said to exist but hasn't been shown. Whatever it is, it has to do one of the things above: hide the cheat, wipe or stop the records, or fool the checker. Each leaves a trace listed here. If one gets through, add a regression test for what it actually leaves on a PC.

## Keeping this current
- Every missed cheat or bypass gets a regression test in `tests/PCCheck.Tests`.
- Names are the weakest signal. Prefer fingerprints, file sets, folder layouts and behaviour.
- Every build is scanned with Microsoft Defender before release, and the safety tests must pass.
