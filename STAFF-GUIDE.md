# Staff guide: running a check that can't be faked

Lucid finds what's on the PC. These steps make sure it's the player's real PC, the real app and the real result. Software alone can't do that part.

## Before the check
1. Get on a **live screenshare** of the player's whole screen.
2. Have them download Lucid from the official page while you watch. Don't accept a copy they already had.
3. **Check the download is real.** Have them open Command Prompt in their Downloads folder and run:
   ```
   certutil -hashfile Lucid.exe SHA256
   ```
   The result must match the SHA-256 on the release page. This is checked by Windows, not by Lucid, so a modified copy can't fake it.
4. They run `Lucid.exe` and click **Yes** for admin. A check without admin is incomplete.
5. **Say a session code out loud** (any 6 letters and numbers, like `K7Q2XM`). They type it into the Session code box. It's printed on the report, so an old report can't be passed off as today's.

## While it runs
6. Watch the whole check (about 2 minutes). If they switch windows, minimize it or close it early, start over.

## On their screen, at the end
7. **Report code** (top right of the result, like `4C1E-9A07`): write it down. It's made from everything in the report, so if the text they paste has a different code, it was edited.
8. **Session code:** the one you said.
9. **Version:** the newest one.
10. **Admin: Yes.**
11. **PC ID:** write it down. If it changes between checks, ask why (a different PC, new hardware or a VM).

## Reading the result
- **Cleanup right before this check** (amber banner): records wiped in the 24 hours before. Ask why, and recheck in a few days.
- **Flagged:** a cheat was found, ran, was deleted, or is hidden from antivirus. Key evidence lists the strongest first, with a suggested next step for each.
- **Needs review:** no named cheat, but something to ask about, like wiped or switched-off records, a second Windows install, or a tampered check.
- **Clean:** nothing found. Strong evidence, not a guarantee.

Several pieces of evidence that agree are much stronger than one. A single name match could be a coincidence, so ask.

## Tampering findings
- **Check tampered with** (sandbox, injected file, debugger): the result can't be trusted. Ask for a new check after a restart.
- **Records switched off**: Windows' program records were turned off. Some "FPS boost" guides do this too, so ask when and why.
- **Program history was wiped**: an account in use for weeks with almost no history. Cleaners and bypass scripts do this.
- **Another copy of Windows**: ask which one they play on, and check that one too.

## When to escalate
- They refuse a screenshare, or the pasted report code doesn't match: treat it as a failed check.
- A clean result but gameplay still looks wrong: do a **VOD review**, and for high-stakes cases ask for a short video of the desk and the back of the PC (second PC, capture card, DMA card).

## Never
- Never ask a player to turn off antivirus or add an exclusion. Lucid never needs it.
- Never accept Lucid from anywhere but the official page or GitHub Releases.
