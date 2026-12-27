# Demonstration: the VM is reset between two analyses (test T1)

> **Not done on the real VM yet.** Every value marked **TO FILL** must come from a real run. Do not fill in expected values.

## Idea

Run A leaves two traces in Windows: a file, and an entry that starts a program at login. Run B looks for both. If the reset works, run B finds neither, and the base disk has not changed.

| | Sample | What it does |
|---|---|---|
| Run A | `21_reset_marker_write` | Writes `C:\TestData\RESET_MARKER.txt`, and the value `SandboxResetTest` in the user's Run key (it would start Notepad) |
| Run B | `22_reset_marker_check` | Looks for both. Creates `RESET_OK.txt` if neither exists, or `RESET_FAILED.txt` if either does |

## Steps

1. Shut down `win10` and `win10-lite`. Build the samples (see [samples/README.md](../samples/README.md)).
2. Hash the base: `sha256sum /var/lib/sbx/base/win10-lite-v1.qcow2`
3. Scan `21_reset_marker_write.exe`. Its report must show the new file and the Run key. Otherwise run A left nothing, and the test proves nothing.
4. Scan `22_reset_marker_check.exe` directly after it.
5. Hash the base again.

## Results

| Item | Expected | Run A | Run B |
|---|---|---|---|
| Date and time (UTC) | | TO FILL | TO FILL |
| Analysis number | | TO FILL | TO FILL |
| Marker in the report | A: `RESET_MARKER.txt` added. B: `RESET_OK.txt` added | TO FILL (event #) | TO FILL (event #) |
| Run key in the report | A: finding "Run key persistence". B: none | TO FILL (event #) | TO FILL |
| Verdict | A: Suspicious. B: No threat detected | TO FILL | TO FILL |
| Base SHA-256 in the report | The same in both | TO FILL | TO FILL |
| Listing hash of the test folder | The same in both | TO FILL | TO FILL |
| Compared with the previous analysis | B: identical | | TO FILL |

| Base disk hashed on the host | SHA-256 |
|---|---|
| Before run A | TO FILL |
| After run B | TO FILL |

**Conclusion:** TO FILL (passed or failed, by whom, when).

Keep both reports (`host/data/reports/<number>/`) with this page.

## What each result would mean

- `RESET_FAILED.txt`: something survived. The file's text says which of the two. Stop scanning until it is explained.
- No new file from run B: the sample did not run to the end. This is not a pass.
- Different base hashes: the base was written to. All results since the last good hash are in doubt.
