# Demonstration: the VM is reset between two analyses (test T1)

**Result: passed on the real VM, 27 December 2026.** Both reports are in [results](results/): [run A](results/08_reset_run_A.html) and [run B](results/09_reset_run_B.html).

## Idea

Run A leaves two traces in Windows: a file, and an entry that starts a program at login. Run B, directly after it, looks for both. If the reset works, run B finds neither, and the base disk has not changed.

| | Sample | What it does |
|---|---|---|
| Run A | `21_reset_marker_write` | Writes `C:\TestData\RESET_MARKER.txt`, and the value `SandboxResetTest` in the user's Run key (it would start Notepad) |
| Run B | `22_reset_marker_check` | Looks for both. Creates `RESET_OK.txt` if neither exists, or `RESET_FAILED.txt` if either does |

## Results

| Item | Run A | Run B |
|---|---|---|
| Analysis number | 8 | 9 |
| Created (UTC) | 2026-12-27 20:59:20 | 2026-12-27 21:00:12 |
| Marker in the report | `RESET_MARKER.txt` added (event #2016) | **`RESET_OK.txt` added** (event #2341) |
| Run key in the report | Finding "Run key persistence" (event #1957) | None |
| Verdict | Suspicious | No threat detected |
| Test folder before the run, listing hash | `bfecb83ce95aa8fe3a0f3ad643c69f11d9514d088935b35f666695f430fb17c5` | the same: "identical" to run A |

| Base disk, hashed in full on the host | SHA-256 |
|---|---|
| When it was sealed | `434b291df424ec20d3fda4ac4c1afde5bd160369ab426126e72d7c977d0d32ce` |
| Before run A | `434b291df424ec20d3fda4ac4c1afde5bd160369ab426126e72d7c977d0d32ce` |
| After 27 runs, including A and B | `434b291df424ec20d3fda4ac4c1afde5bd160369ab426126e72d7c977d0d32ce` |

Run A really did change Windows, run B found neither change, and the base disk is the same bit for bit. The listing hash of the test folder was also the same at the start of all runs compared (8, 9, 15, 16, 22 and 35).

## Do it again

1. Shut down `win10-lite`. Build the samples (see [samples/README.md](../samples/README.md)).
2. `sha256sum /var/lib/sbx/base/win10-lite-v1.qcow2`
3. In `host`: `.venv/bin/python analyze.py ../samples/built/21_reset_marker_write.exe --timeout 60`. The report must show the new file and the Run key. Otherwise run A left nothing, and the test proves nothing.
4. `.venv/bin/python analyze.py ../samples/built/22_reset_marker_check.exe --timeout 60`
5. Hash the base again.

`RESET_FAILED.txt` would mean that something survived; the file's text says what. No new file at all means that the sample did not run to its end, which is not a pass. A different base hash puts every result since the last good hash in doubt.
