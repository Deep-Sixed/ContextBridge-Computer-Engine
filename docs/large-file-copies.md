# Limits of `copy_file` with very large files

Status: **recorded, not fixed.** Found by reading the code while designing
[backup-transfer-design.md](backup-transfer-design.md). **None of this has been tested with a large file**, and no
drive's speed was measured. These limits apply to ordinary files, not only disk images.

| Limit | Where | Possible effect |
|---|---|---|
| `file_checksum` and `upload_commit` hash a whole file inside one call. The gateway waits 660 s by default for a call to an agent (`agents.call_timeout_seconds`, up to 86400) | `transfer.py`, `remote/hub.py` | A 200 GB file needs about 300 MB/s sustained to be hashed in time. A slower drive would fail the copy |
| A copy between two folders of one computer goes through the gateway as base64 chunks of 1 MiB. Direct transfer needs two different devices and is off by default | `copyjobs.py`, `direct.py` | The data crosses the network twice |
| Copy jobs are kept in the gateway's memory | `copyjobs.py` | A gateway restart forgets the job |
| A destination is known by its path only | `copyjobs.py`, `transfer.py` | After a drive reconnects, another drive under the same letter is accepted |

## To confirm

Each needs the owner's approval to run, on test data:

1. Time `file_checksum` on a file of known size on an internal disk and on a USB drive, and from that work out
   the largest file each can hash within the timeout.
2. Copy a file above that size and record where it fails.
3. Restart the gateway during a copy and record what can still be resumed.
