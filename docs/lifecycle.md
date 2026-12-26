# Lifecycle

What each fact about a secret or a request's answer means, when it becomes true, and what it does not say.

| Fact | True from | Shown by | Does not mean |
|---|---|---|---|
| Submitted | The server accepted an answer's encrypted metadata | `request.answered`, `answered_at` | The answer's file is uploaded, or the answer can be opened |
| Ready | A text answer was accepted, or a file answer's upload was completed for the first time | request state `answered`, `request.ready` (opt-in), the notification email | The event or email was delivered |
| Opened | The server recorded the open, just before it sends the encrypted metadata | state `opened` (one-time), `open_count`, `secret.opened`, `request.opened` | The response arrived, or anyone decrypted, read or saved it |
| Transferred | The server sent the last byte of the encrypted file | nothing | The recipient's device stored the file |
| Disposed | The server removed the encrypted files, or found none | nothing | Backups, logs or a recipient's copies are erased |

## Request answers

| Step | Request state | Audit log and webhook | Email, if asked for |
|---|---|---|---|
| Text answer accepted | `answered` | `request.answered`, then `request.ready` | sent |
| File answer accepted, upload pending | `open` | `request.answered` | |
| Pending or abandoned file answer replaced | as for the new answer | `request.answered` again | as for the new answer |
| File upload completed | `answered` | `request.ready` | sent |
| Completion repeated | unchanged | | |
| Upload abandoned (1 hour) | `open` | | |
| Request burned or expired before the answer is ready | `burned` or `expired` | `request.burned` or `request.expired` | never sent |

- `request.answered` counts submissions, so one request can have several. `answered_at` is when the current answer was submitted, not when it became ready; status shows it once the answer is ready.
- `request.ready` is off by default. Turn it on with `--request-ready-events`. It has the same fields as `request.answered`. The email doesn't depend on this flag.
- An answer becomes ready at most once per request. The email address is taken and cleared in the same transaction, so a repeated completion can't queue a second email. The email is queued at most once; that doesn't guarantee one delivery.
- Delivery is separate: after that transaction, events go to the audit log, and webhooks and emails to in-memory queues. Written audit lines persist where the log is kept; the queues do not survive a crash or restart. A crash before the audit write can lose that line too. An attempt whose outcome is unclear, such as a connection lost before the receiver's answer arrives, is retried, so a webhook event or an email can arrive more than once. Request status is authoritative.

## Expiry

Creating a secret or a request returns `expires_at` (RFC 3339, UTC, whole seconds), the same value its status shows. The time starts when the server accepts the create, before any file upload.
