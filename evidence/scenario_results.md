# Security Scenario Results

## S1 - Unauthorized document access

**Steps taken**
- Registered controlled accounts s1_owner_1a3fd8ed6a (A) and s1_other_3535bf7347 (B).
- A uploaded a private document (id 74).
- B requested the document download endpoint directly with A's id.

**Expected result**
B receives HTTP 404 and no document content.

**Actual result**
HTTP 404; generic 404 body: True.

## S2 - Identifier manipulation

**Steps taken**
- B owned document id 76; A owned document id 75.
- B substituted A's id in download, delete, share, replace and revoke requests.
- All POST requests carried B's valid CSRF token.

**Expected result**
Every substituted-id request is refused with HTTP 404.

**Actual result**
Statuses: download=404, delete=404, share=404, replace=404, revoke=404.

## S3 - Storage exposure

**Steps taken**
- Uploaded a file named S3_Project_Budget_2026.txt with a controlled plaintext marker.
- Read the stored .bin blob and the documents table row directly.
- Searched the raw blob for the plaintext and filename-derived markers.

**Expected result**
The blob contains neither the plaintext marker nor filename-derived content.

**Actual result**
Blob length=61; plaintext absent=True; filename-derived markers absent=True.

## S4 - Document modification

**Steps taken**
- Flipped a byte in the stored blob for document id 78.
- Requested a download of the modified document.
- Queried the audit log for integrity_failure entries for that document.

**Expected result**
Download is refused with HTTP 500 and an integrity_failure entry is recorded.

**Actual result**
HTTP 500; integrity_failure rows=1; integrity message shown=True.

## S5 - Privilege misuse

**Steps taken**
- Owner s5_owner_2b9ffa3030 shared document 79 with viewer s5_viewer_c22d7a48fc and editor s5_editor_2844e89473.
- Viewer attempted share, replace, delete and revoke.
- Editor attempted share, revoke and delete.

**Expected result**
All role-inappropriate actions are refused with HTTP 404.

**Actual result**
Statuses: viewer_share=404, viewer_replace=404, viewer_delete=404, viewer_revoke=404, editor_share=404, editor_revoke=404, editor_delete=404.

## S6 - Permission revocation

**Steps taken**
- B (s6_viewer_f8b693b5bd) could download document 80 while shared.
- Owner s6_owner_0cb4cf4f62 revoked B and stored B's previous wrapped DEK.
- Tried B's old DEK against the newly rotated stored blob.

**Expected result**
B gets HTTP 404 after revocation and the old DEK cannot decrypt the new blob.

**Actual result**
B before=200; after=404; blob changed=True; old DEK decrypts new blob=False.

## S7 - Audit tampering

**Steps taken**
- Modified the details field of an early audit row, then restored it.
- Deleted middle row 2 (successor 3), then restored it.
- Deleted the last row 461, then restored it.

**Expected result**
Details change breaks the chain, middle deletion breaks the chain, and last-row deletion is NOT detected (documented limitation).

**Actual result**
details tamper -> ok=False, row=1, reason=entry_hash mismatch; middle delete -> ok=False, row=3, reason=prev_hash mismatch; last delete -> ok=True; final chain ok=True.

