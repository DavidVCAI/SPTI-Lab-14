# Burp Suite — quick setup for the lab

## 1. Start Burp Community Edition

```bash
burpsuite
```

Choose **Temporary project** → Default settings → Start Burp.

## 2. Use Burp's embedded browser (recommended)

Open the **Proxy** tab → **Open browser**. The embedded Chromium is
already configured to route through `127.0.0.1:8080` and trusts Burp's CA,
so no system-wide proxy or certificate import is required.

If you prefer your normal browser, set the system HTTP/HTTPS proxy to
`127.0.0.1:8080` and import Burp's CA certificate from
`http://burp/cert` into the browser's trust store.

## 3. Toggle interception

- `Proxy → Intercept` → **Intercept is on / off** button.
- Default: keep it **off** while clicking around the app, **on** only at
  the moment you want to capture and modify a specific request (e.g. the
  upload POST).

## 4. Useful per-exercise notes

| Exercise        | When to enable Intercept | What to change |
|-----------------|--------------------------|----------------|
| CSRF            | Off (the bypass uses a separately hosted file) | n/a |
| File Inclusion  | Off (URL editing is enough) | n/a |
| File Upload     | **On** before clicking *Upload* | Header `Content-Type` of the file part → `image/jpeg` |
| SQL Injection   | **On** after submitting the dropdown | Body parameter `id` → injection payload |
| Blind SQLi      | **On** after submitting | Same as above |
| XSS Reflected   | Off (URL editing is enough) | n/a |
| XSS Stored      | **On** when posting a guestbook entry | Body parameter `txtName` → script payload (bypasses front-end length limit) |
| XSS DOM         | Off (URL fragment / select option) | n/a |

## 5. Sending requests to Repeater

For SQLi and any iterative work, right-click the request in
**Proxy → HTTP history** → **Send to Repeater**. In Repeater you can
modify and resend without going through the browser each time.

## 6. Decoder

URL-encode XSS-DOM payloads quickly: paste the raw payload, choose
**Encode as → URL**.

## 7. Resetting state between exercises

Some exercises (CSRF, Stored XSS, File Upload) modify persistent state
in DVWA. Use **DVWA → Setup / Reset DB** to wipe everything between
runs.
