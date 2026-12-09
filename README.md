# randugunting.my.id

Static site for randugunting.my.id, hosted on GitHub Pages.

## /2fa — 2FA code generator

A client-side TOTP (authenticator) code generator:

- Paste a Base32 secret, an `otpauth://` link, or a full account line
  (`email----password----SECRET`); only the secret is used.
- The 6-digit code is calculated locally in the browser with WebCrypto
  (HMAC-SHA1, 30-second period). Nothing is uploaded or stored.
- Strict Content-Security-Policy, no external resources, no analytics.

Live at https://randugunting.my.id/2fa/
