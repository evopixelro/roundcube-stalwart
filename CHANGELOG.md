# Changelog

## 1.1.6 - 2026-12-21

- Support external OpenID Connect sessions and scoped application passwords ([#1](https://github.com/evopixelro/roundcube-stalwart/pull/1) by @marc0777).
- Add Stalwart 1.x embedded login while retaining the 0.16 authorization flow.
- Configure server versions and application password permissions per IMAP server.
- Handle version-specific alias, masked email and public key properties.
- Extend compatibility checks for Roundcube 1.6 and 1.7, including OAuth token renewal.

## 1.1.4 - 2026-11-25

- Update the password-session test adapter for the OAuth cache and HTTP client used by Roundcube 1.7.7.
- Verify compatibility with Roundcube 1.6.22 and 1.7.7 using the offline test suites.

## 1.1.2 - 2026-10-19

- Renew embedded OAuth credentials after password changes, preserving the mailbox session and Remember me.
- Clear revoked sessions when fresh authorization fails or requires a provider redirect.
- Apply Roundcube username domain completion before embedded Stalwart login, including the TOTP step.
- Preserve the Remember me choice through embedded two-factor login.
- Support remembered embedded login on standard Roundcube with the unchanged Persistent Login plugin.
- Encrypt saved refresh credentials, bind them to their Stalwart server, and rotate remembered identifiers.
- Coordinate persistence ownership with compatible OAuth integrations to avoid duplicate handling.

## 1.1.0 - 2026-10-12

- Configure account settings and embedded login separately for each IMAP server.
- Keep unlisted servers outside the plugin and resolve settings from the authenticated mailbox.
- Bind two-factor challenges, tokens and settings forms to their original server and account.
- Retain single-server configuration and compatibility with standard Roundcube skins and APIs.
- Handle empty OTP settings, mixed credential enumeration and account-scoped resource responses from Stalwart.
- Serialize alias updates as keyed objects, including removal of the last alias.
- Validate login, account security, public keys, OAuth refresh, IMAP and SMTP against Stalwart 0.16.26.

## 1.0.6 - 2026-10-12

- Complete native login messages in all 80 language catalogs.
- Add optional native sign-in with Stalwart TOTP verification before mailbox access.
- Use PKCE and Roundcube OAuth token lifecycle for IMAP and SMTP after verification.
- Add bounded API calls, expiring encrypted challenges and login regression checks.

## 1.0.2 - 2026-10-09

- Add 78 Roundcube language catalogs with native regional and English fallbacks.
- Add automated localization checks and concise translation documentation.

## 1.0.0 - 2026-10-08

Initial release of `evopixel/stalwart`; development continues on `dev-main`.

### Corrected

- Respect the effective password driver after loading Password's local configuration.
- Document configuration precedence and development-branch installation explicitly.
- Add native plugin lifecycle checks and compatibility coverage for the beginning
  of the supported Roundcube series.
- Consolidate installation, compatibility, development and attribution documentation.

### Added

- Account-password changes using the current user's Stalwart API credentials.
- TOTP enrolment and removal, with locally generated QR codes and expiring setup sessions.
- Application-password creation, one-time secret display and revocation.
- Email-alias management for accounts with the required administrative permissions.
- Public OpenPGP/S/MIME key management and protection of the selected encryption key.
- Masked email creation, enable/disable and deletion on Stalwart Enterprise.
- Separate feature switches, all disabled by default.
- Native Roundcube settings pages, English and Romanian translations, and a 2FA
  menu entry immediately below Password when that entry is present.
- Composer installation, configuration and permission documentation, and offline checks.

### Validation and limitations

- Offline API/policy checks and browser fixtures cover Roundcube 1.6.19 and 1.7.4,
  stock Elastic and compatible custom skins, including mobile layouts.
- The API contract was checked against Stalwart 0.16.25 source. No live Stalwart
  deployment has been validated for this release; test on a staging account first.
- Ordinary users normally cannot administer aliases through the current API.
- Masked email requires Stalwart Enterprise.
- No Roundcube core, skin, Password plugin or database changes are required.
