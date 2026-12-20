# Site Security & Anomaly Scanner

A lightweight, self-contained WordPress security, malware, and historical forensics plugin built for rapid incident triage and site hardening.

## Features

- **Malware & Locked File Scanner**: Batch-scans all files via AJAX to prevent PHP timeouts, detects malware/webshell/obfuscation signatures, flags executable scripts inside `uploads/`, `cache/`, and backups, and identifies `chmod 0000` / non-executable files locked by hosting providers (e.g., SiteGround).
- **WordPress Core Integrity**: Verifies `wp-admin/`, `wp-includes/`, and root core files against official `api.wordpress.org` MD5 checksums, detects unknown files in core directories, and inspects `drop-ins` and `mu-plugins`.
- **Historical Behavioral Forensics**:
  - Audits privileged accounts (`administrator` / `editor`) and registration settings.
  - Scans `wp_posts`, `wp_postmeta`, and `wp_comments` for `<script>`, `<iframe>`, `eval()`, `atob()`, and XSS patterns.
  - Audits `wp_options` (`siteurl`, `home`, missing active plugins, oversized autoloaded options) and `WP-Cron` hooks.
  - Reads SiteGround Security logs (`sgs_log_events`) if present, plus built-in internal security activity logs.
- **Security Posture Audit**: Scores site configuration (`0–100`) across 10 hardening checks.
- **Flexible Hardening & Scan Toggles**: Enable/disable runtime protections (`DISALLOW_FILE_EDIT`, XML-RPC block, REST API user enumeration block, `?author=N` block, `uploads/.htaccess` PHP execution block, security headers, internal activity logging) and individual scan modules.
- **Safe Quarantine & JSON Export**: Inspect suspicious files in a read-only modal, quarantine/restore/delete safely, and export scan reports as JSON.
- **Multilingual (i18n)**: English (`en_US`) and Vietnamese (`vi`) included with an in-plugin language switcher.

## Installation

1. Copy the `Sercurity-scan` folder to `wp-content/plugins/`.
2. Activate **Site Security & Anomaly Scanner** in **WP Admin → Plugins**.
3. Open **Security Scan** in the WordPress admin sidebar and click **Run Full Scan**.
