# Site Security & Anomaly Scanner

A lightweight, self-contained WordPress security, malware forensics, database optimization, and runtime hardening plugin built for rapid incident response and long-term site protection.

---

## Key Features

### 1. Deep Malware & Locked File Scanner
- **Batch AJAX Scanning**: Indexes and scans all files in batches to prevent PHP execution timeouts on large sites.
- **Multi-Layer Signature Detection**:
  - Single-line & multi-step obfuscated `eval` / `assert` payloads (`base64_decode`, `gzinflate`, `gzuncompress`, `str_rot13`, `pack("H*", ...)`).
  - **Blockchain-C2 / EtherHiding** detection (`eth_call` against BSC/BNB RPC endpoints).
  - **ClickFix / JS Loaders** (`atob` + `String.fromCharCode` + dynamic `<script>` injection, `cf-boot`, `cf-hs`, `new Function(atob(...))`) across `.js`, `.php`, `.html`, `.htm`, and `.svg` files.
  - Webshells (`FilesMan`, `WSO`, `c99`, `r57`, `b374k`, `IndoXploit`, `Alfa-Team`), superglobal RCE, remote droppers, `.ico`/`.png` PHP includes, hidden admin creation inside themes/`mu-plugins`, and PHP tags embedded in `.svg` files.
  - Suspicious `.htaccess` rules (`auto_prepend_file`, `allow_url_include`, `SetHandler application/x-httpd-php`, external redirects).
- **Executable & Locked File Checks**: Flags scripts inside `uploads/`, `cache/`, and backups, hidden/double-extension PHP files, and non-executable/locked files (`chmod 0000` / SiteGround quarantine).
- **Safe Quarantine & Code Inspector**: Inspect suspicious files in a read-only modal, move them to protected quarantine (`wp-content/vss-quarantine/`), restore, or permanently delete them.

### 2. WordPress Core Integrity & File Integrity Monitoring (FIM)
- **Official Core Checksums**: Verifies `wp-admin/`, `wp-includes/`, and root files against `api.wordpress.org` MD5 checksums and detects unknown files in core directories.
- **Drop-ins & MU-Plugins**: Lists and inspects `wp-content/` drop-ins and `wp-content/mu-plugins/`.
- **SHA-256 FIM Baseline**: Capture a clean SHA-256 baseline of critical files (`wp-config.php`, `.htaccess`, `index.php`, active theme `functions.php` / `header.php` / `footer.php` / `index.php`, and `mu-plugins/*.php`) and detect any modified, missing, or newly added files.

### 3. Full-Database Forensics & Optimization
- **Full-DB Injection Sweep**:
  - Scans `wp_posts`, `wp_postmeta`, `wp_comments`, `wp_options` (`ihaf_insert_header`, `ihaf_insert_footer`, `ihaf_insert_body`, `hefo`, `cf_cdn_*` transients), and popular snippet plugin tables (`wp_snippets`, `wp_hfcm_scripts`, `wp_wpcb_snippets`).
  - Performs a dynamic sweep across all remaining database tables for injected `<script>`, `<iframe>`, `eval(`, `atob(`, `fromCharCode`, and obfuscated payloads.
  - **One-Click DB Row Inspector**: View flagged database payloads directly in a read-only modal without opening phpMyAdmin.
- **Account, Cron & Log Audits**: Reviews privileged users (`administrator` / `editor`), hidden admin capabilities, `WP-Cron` hooks, SiteGround Security logs (`sgs_log_events`), internal activity logs, and disk logs.
- **Database & Optimize Tab**: Displays live database size, reclaimable overhead, and lets you clean post revisions, auto-drafts, trashed posts, spam/trashed comments, expired transients, orphaned postmeta, and run `OPTIMIZE TABLE` across all tables.

### 4. Security Posture Audit & JSON Export
- Computes an overall **Security Score (0–100)** across 10 hardening & hygiene checks (`DISALLOW_FILE_EDIT`, `WP_DEBUG_DISPLAY`, table prefix, PHP version, HTTPS, `uploads/.htaccess`, risky plugins, outdated extensions, XML-RPC, `wp-config.php` permissions).
- Export complete scan reports as formatted **JSON**.

### 5. Runtime Hardening & Handoff Controls
Configure all protections from **Security Scan → Hardening & Settings**:
- **Code & Plugin Locks**:
  - Block Theme/Plugin file editing in Admin (`DISALLOW_FILE_EDIT`).
  - Lock Plugin & Theme install, update, and delete in Admin (`block_plugin_mods`).
  - **Self-Plugin Protection**: Hide Deactivate/Delete actions for `Site Security & Anomaly Scanner` from non-owner accounts (`owner_email`).
- **Login & Endpoint Protection**:
  - **Login Brute-Force Protection**: Locks out IPs for 15 minutes after 5 consecutive failed login attempts.
  - **Login CAPTCHA**: Native integration for **Cloudflare Turnstile** or **Google reCAPTCHA v2** on `wp-login.php`.
  - Disable XML-RPC, block REST API user enumeration, block `?author=N` enumeration, block PHP execution in `wp-content/uploads/.htaccess`, and hide WP version / add security headers.
- **Automated Daily Scan & Email Alerts**: Schedules a daily `WP-Cron` check for FIM changes, user anomalies, and DB injections, sending alerts to your configured email.
- **Clean Admin UI**: Optional toggles to hide WordPress core/plugin/theme update notices and third-party plugin promo/upsell nags.
- **Multilingual (i18n)**: Supports English (`en_US`) and Vietnamese (`vi`) with an in-plugin language switcher.

---

## Requirements

- **WordPress**: 5.8 or higher
- **PHP**: 7.4 or higher (tested on PHP 8.2 / 8.3)

## Installation & Recommended Handoff Workflow

1. Upload the `Sercurity-scan` folder to `wp-content/plugins/` (or install via **Plugins → Add New → Upload Plugin**).
2. Activate **Site Security & Anomaly Scanner** in **WP Admin → Plugins**.
3. Open **Security Scan → Hardening & Settings**:
   - Click **Save Clean File Baseline (FIM)** once the site is verified clean.
   - Enable your desired hardening toggles (e.g., *Block File Edit*, *Lock Plugin/Theme Install*, *Login Brute-Force Protection*, *Daily Automated Security Scan*, and *Lock Security Scan Plugin* with your `Owner Email`).
   - Click **Save Settings**.
4. Run **Run Full Scan** to establish your clean baseline report.
