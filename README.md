# Site Security & Anomaly Scanner

A lightweight, self-contained WordPress security scanner, malware forensics toolkit, anti-spam shield, and runtime hardening suite built for rapid incident response and clean client handoffs.

From your `wp-content/plugins/` directory:

```bash
git clone https://github.com/Duc-nam-enzo1203/Sercurity-scan.git
```

Activate **Site Security & Anomaly Scanner** in **WP Admin → Plugins**, then open **Security Scan** to run a full baseline scan.

Works on WordPress `5.8+` and PHP `7.4+` (tested on PHP `8.2` / `8.3`), with built-in English (`en_US`) and Vietnamese (`vi`) localization.

---

## Why

WordPress sites don't just get hit by one thing. A single compromised site often carries obfuscated webshells, SiteGround-locked (`chmod 0000`) files, injected `wp_options` snippets, hidden admin accounts, and thousands of automated casino/pharma spam comments—while bloated security plugins slow down the admin or get deactivated by clients.

- **Zero-timeout scanning.** Files are indexed and scanned in AJAX batches so large sites don't hit PHP `max_execution_time`.
- **Full-stack forensics.** Inspects files, WordPress Core checksums, Drop-ins, MU-Plugins, `WP-Cron`, `wp_options`, snippet plugin tables, and every remaining database table in one pass.
- **Built-in Anti-Spam.** Stops comment and registration bots before they bloat `wp_comments`, without external SaaS fees or API lock-in.
- **Client-proof handoff.** Lock file editing, block plugin/theme installs, capture a SHA-256 baseline (FIM), and prevent non-owner accounts from deactivating this plugin.

---

## Core Modules

| Module | What it does |
|---|---|
| **Malware & File Anomalies** | Batch-scans PHP, JS, HTML, SVG, and `.htaccess` files for obfuscated `eval`/`assert`, EtherHiding (`eth_call`), ClickFix JS loaders, webshells (`FilesMan`, `WSO`, `c99`, `b374k`, `Alfa-Team`), scripts in `uploads/`, and `chmod 0000` locked files. |
| **Core Integrity & FIM** | Verifies `wp-admin/`, `wp-includes/`, and root files against official `api.wordpress.org` MD5 checksums; tracks SHA-256 baselines for critical files (`wp-config.php`, `.htaccess`, active theme, `mu-plugins/`). |
| **Historical Forensics** | Audits privileged users, `WP-Cron` hooks, `wp_options` (`ihaf_*`, `hefo`, `cf_cdn_*`), snippet tables (`wp_snippets`, `wp_hfcm_scripts`, `wp_wpcb_snippets`), and sweeps all DB tables for `<script>`/`<iframe>`/`eval(` injections. |
| **Anti-Spam Protection** | Blocks comment & registration bots using invisible honeypots, signed speed-check tokens (page-cache safe), author URL removal, link limits, casino/pharma keyword filtering, IP flood rate limiting, REST API comment blocking, and Turnstile/reCAPTCHA. |
| **Security Audit** | Calculates a **0–100 Security Score** across 11 checks (`DISALLOW_FILE_EDIT`, `WP_DEBUG_DISPLAY`, DB prefix, PHP version, HTTPS, `uploads/.htaccess`, risky plugins, outdated extensions, XML-RPC, `wp-config.php` perms, and Anti-Spam). |
| **Database & Optimize** | Reports live DB size and reclaimable overhead; cleans post revisions, auto-drafts, trashed posts, spam/trashed comments, expired transients, orphaned `postmeta`, and runs `OPTIMIZE TABLE`. |
| **Quarantine** | Read-only code inspector modal and protected quarantine (`wp-content/vss-quarantine/`) with one-click restore or permanent delete. |

---

## Runtime Hardening & Anti-Spam Controls

All protections are toggled from **Security Scan → Hardening & Settings**:

### Hardening & Access Control
- **Code & Extension Locks**: Disable Theme/Plugin file editing (`DISALLOW_FILE_EDIT`), block Plugin/Theme install, update, and delete (`block_plugin_mods`), and lock **Security Scan** deactivation/deletion to a single `Owner Email`.
- **Login & Endpoint Defense**: 5-attempt / 15-minute IP brute-force lockout, **Cloudflare Turnstile** / **Google reCAPTCHA v2** on `wp-login.php`, XML-RPC disablement, REST `/wp/v2/users` & `?author=N` enumeration blocking, `uploads/.htaccess` PHP execution block, and security headers.
- **Reverse-Proxy IP Support**: Optional `trust_proxy_headers` toggle to resolve real visitor IPs from `CF-Connecting-IP` and `X-Forwarded-For` behind Cloudflare or load balancers.
- **Daily Automated Scan**: `WP-Cron` daily check for FIM changes, user anomalies, and DB injections with email alerts.
- **Clean Admin UI**: Optional toggles to suppress update nags and third-party promo banners, plus an in-plugin `Auto / English / Tiếng Việt` switcher.

### Anti-Spam Shield
- **Action Modes**: Reject spam immediately (`HTTP 403`, keeps `wp_comments` clean) or mark as `Spam` for review.
- **Multi-Signal Detection**: Honeypot field, HMAC-signed submission speed check (compatible with full-page caching), Website field removal + hidden `comment_author_url` trap, configurable max links (`0–3` or unlimited), built-in gambling/casino/pharma/crypto filter + custom keywords, pingback/trackback blocking, unauthenticated `POST /wp/v2/comments` blocking, and optional site-wide comment disablement.

---

## Recommended Handoff Workflow

1. **Install & Activate** in `wp-content/plugins/Sercurity-scan/` (or upload a ZIP via **Plugins → Add New**).
2. **Run Full Scan** to verify the site is clean and inspect any flagged files or database rows.
3. **Clean Database** in **Database & Optimize** to remove existing spam comments, revisions, and overhead.
4. **Configure Hardening & Anti-Spam** in **Hardening & Settings**:
   - Click **Save Clean File Baseline (FIM)**.
   - Enable **Comment Anti-Spam Protection**, **Login Brute-Force Protection**, **Block File Edit**, **Block PHP in uploads/**, and **Daily Automated Security Scan**.
   - Set your **Owner Email** and enable **Lock Security Scan Plugin**.
   - Click **Save Settings**.

---

## Architecture

```text
Sercurity-scan/
├── security-scan.php                 # Plugin bootstrap, locale filter, activation hook
├── includes/
│   ├── class-vss-admin.php           # Admin UI, AJAX endpoints, relative URLs, JS i18n
│   ├── class-vss-antispam.php        # Comment, pingback, REST & registration anti-spam
│   ├── class-vss-core-integrity.php  # WP.org MD5 checksums, Drop-ins, MU-Plugins, SHA-256 FIM
│   ├── class-vss-file-scanner.php    # Batched malware, EtherHiding, ClickFix & chmod 0000 scanner
│   ├── class-vss-forensics.php       # Users, WP-Cron, DB injection sweep & DB optimizer
│   ├── class-vss-hardening.php       # Runtime locks, CAPTCHA, proxy IP, cron & activity log
│   ├── class-vss-quarantine.php      # Safe file inspection, quarantine, restore & delete
│   └── class-vss-security-audit.php  # 11-point security posture scoring
├── assets/
│   ├── admin.css                     # Admin dashboard styles
│   └── admin.js                      # Batched scan runner, modals & settings UI
└── languages/
    ├── vss-security-scan.pot         # Translation template
    ├── vss-security-scan-vi.po       # Vietnamese translation source
    └── vss-security-scan-vi.mo       # Compiled Vietnamese translation
```

## Requirements

- **WordPress**: `5.8` or higher
- **PHP**: `7.4` or higher (tested on `8.2` / `8.3`)
