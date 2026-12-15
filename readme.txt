=== PressBastion ===
Contributors: pressbastion
Tags: security, firewall, malware scanner, two-factor, login security
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.9.7
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, malware scanner, vulnerability checks, two-factor login and rate limiting in one light security plugin.

== Description ==

PressBastion protects a WordPress site with a firewall, a malware scanner, vulnerability checks, two-factor login, rate limiting and one-click hardening, from one screen.

* **Firewall.** Checks each request for SQL injection, cross-site scripting, file-access and code-injection patterns. Start in learning mode, which records without blocking, then switch to blocking. Includes block and allow lists for addresses and ranges.
* **Malware scanner.** Compares WordPress and your WordPress.org plugins with the official files, reports PHP files in the uploads folder, and searches plugins, themes and uploads for known malware. Scans when you press the button, or every day or week if you choose a schedule. It reports; it changes a file only when you tell it to.
* **Vulnerability checks.** Warns when an installed plugin, theme or WordPress version has a known security hole, and names the version that fixes it. Off until you switch it on.
* **Login protection.** Lock out an address after repeated failed sign-ins, on the login page and over XML-RPC.
* **Two-factor login.** A 6-digit code from any authenticator app, asked for after the password, with one-time recovery codes. Every user can switch it on for their own account, and you can require it for the roles you choose. The secret is encrypted in the database and the QR code is drawn in your browser.
* **Rate limiting and live traffic.** Slow down or block addresses that make too many requests, and see recent requests as they happen. Both are off until you switch them on.
* **Hardening.** Disable the file editor and XML-RPC, block username discovery, hide the WordPress version, send security headers. Every switch reverses when you turn it off. Nothing is written to wp-config.php or .htaccess.
* **Activity log.** Sign-ins, lockouts, plugin changes and user changes, removed automatically after 30 days.
* **Email alerts.** Lockouts, new administrators, scan results and protections being switched off, throttled so an attack cannot flood your inbox.

Every feature in this plugin is free and works without an account or a licence key.

The plugin sends nothing to PressBastion's servers unless an administrator switches on a feature that needs them, or enters a licence key. The malware scanner contacts WordPress.org to fetch official checksums. All of this is described under "External services" below.

An optional PressBastion Pro licence key connects the site to services that run on PressBastion's servers: firewall rules and malware signatures on the day they are released, a shared blocklist of attacking addresses, and an off-site copy of the activity log. A key does not unlock code in the plugin.

== External services ==

This plugin can connect to two external services: WordPress.org, and PressBastion's own service at pressbastion.com. Service provided by PressBastion: [terms](https://pressbastion.com/terms.html), [privacy notice](https://pressbastion.com/privacy.html).

= WordPress.org (malware scanner) =

When a malware scan runs, by pressing "Scan now" or on a schedule you have chosen, the scanner fetches official checksums so it can tell whether files have been changed.

* From api.wordpress.org: the checksums for WordPress itself. Sent: your WordPress version and language.
* From downloads.wordpress.org: the checksums for each installed plugin. Sent: each plugin's folder name and version.

File names and file contents are never sent. Automatic scans are off until you choose a schedule on the Scanner screen, so nothing is fetched until you start a scan or choose one. WordPress.org [privacy policy](https://wordpress.org/about/privacy/).

= pressbastion.com: rule updates (off by default) =

Switched on with Firewall > "Turn rule updates on", or by entering a licence key. Once a day the plugin sends this site's address, the plugin version, the WordPress version, and whether the plugin's own files match the signed release ("original" or "modified"), and receives firewall rules and malware signatures. These are regular-expression patterns, not code, and each download is checked against a signature before it is used.

= pressbastion.com: vulnerability checks (off by default) =

Switched on with Scanner > "Turn vulnerability checks on". Once a day and after updates, the plugin sends the folder names and versions of your installed plugins and themes, your WordPress version and this site's address, and receives the ones with known vulnerabilities. The list is used to answer and is not stored. The vulnerability data comes from [WPVulnerability.com](https://www.wpvulnerability.com/); your site does not contact it.

= pressbastion.com: licence key (only if you enter one) =

When an administrator enters a Pro licence key on the PressBastion > Pro screen, the plugin sends the key, this site's address, the plugin version and the WordPress version: once when the key is activated, once a day to check the licence, and once when the key is removed. This confirms the licence is valid for this site and counts the sites using it.

= pressbastion.com: attack reports (off by default, needs a licence) =

Switched on with Pro > "Report attackers to the PressBastion blocklist". Once an hour the plugin sends the IP addresses this site locked out or blocked, with a count of each. These are the addresses of visitors whose requests were blocked as attacks. PressBastion uses them to build the blocklist shared by Pro sites.

= pressbastion.com: off-site activity log (off by default, needs a licence) =

Switched on with Pro > "Keep an off-site copy of the activity log". Once an hour the plugin sends the activity-log entries written since you switched this on, which include usernames and IP addresses. Entries written before that, or while it was off, are never sent. Entries are kept in your PressBastion account for 90 days so that the record survives a break-in.

== Installation ==

1. Upload the plugin and activate it.
2. Open PressBastion in the admin menu.
3. Press "Switch on recommended protections".

== Frequently Asked Questions ==

= I am locked out of my own site. =

Add this line to wp-config.php, sign in, then remove it:

`define( 'PRESSBASTION_DISABLE_LOGIN_PROTECTION', true );`

= Rate limiting is refusing real visitors. =

Raise the limits on PressBastion > Traffic, or add the address to the firewall's allow list. If you cannot reach the admin area, add this line to wp-config.php:

`define( 'PRESSBASTION_DISABLE_RATE_LIMIT', true );`

= Someone lost their phone and cannot enter a two-factor code. =

They can sign in with one of their recovery codes. Otherwise an administrator opens PressBastion > Two-factor and presses Reset next to their name; they then sign in with their password and set up again. If it is your own account and you have no recovery codes, add this line to wp-config.php, sign in, set up again, then remove it:

`define( 'PRESSBASTION_DISABLE_TWO_FACTOR', true );`

= Which authenticator apps work? =

Any app that makes standard 6-digit time-based codes, including Google Authenticator, Microsoft Authenticator, Authy, 1Password and Bitwarden.

= An app or script that signs in with a password stopped working after I switched two-factor on. =

Programs cannot enter a code. Create an application password for them under Users > Profile and use that instead.

= I changed the security keys in wp-config.php and app codes stopped working. =

Two-factor secrets are encrypted with a key taken from those security keys. After changing them, each person signs in with a recovery code, turns two-factor off and sets it up again, or an administrator resets them. To avoid this, define PRESSBASTION_KEY in wp-config.php as a random string of 32 characters or more before anyone sets up two-factor, and leave it unchanged.

= My site is behind a proxy or CDN. =

Open PressBastion > Settings > Visitor addresses, choose the header your proxy sends, and list the proxy's addresses. The header is only believed when the connection comes from one of them.

= The firewall is blocking something it should not. =

Switch the rule off on the Firewall tab, or set the mode to Learning. If you cannot reach the dashboard, add this line to wp-config.php:

`define( 'PRESSBASTION_DISABLE_FIREWALL', true );`

= Where is the source for the admin interface? =

In `admin/src`. Build it with `npm install && npm run build`.

== Changelog ==

= 0.9.7 =
* Automatic scans are now off until you choose a schedule.
* The off-site log copy only sends entries written after you switch it on.
* The release signature is now stored in manifest-signature.txt.

= 0.9.6 =
* Database queries now pass table names through the WordPress identifier placeholder.

= 0.9.5 =
* Attack reports and vulnerability checks are now off until you switch them on, with or without a licence key.
* A missing signed file list is now reported as a modified plugin.
* On multisite, only network administrators can run scans and delete files.

= 0.9.4 =
* Plugin header tidied for the WordPress.org directory. No change to how the plugin works.

= 0.9.3 =
* The plugin no longer checks the licence itself before applying the shared blocklist: it applies whatever the service last sent.

= 0.9.2 =
* Sites without a licence see what Pro adds: a card on the dashboard that can be hidden, and a short note beside the features Pro improves. Nothing is shown outside PressBastion's own screens.

= 0.9.1 =
* Tidying from the WordPress.org Plugin Check tool.

= 0.9.0 =
* Rate limiting: slow down or block addresses that make too many requests, or ask for too many missing pages, in a minute. Signed-in editors, allow-listed addresses and verified search engines are never limited. Off until you switch it on.
* Live traffic: see recent requests as they happen and block an address in one click. Kept for a day in your own database; off until you switch it on.

= 0.8.0 =
* Vulnerability checks: warns when an installed plugin, theme or WordPress version has a known security hole and tells you which version fixes it. Off until you switch it on.
* Scanner: plugins from WordPress.org are compared with the copies published there, so a tampered plugin file is reported even when no malware signature matches.

= 0.7.1 =
* Scanner: no longer reports wp-includes/version.php as changed on sites whose language differs from the build WordPress was installed from.

= 0.7.0 =
* Malware scanner: compares WordPress with the official files, reports PHP files in the uploads folder, and searches plugins, themes and uploads for known malware. Runs every week by default, emails you if it finds something, and can ignore or delete a file when you say so.
* Rule updates now also deliver malware signatures: live with a Pro licence, 30 days later for free sites that switch updates on.

= 0.6.0 =
* Pro: sites report the addresses that attack them, and an address reported by several unrelated customers is blocked for all Pro sites.
* Pro: off-site copy of the activity log, kept in your PressBastion account for 90 days. Off until you switch it on.

= 0.5.0 =
* Rule updates: extra firewall rules downloaded from PressBastion once a day. Live with a Pro licence; 30 days later for free sites that switch it on.
* Pro: a shared blocklist of attacking addresses.
* Tamper check: the plugin verifies its own files against a signed list every day and warns you if any have changed.

= 0.4.0 =
* Pro licence screen: activate a key, see the plan, sites used and renewal date, check it, or remove it from the site.
* Licence answers are verified with a built-in public key; forged or replayed answers are ignored.
* A short outage of the licence server does not switch Pro off.

= 0.3.0 =
* Two-factor login with authenticator apps and recovery codes.
* Two-factor can be required by role, and reset by an administrator.
* Users > Two-factor login screen for every signed-in person.
* The protection score now counts administrators without two-factor login.

= 0.2.0 =
* Firewall with learning and blocking modes, 13 core rules, and a log of flagged requests.
* Address block and allow lists, with IPv4 and IPv6 ranges.
* Proxy-aware visitor addresses with a trusted proxy list.
* Email alerts.

= 0.1.0 =
* First development release: hardening, login protection, activity log.
