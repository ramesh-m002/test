=== CSP Violation Monitor ===
Contributors: site-admin
Tags: security, csp, content-security-policy, reporting
Requires at least: 5.8
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later

Captures Content Security Policy violation reports, displays them in WordPress Admin, and emails an alert when reports spike.

== Installation ==
1. In WordPress Admin, go to Plugins > Add New > Upload Plugin.
2. Upload csp-violation-monitor.zip and activate it.
3. Open CSP Monitor > Settings.
4. Review the policy. Keep the header disabled initially, then enable it in Report-Only mode.
5. Review CSP Monitor reports and adjust the policy before switching to Enforce.

== Features ==
* Adds Content-Security-Policy-Report-Only or Content-Security-Policy response headers.
* Adds report-uri and Reporting-Endpoints/report-to configuration.
* Accepts legacy report-uri and Reporting API JSON payloads.
* Stores reports in a dedicated database table.
* Displays reports in a paginated admin screen.
* Sends an email alert when the configured report threshold is reached in a five-minute window.
* Automatically deletes reports older than the configured retention period.

== Important ==
A CSP policy can block scripts, styles, images, fonts, frames, and other resources when enforcement is enabled. Begin with Report-Only and test all site pages, forms, plugins, analytics, payment flows, and third-party integrations. The plugin does not automatically build a complete policy for your site. Existing CSP headers added by your host, CDN, security plugin, or web server may conflict or create multiple policies; coordinate those settings before enabling this plugin.
