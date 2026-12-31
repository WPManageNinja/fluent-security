=== FluentAuth - Login Security, Two-Factor Authentication, Passkeys & Social Login ===
Contributors: techjewel, wpmanageninja, adreastrian
Tags: security, two factor authentication, limit login attempts, social login, login
Requires at least: 5.0
Tested up to: 7.2
Requires PHP: 7.3
Stable tag: 3.3.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Two-factor authentication, passkeys, social login, magic login, limit login attempts, file change scanning and audit logs for WordPress.

== Description ==

FluentAuth is a login security plugin for WordPress. It protects the way people sign in to your site, and it tells you when something on your site has changed.

You get two-factor authentication, passkeys, social login, magic login links, login attempt limits, IP access rules, a security checklist, file change scanning and a full audit log. All of it in one plugin, with no bloat and no slowdown.

**Highlighted Features**

- Two-Factor Authentication (email, authenticator app and passkeys)
- Passkey sign-in with Touch ID, Windows Hello, a security key or a password manager
- Social Login with Google, GitHub, Facebook and LinkedIn
- Google One Tap Login
- Magic Login links by email, with no password
- Limit Login Attempts and block brute force attacks
- IP allow list and IP block list
- Bot protection for signup, login and WooCommerce account forms, with Cloudflare Turnstile
- Security checklist that finds problems and fixes them
- WordPress core, plugin and theme file change scanning
- Audit log of every login, failed attempt and plugin change
- Login and logout redirects
- Login and signup page customizer
- Custom WordPress system emails
- Restrict /wp-admin by user role
- Recovery tools for a site that has been hacked

[youtube https://www.youtube.com/watch?v=Tt9LHwHySmA]

= Two-Factor Authentication (2FA) =

Ask for a second step after the password. Three ways to do it, and you choose which roles may use each one.

- **Email codes.** A one time code sent to the user's inbox. Nothing to install.
- **Authenticator app.** Google Authenticator, Authy, 1Password or any other TOTP app. FluentAuth draws the QR code on your own server, so the secret never leaves your site.
- **Passkeys.** Touch ID, Face ID, Windows Hello, a hardware security key or a password manager. The browser ties the passkey to your domain, so it cannot be used on a fake copy of your login page.

Let a role set up a second factor, or require one, and choose how strong it must be: a passkey or authenticator app only, or any of the three. A required factor is set up during sign-in, before a session exists, so nobody can skip it.

Authenticator users get ten single use recovery codes. Everyone manages their own factors from their profile, and an admin screen shows who has enrolled and resets anyone locked out. Authenticator secrets can be encrypted with a key kept in wp-config.php.

= Passkey Login =

Passkeys are the strongest option here. The credential lives on the device and is bound to your domain by the browser, so phishing does not work against it: a copied login page has a different domain and the passkey will not answer.

They can be the second step after a password, or the way in on their own - turn on passkey sign-in and the login form offers a button that signs the user in with no password at all. No third party service is involved: everything runs on your site.

= Social Login and Registration =

Let people sign in with the accounts they already have.

- Login with Google
- Login with GitHub
- Login with Facebook
- Login with LinkedIn
- Google One Tap Login

Turn on the providers you want, paste the keys, and the buttons appear on your login and register forms. You can also stop social sign ups when registration is closed on your site.

= Magic Login by Email =

Users type their email address and get a one time login link. No password to remember and no reset flow to walk through. Make it the main way people sign in, or keep it as an extra option. Links are hashed, expire, are rate limited and can only be claimed once, and asking for a link never reveals whether an address has an account on your site.

= Limit Login Attempts =

Block brute force attacks by counting failed logins. Set how many attempts are allowed and over how many minutes, and FluentAuth locks the address out for a while. Every blocked attempt is logged, and you can be emailed when it happens.

= IP Allow List and Block List =

Two simple lists, one address or range per line. The block list refuses a login from those addresses outright. The allow list skips the attempt limit for addresses you trust, such as your office.

You can also require that a role only signs in from an allow listed address. FluentAuth detects reverse proxies and Cloudflare, so the address it acts on is the real visitor address and not your proxy.

= Bot Protection with Cloudflare Turnstile =

Stop spam signups before your site sends them an email. Turn on Cloudflare Turnstile for the signup forms, the login and password reset forms, or WooCommerce's My Account forms. Each one has its own switch. If Fluent Forms or FluentCart already has Turnstile keys, you can use the same keys with one click. Checkout is never changed. If a site move ever leaves you locked out, adding `define('FLUENT_AUTH_DISABLE_TURNSTILE', true);` to wp-config.php switches it off.

= Security Checklist =

FluentAuth checks your site and gives you a short list of what to look at. Each item says what is wrong, why it matters and what happens if you fix it, and most have a button that fixes it for you. Anything that does not apply can be waved away, and you can take that back later. It checks things like:

- HTTPS, and PHP errors shown to visitors
- Theme and plugin file editing from the dashboard
- The security constants in wp-config.php
- Old backup files sitting in a public folder
- PHP execution inside your uploads folder
- Drop-in or mu-plugin files that have appeared or changed
- Administrators with an easily guessed username, or gone unused
- User accounts that do not show on the users screen

= File Change Scanning =

FluentAuth compares your files against the official copies published on WordPress.org.

- **WordPress core files**, against the official checksums for your version.
- **Plugins from the WordPress.org directory**, against the checksums for the version you have installed.
- **Themes from the WordPress.org directory**, against the official theme package, since themes have no published checksums. Needs the ZipArchive PHP extension, which most hosts have.
- **Files nothing else can verify**, such as a custom theme or a premium plugin, recorded in a snapshot so you hear about it when one changes.

When a file has changed you can see a side by side diff against the original, put the original back with one click, or delete a file that should not be there. You can also flag a plugin or theme running a version that was never published, a common sign that files were swapped out.

= Activity and Audit Logs =

FluentAuth records every login, failed attempt and blocked address, and every plugin or theme activated, deactivated or updated, with who did it. Logs go in their own database tables, so your WordPress tables stay clean, and old entries are cleared on a schedule you pick.

= Email Notifications and Reports =

Get an email when an administrator or editor signs in, or when someone is blocked for too many failed attempts. You can also get a daily, weekly or monthly summary of what happened on your site.

= Recovery Tools =

If you think somebody has been in your site, one screen tells you what to do next.

- Sign everyone out and revoke every application password
- Send password reset emails to your users, in batches so nothing times out
- Reinstall WordPress core from the official copy
- Reinstall a plugin or theme from the WordPress.org directory
- Rotate the security keys in wp-config.php, with a clear warning about what else that breaks

Everything done here is written to the audit log with the name of the person who did it.

= Login Redirects =

Send users to different pages after they log in or log out, based on their role. Set it up once and it applies to every login method, including social and magic login.

= Login and Signup Page Customizer =

Set your own logo, colours, background and form style on the WordPress login page, and see the result as you edit. You can also build login and registration forms anywhere on your site with shortcodes.

= Custom WordPress System Emails =

WordPress sends a lot of plain default emails. FluentAuth shows you what each one says, lets you rewrite it with your own wording and branding, and gives you one template design they all share. You can also turn off the admin notification that fires every time a new user signs up.

= Core Security Hardening =

Turn off the parts of WordPress your site does not use.

- Block XML-RPC logins and pingbacks, or the whole xmlrpc.php file
- Disable application passwords and remote app login
- See every application password on your site, who it belongs to and when it was last used, and revoke the ones nobody uses
- Stop user listings being read through the REST API
- Restrict /wp-admin for low level roles
- Hide the admin bar for the roles you choose

= Remote Auth for Multiple Sites =

Use one site as the login provider for your other sites. Users sign in once on the main site and land on the child site already logged in.

= Guided Setup =

A short setup wizard runs the first time you open FluentAuth. It asks a handful of questions, shows you what each answer changes, and turns on a sensible set of options. Skip it and nothing is written, and every answer is an ordinary setting you can change later.

= For Developers =

Another plugin can put its own login screen on FluentAuth's flows. It registers with the LoginBridge service, and from then on its custom form gets the attempt limits, the IP rules and the two-factor challenge, including an inline second step on a custom AJAX action. There are filters through the whole auth flow, and the site owner's settings always win over what an adopting plugin asks for.

== External Services ==

Nothing below leaves your site unless you turn that feature on.

* **File scanning** compares your files against the official copies, so it fetches them from WordPress.org (`api.wordpress.org`, `downloads.wordpress.org`, `plugins.svn.wordpress.org`, `themes.svn.wordpress.org`) and the official WordPress mirror on GitHub (`raw.githubusercontent.com`). Only the name, version and file path of the item being checked is sent. [WordPress.org privacy](https://wordpress.org/about/privacy/) · GitHub [terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) and [privacy](https://docs.github.com/en/site-policy/privacy-policies/github-privacy-statement).
* **FluentAuth Alerts Service** (`dash.fluentauth.com`, run by WPManageNinja LLC) sends you scheduled scan alerts by email. Off until you connect it, and the screen lists what would be sent - your name and email, your site address and title, the paths of files that differ, your plugin and theme versions, and your PHP and WordPress versions - before you decide. Never file contents, database data, or anything about your visitors. [Privacy](https://fluentauth.com/privacy) · [Terms](https://fluentauth.com/terms).
* **Product update emails** (`dash.fluentauth.com`, run by WPManageNinja LLC). Off until you subscribe on the setup wizard or the dashboard. Sends your name, email and site address. If you also tick the box to send your site's versions, it sends your PHP, MySQL and WordPress versions too. Nothing about your plugins, your database or your visitors. [Privacy](https://fluentauth.com/privacy) · [Terms](https://fluentauth.com/terms).
* **Social login** contacts Google, GitHub, Facebook or LinkedIn only if you set one up, and only when a user clicks the button: the standard OAuth handshake plus the user's name and email so the account can be matched. Google ([terms](https://policies.google.com/terms), [privacy](https://policies.google.com/privacy)) · GitHub ([terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [privacy](https://docs.github.com/en/site-policy/privacy-policies/github-privacy-statement)) · Facebook ([terms](https://www.facebook.com/terms.php), [privacy](https://www.facebook.com/privacy/policy/)) · LinkedIn ([terms](https://www.linkedin.com/legal/user-agreement), [privacy](https://www.linkedin.com/legal/privacy-policy)).
* **About screen contributors** (`api.github.com`, `avatars.githubusercontent.com`). When an administrator opens FluentAuth → About, your site asks GitHub's public API for the list of people who have contributed to FluentAuth, at most once a day, and the administrator's browser loads their avatars from GitHub. No data about your site is sent: the request carries no site address, and the avatars load without a referrer. GitHub does see the IP address of your server and of the administrator's browser, as with any web request. GitHub [terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) · [privacy](https://docs.github.com/en/site-policy/privacy-policies/github-privacy-statement).
* **Installing a recommended plugin** from the About screen downloads it from WordPress.org (`api.wordpress.org`, `downloads.wordpress.org`), the same as Plugins → Add New. It happens only when an administrator clicks Install. [WordPress.org privacy](https://wordpress.org/about/privacy/).
* **Cloudflare Turnstile** (`challenges.cloudflare.com`) checks for bots on the forms you choose: signup, login and password reset, or WooCommerce's account forms. Off until you add your keys and pick a form. On those forms the visitor's browser loads Cloudflare's script, which collects signals from the browser to tell people from bots. When the form is sent, your site sends the result to Cloudflare to confirm it. [Turnstile privacy addendum](https://www.cloudflare.com/turnstile-privacy-policy/) · [Cloudflare terms](https://www.cloudflare.com/website-terms/).

== Why FluentAuth? ==

Most WordPress sites get broken into the same way. Somebody guesses a password, or reuses one that leaked somewhere else, and walks in through the login form. The login form is the door, and that is what FluentAuth guards.

Running several security plugins to cover it makes a site slower, because each one runs its own rules on every request. One plugin is less work for your server and for you.

That is why we built FluentAuth, and that is why it is free.

== Replace Multiple Plugins with FluentAuth ==

If you use FluentAuth, you do not need these:

**For limiting login attempts and blocking brute force**

- Limit Login Attempts Reloaded
- WPS Limit Login

**For two-factor authentication**

- Two Factor
- WP 2FA

**For login and logout redirects**

- LoginWP (formerly Peter's Login Redirect)
- Sky Login Redirect
- WP Login and Logout Redirect

**For hiding the admin bar and restricting access**

- Hide Admin Bar
- Hide Admin Bar Based on User Roles
- Auto Hide Admin Bar
- Hide Admin Bar from Non-Admins

== User Guides ==

* [Getting started](https://fluentauth.com/docs/introduction)
* [Login and logout redirects](https://fluentauth.com/docs/login-redirects)
* [Login and signup shortcodes](https://fluentauth.com/docs/shortcodes)
* Social login with [Google](https://fluentauth.com/docs/login-with-google), [GitHub](https://fluentauth.com/docs/login-with-github), [Facebook](https://fluentauth.com/docs/login-with-facebook) and [LinkedIn](https://fluentauth.com/docs/login-with-linkedin)
* Report a bug or contribute on [GitHub](https://github.com/WPManageNinja/fluent-security/)

== Other Plugins By The Same Team ==
<ul>
	<li><a href="https://wordpress.org/plugins/fluent-cart/" target="_blank">FluentCart A New Era of eCommerce – Faster, Lighter, and Simpler</a></li>
	<li><a href="https://wordpress.org/plugins/fluent-crm/" target="_blank">FluentCRM – Email Marketing, Newsletter, Email Automation and CRM Plugin for WordPress</a></li>
	<li><a href="https://wordpress.org/plugins/fluentform/" target="_blank">Fluent Forms – Fastest WordPress Form Builder Plugin</a></li>
	<li><a href="https://wordpress.org/plugins/ninja-tables/" target="_blank">Ninja Tables – Best WP DataTables Plugin for WordPress</a></li>
	<li><a href="https://wordpress.org/plugins/ninja-charts/" target="_blank">Ninja Charts – Best WP Charts Plugin for WordPress</a></li>
	<li><a href="https://wordpress.org/plugins/wp-payment-form/" target="_blank">WPPayForm - Stripe Payments Plugin for WordPress</a></li>
	<li><a href="https://wordpress.org/plugins/mautic-for-fluent-forms/" target="_blank">Mautic Integration For Fluent Forms</a></li>
	<li><a href="https://wordpress.org/plugins/fluentforms-pdf/" target="_blank">Fluent Forms PDF - PDF Entries for Fluent Forms</a></li>
	<li><a href="https://wordpress.org/plugins/fluent-smtp/" target="_blank">FluentSMTP - WordPress Mail SMTP, SES, SendGrid, MailGun Plugin</a></li>
</ul>

== Installation ==

This section describes how to install the plugin and get it working.

0. Search for FluentAuth in WordPress Plugins, then click install and activate.

OR

1. Upload the plugin files to the `/wp-content/plugins/fluent-auth` directory, or install the plugin through the WordPress plugins screen.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Go to `FluentAuth` and follow the short setup wizard, or open `FluentAuth` -> `Settings` to configure it yourself.

== Frequently Asked Questions ==

= Is FluentAuth free? =

Yes. Every feature described here is free. There is no paid version and no locked screens.

= Does it slow my site down? =

No. FluentAuth does not sit in front of every request the way a firewall plugin does. Logs are kept in their own database tables, so your WordPress tables stay small, and the admin area is a single page app that loads once.

= Does two-factor authentication work with Google Authenticator? =

Yes. The authenticator app option works with Google Authenticator, Authy, Microsoft Authenticator, 1Password, Bitwarden and any other app that supports TOTP.

= What is a passkey? =

A passkey lets someone sign in with Touch ID, Face ID, Windows Hello, a hardware security key or a password manager instead of typing a code. The browser ties it to your site's domain, so it cannot be used on a fake copy of your login page. FluentAuth supports passkeys as a second factor, and as a way to sign in on their own with no password at all.

= Can I force two-factor authentication for administrators? =

Yes. You can pick which roles may set up a second factor and which roles must have one. A user who must have one is asked to set it up while they sign in, before a session is created for them, so the requirement cannot be walked past by going straight to a page that is not the login form. You can also say how strong that factor has to be: a device factor only, meaning a passkey or an authenticator app, or any of the three including an emailed code.

= Do I have to connect to an external service? =

No. Two-factor authentication, passkeys, audit logs, login limits and the rest all run on your own site.

A few things can reach out, and each one is off until you turn it on. Scanning asks WordPress.org for the official copy of your files, which is how it can tell whether a file changed, and it sends nothing about your site to do that. There is an optional FluentAuth Alerts Service that handles scheduled scans and alert emails. It is off until you connect it, and the screen lists what would be sent before you decide. If you turn on Cloudflare Turnstile for bot protection, the forms you pick use Cloudflare's check. Social login talks to Google, GitHub, Facebook or LinkedIn when a user clicks that button. And if you subscribe to product update emails, your name, email and site address go to our mailing list. See the External Services section above.

= Is it GDPR compliant? =

Yes. All of your data stays in your WordPress database unless you choose to connect the optional alerts service or turn on Cloudflare Turnstile. What each of those sends is listed above in the External Services section.

= Does it work with WooCommerce and membership plugins? =

Yes. FluentAuth works on the standard WordPress login, so it covers logins from WooCommerce, LearnDash, membership plugins and custom login forms.

= Can I use it on a multisite install? =

Yes. Activate FluentAuth for the whole network and the network admin sets the login security for every site in Network Admin. Each site keeps its own login forms, login page design and login redirects. If you used FluentAuth on your network before 3.3.0, every site keeps its own settings until you switch in Network Admin > FluentAuth. Active on only some sites, FluentAuth is set up on each site on its own.

= What happens if I lock myself out? =

Use one of the recovery codes you were given when you set up your authenticator app. If you have lost those too, another administrator can reset your second factor from the 2FA Enrollment screen.

If you are the only administrator and everything is gone, add `define('FLUENT_AUTH_DISABLE_TWO_FA', true);` to your wp-config.php and the second factor is lifted for the whole site. Put a username in place of `true` to lift it for that one account only. Take the line out once you are back in. While it is there the login screen says so, the dashboard warns you, and every sign-in that used it is written to the audit log.

= Does the file scanner remove malware? =

It is not a malware scanner. It tells you which files no longer match the official copy published on WordPress.org, shows you what changed, and lets you put the original back. That catches the file changes an attacker leaves behind, and it does it without a signature list to keep up to date.

== Screenshots ==
1. Reporting Dashboard
2. Login Security Settings
3. Passkey, Authenticator App and Email Two-Factor Authentication
4. Custom Login/Signup Shortcodes
5. Dynamic Login Redirects
6. Detailed Audit Logs
7. Social Login Settings
8. System Emails Customization
9. Login/Signup Page Customizer
10. WordPress Core Files Integrity Check
11. Account and File Recovery Tools
12. Passkey Sign-In Without a Password
13. Security Checklist With One-Click Fixes

== Changelog ==

= 3.3.3 - Date: Jan 1, 2027 =
* New: Developers can let magic links skip 2FA with a filter.
* Improvement: Magic links now follow the Remember Me box on the login form.
* Fix: On networks, stronger protection for accounts that are shared between sites. We recommend this update for every network.
* Fix: Hidden usernames and blocked addresses are now covered in more places.
* Fix: Special characters in the site title show correctly in emails.

= 3.3.2 - Date: Dec 30, 2026 =
* New: Choose which user roles can use application passwords.
* Improvement: The file scan no longer reports harmless files, such as readme files, empty index.php files and host files.
* Fix: The file scan reported bundled themes as changed when they were the copy that comes with WordPress.
* Fix: The scan status could stay red after a scan that found nothing.
* Fix: Refusing a sign-in with an application password could use up the server's memory.
* Fix: On networks with one setup, a wrong application password on a subsite was counted twice.
* Fix: The selected option was hard to read in dark mode on some settings.
* Fix: Role names in the settings are now translated.

= 3.3.1 - Date: Dec 30, 2026 =
* Fix: On networks with one setup, social login now works only on the main site's domain and its subdomains.
* Fix: Network sites with a different domain send magic login links only to their own users, and never to network admins.

= 3.3.0 - Date: Dec 30, 2026 =
* New: On multisite, network admins can use one login security setup for the whole network. Passkeys, recovery codes and the authenticator app each person used last are kept.
* New: With one setup, a passkey works on the main site and on every site below its domain.
* New: With one setup, social login needs only one callback address for all sites.
* Improvement: The 2FA enrollment list shows everybody who must use 2FA.
* Improvement: Google One Tap only accepts logins that start on your own site.
* Improvement: An authenticator code works for one login only, even if two arrive at the same moment.
* Improvement: An unfinished authenticator app setup now belongs to the login that started it.
* Fix: After a login, the page loads again when the address has a "#". Before, the login form could stay on the screen.
* Fix: Login forms and login redirects now cover a few cases they missed.
* Fix: The first save of the email template design keeps every field.
* Fix: New user emails are sent when the site name or a user's name has a percent sign.
* Change: On multisite, only network admins can use the file scan, Been Hacked? and System Emails.
* Change: Removed the warning about the server's PHP version.

= 3.2.2 - Date: Dec 26, 2026 =
* Improvement: Tested up to WordPress 7.2.

= 3.2.1 - Date: Dec 26, 2026 =
* New: Block the xmlrpc.php file completely, under Settings > General.
* New: The activity log shows sign-ups from FluentAuth forms and social login.
* New: Open your alerts dashboard from the file scan screen.
* Improvement: Login codes now follow your login attempt limit.
* Improvement: Cloudflare Turnstile covers the WooCommerce lost password form.
* Improvement: Blocked login emails are sent only for real accounts.
* Improvement: Activity log search also looks in descriptions and browser details.
* Fix: The login attempt limit and two-factor login now cover a few cases they missed.
* Fix: Passkeys with long IDs, such as the Nitrokey 3, can be registered.
* Fix: People no longer get stuck on the "add 2FA" page with older LiteSpeed Cache versions.
* Fix: Password resets work with Wordfence, and administrators can send many reset links at once.
* Change: The login banner title is now an h2. Custom CSS that targets its h1 needs an update.

= 3.2.0 - Date: Nov 28, 2026 =
* New: Login with LinkedIn. It only accepts an email address that LinkedIn has verified.
* New: Application Passwords screen under Settings. See every application password on your site, who it belongs to and when it was last used, and revoke the ones nobody uses. The security checklist points out any not used for 90 days.
* New: Staying Signed In settings. Choose how many days people stay signed in, with and without Remember Me. Remember Me is now ticked by default.
* New: The System Emails screen shows what each built-in email says before you replace it.
* New: The signup verification code email can now be edited under System Emails.
* New: An About page with help links, the people behind FluentAuth, and one-click installs of our other plugins.
* Improvement: Login alerts, blocked login alerts and the summary report can now be translated, and show readable role and sign-in method names.
* Improvement: Admin screens use your own profile language when it differs from the site language.
* Improvement: Application password sign-ins have their own attempt limit, and the blocked login email says which one was refused.
* Improvement: If a double-clicked login sends two email codes, the error now says to use the newest email.
* Improvement: Facebook login uses the current Graph API version.
* Fix: People who sign up on a FluentAuth form or with a social account now get a welcome email when the New User Registration email is customized. Before, they got no email at all.
* Fix: The customized New User Registration email now reaches users added under Users > Add New, by FluentCRM and by other plugins.
* Fix: Password Change Notification set to Nothing now also stops the admin email on WooCommerce password resets.
* Fix: Cancelling on GitHub, Facebook or LinkedIn brings you back to the login page.
* Fix: GitHub login works with GitHub apps that match the redirect URL exactly.
* Fix: Magic login follows your Login Redirects default and role rules.
* Fix: Shortcode redirects such as redirect_to="/portal/" work, and redirect_to="self" stays on the page in a subdirectory install.
* Fix: "Hide banner" in the login customizer now hides the banner on the login, signup and lost password screens.
* Fix: With the login designer on, the password reset screens show their own headings, and the reset email no longer says "Hi ,".
* Fix: Numbers in text boxes are readable in dark mode.
* Fix: Plural counts read correctly in German, French and other languages.
* Fix: No crash when another plugin, such as Polylang or User Role Editor, switches a plugin on or off while WordPress is loading.
* Fix: Documentation links go to the current fluentauth.com pages.
* Developer: New fluent_auth/login_page_url filter sends wp-login.php visits to a login page on your site.
* Developer: New fluent_auth/login_designer_actions filter lets another plugin's wp-login.php screen use the login designer.
* Developer: fluent_auth/magic_login_error_message now starts from an empty message, so a role that cannot use sign-in links gets the same "Check your inbox" reply as anyone else. Return a message from the filter to show it instead, with the 422 response used before.
* Change: GitHub login now asks only to read your profile and email addresses.
* Security: Hardening for login replies, two-factor method switching, server-mode sign-in links, the [fluent_auth] shortcode, admin error messages and the quarantine folder.

= 3.1.1 - Date: Nov 3, 2026 =
* Fix: Magic link and signup email limits now work for visitors on IPv6.
* Fix: The security scan now checks PHP files inside the node_modules folders of plugins and themes.
* Fix: The passkey button on a login page left open after signing in now says the page has expired.
* Fix: Some text boxes and buttons were hard to read in dark mode, and warning and info boxes in light mode.
* Improvement: The PHP security warning now says your server "may" be affected when your host could have patched PHP without changing its version. Once your host confirms the patch, you can dismiss the warning.
* Developer: New fluent_auth/email_verified action, fired when a magic link or an emailed code signs someone in.
* Security: Hardening for sign-in links and codes, login attempts, trusted proxies, multisite permissions and deleted users.

= 3.1.0 - Date: Oct 23, 2026 =
* New: Cloudflare Turnstile bot protection for the signup, login and password reset forms, and WooCommerce's account forms.
* New: A warning in wp-admin and on the dashboard when your server's PHP has the critical php2shell security hole (CVE-2026-109618, CVE-2026-109619), with the PHP version to ask your host for.
* Fix: Magic login links now work for Outlook, Hotmail and Live users. Microsoft's link scanner opened the link first and used it up.
* Improvement: The setup wizard offers passkeys and the summary report, and links to requiring two-factor.
* Improvement: A summary report frequency chosen in the setup wizard starts counting from that day.
* Improvement: Clearer admin text throughout, with notes for translators.
* Fix: Switched-on toggles look on in dark mode.
* Change: Scan reports to the FluentAuth Alerts Service now include your PHP and WordPress versions.

= 3.0.5 - Date: Oct 7, 2026 =
* Fix: Names with a hyphen or an apostrophe, such as Mary-Jane or O'Brien, can now sign up.
* Fix: Magic login links now sign you in on servers and proxies (such as Cloudflare) that redirect index.php addresses.
* Fix: Magic login now works when Wordfence Login Security's CAPTCHA is turned on.
* Fix: Magic login links take you to the page you were heading to.
* Fix: Social signup buttons now follow the form's redirect and your Login Redirects settings, including on Fluent Support's portal.
* Fix: The Summary report setting shows "Do not send a summary" instead of a blank box.
* Fix: The magic login success icon is centred on every theme.
* Improvement: The signup form now shows dropdown fields added by other plugins, such as Fluent Support's country field.
* Developer: New LoginBridge::release() lets a plugin end its use of FluentAuth's login form once it has drawn it.

= 3.0.4 - Date: Oct 2, 2026 =
* Security: Sign-in redirects now always stay on your site.
* Hardening: Signups through FluentAuth never create an administrator account, even if WordPress's default role for new users is set to Administrator.
* Change: Login and logout redirect settings only accept addresses on your site. An off-site address saved earlier is pointed out on the Login Redirects screen.
* Improvement: New text files in the WordPress root (llms.txt, verification files, notes) are no longer reported by the security scan.
* Fix: Accounts created through social login no longer use the email address as the username.
* Fix: Security scan reports now match the final scan findings, including unexpected folders in the WordPress root.
* Fix: The two-factor setup screen keeps the address it should return you to.

= 3.0.3 - Date: Sep 20, 2026 =
* Added compatibility with MainWP and other plugins that sign users in programmatically. These sign ins are now recorded in the audit log as a programmatic login, collapsed into one entry per hour, and do not send a login notification email.
* Fix: Signing in with Google One Tap or a passkey on a site that asks for a second factor now takes you to that step, instead of showing an error with no way forward.
* Fix: Answering a second factor after signing in with a social account now returns you to the page you started from.
* Improved user facing strings and error messages throughout.
* The recovery help on the two-factor login screen now appears after 50 seconds.

= 3.0.2 - Date: Sep 18, 2026 =
* Fix: Requiring two-factor no longer locks anybody out of wp-admin, or breaks front-end forms and add-to-cart for logged-in members.
* Fix: Sites in other languages no longer report a WordPress core file as changed on every scan.
* Fix: Recovery codes are shown only to the person they belong to, and setting up an authenticator app no longer replaces codes you have already saved.
* Fix: Passkey setup on sites that use passkeys without authenticator apps, including retrying a prompt the server refused.
* New: Tells you when another plugin is also enforcing two-factor login, since two of them cannot both finish a sign-in.
* Improvement: Says when a scan could not reach WordPress.org, instead of going quiet.

= 3.0.1 - Date: Sep 17, 2026 =
* Fix: Setup wizard switches could not be turned off.
* Fix: Two-factor requirements now follow the method switches - a method that is off is off for everybody. Sites updating from 3.0.0 that required a factor with every method off keep working: the authenticator app is switched on for them automatically.
* Fix: The dashboard reported two-factor as off on sites using passkeys without authenticator apps.
* Fix: The login page designer can now edit the sign-in form's own colours, and from name and reply-to apply to every email FluentAuth sends.
* Improvement: Plain-language rewrite of the admin screens, plus fixes to activity log search, the encryption panel and sign-ins through third-party login forms.

= 3.0.0 - Date: Sep 16, 2026 =
* New: Two-factor authentication with passkeys, authenticator apps and email codes. Pick which roles may set one up and which must have one, and how strong a required factor has to be. A required factor is now enrolled during sign-in, before a session is created, and everyone manages their own from their WordPress profile screen. Ten recovery codes come with every authenticator setup, stored secrets can be encrypted with a key in wp-config.php, and an emergency bypass constant is there for the day somebody locks themselves out.
* New: Passkey sign-in with no password at all, offered on the login form beside magic links and social login.
* New: Security checklist that tells you what to fix and fixes most of it for you, covering HTTPS, debug output, the file editor, wp-config constants, backup files, uploads folder execution, drop-ins, mu-plugins, admin usernames, dormant admins and hidden users.
* New: File change scanning for WordPress core, and for plugins and themes from the WordPress.org directory, with a side by side diff, a one click restore, and baseline snapshots for the files nothing else can verify.
* New: Recovery tools for a site that has been broken into - sign everyone out, revoke application passwords, batched password resets, core and extension reinstall, and optional salt rotation, each one written to the audit log.
* New: IP allow and block lists with a role restriction, real visitor IP detection behind a reverse proxy or Cloudflare, activity logging for plugin and theme changes, a guided setup wizard, and a LoginBridge service so another plugin can run its own login screen on FluentAuth's flows.
* Improved: Settings rebuilt around a sidebar and the admin UI refreshed throughout, with hardening across login attempts, magic login, social login, email smart codes and the alerts service - plus fixes for two-factor enrollment counts, dark mode, small screen layout and the password reset email link.

= 2.1.2 - Date: Apr 28, 2026 =
* Hardened Security Scan and Settings endpoints with stricter input validation and sanitization
* Sanitized social auth redirect cookie to prevent storing untrusted values
* Added client token verification in Google One-Tap login for stronger identity checks
* Fixed: Magic Login rate limiter incorrectly using days instead of minutes
* Fixed: Login issue with GitHub social authentication
* Fixed: Timezone mismatch in dashboard quick stats and audit log time differences
* Fixed: canLogin filter ignoring falsy return values (now respects developer overrides)
* Fixed: Sprintf positional argument syntax in digest email and removed a duplicate filter
* Improved: Translation readiness: wrapped previously hard-coded admin UI strings with the translation helper and fixed typos / awkward phrasing across the dashboard, settings, security scan, server mode, and email customization screens
* Improved: Internal test coverage and codebase reliability

= 2.1.1 - Date: Dec 03, 2025 =
* Introducing One-Tap Login via Google Social Auth Connection
* Improved Translation & Localization
* Security: Improved Data Security and Sanitization and compitable with latest WordPress security standards
* Bug Fixes and Performance Improvements

= 2.0.3 - Date: Jun 11, 2025 =
* Typo and Smartcode fixed on Custom Emails
* WP_Error Notice fixed

= 2.0.2 - Date: Jun 11, 2025 =
* Fixed: Login Redirect Issue
* Fixed Typo on Admin Menu
* Fixed Styling Issues

= 2.0.0 - Date: Jun 09, 2025 =
* Introduing Login/Signup Page Customizer
* Added Login with Facebook
* Added Syststem Emails Custimizations
* Introducing WordPress Core Files Integrity Check
* Configurable: One-Click Login via Email as primary login method
* UI & UX Improvements
* Disable Signup on social media connection when global signup is disabled

= 1.1.0 - Date: Dec 16, 2014 =
* Added hooks for 3rd party developers
* Improvement on Authentication flow

= 1.0.8 - Date: Dec 02, 2024 =
* Added Additional Hooks for Regsitration and Signup
* Improved UI & UX
* Fixed translation issues

= 1.0.7 - Date: Jul 26, 2024 =
* Added Email verification on User Regstration Flow
* PHP 8.x compatability issue fixed
* JS errors fixed on Magic Links Shortcodes

= 1.0.6 - Date: Jan 28, 2024 =
* Fix Compatibility issue with PHP 8.x
* Upgrade Internal Libraries
* Improved Login with Google
* Improved UI & UX

= 1.0.5 - Date: May 04, 2023 =
* Added Login or Signup with Google Social Auth Connection
* Magic Login URL token is now hashed to improve the security

= 1.0.4 - Date: Feb 04, 2023 =
* Added Daily/Weekly/Monthly Email reporting Feature
* Made Login Form as Custom (no login url expose)
* Two-Factor Authentication Improvement

= 1.0.2 - Date: Dec 17, 2022 =
* Fix UI issue on dashboard
* Login with GitHub improvement
* Do Two-Factor Authentication even for social login for selected user roles
* Added more hooks for developers

= 1.0.2 - Date: Dec 16, 2022 =
* Improved UI & UX
* Added feature to block /wp-admin access and hide admin bar for low-level user roles
* Fix conflict issue with LearnDash and other wp-users REST-API
* Improved IP Address for login verification.

= 1.0.0 - Date: Dec 12, 2022 =
* Initial Release

== Upgrade Notice ==

= 3.3.0 =
Multisite networks can now use one login security setup for all sites. This version also has login fixes. We recommend updating soon.

= 3.2.2 =
Tested up to WordPress 7.2. If you use 3.2.0 or older, we recommend updating soon.

= 3.2.1 =
Fixes for the login attempt limit and two-factor login. We recommend updating soon.

= 3.0.0 =
A major release. Adds passkey sign-in and passkey two-factor authentication, authenticator app two-factor authentication, a security checklist, plugin and theme file scanning, IP access rules and recovery tools. Your existing settings carry over, and a role you had already marked as requiring a second factor keeps exactly the meaning it had before.
