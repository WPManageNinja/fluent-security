<?php
defined('ABSPATH') || exit;

$router = new \FluentAuth\App\Services\Router('fluent-auth');

$appPermission = \FluentAuth\App\Helpers\Helper::getAppPermission();

if(!$appPermission) {
    $appPermission = 'manage_options';
}

$permissions = [$appPermission];

/* For the login forms, their design and the redirects, which each site keeps for itself. */
$sitePermissions = [\FluentAuth\App\Helpers\Helper::getSitePermission() ?: 'manage_options'];

/* For the endpoints that read or change other people's accounts - see two-fa/users below. */
$userPermissions = [\FluentAuth\App\Helpers\Helper::sharedCapability('list_users')];

/*
 * For the endpoints that act on what every site in a network shares: wp-config.php, core,
 * plugin and theme files, and every user's sessions. A subsite administrator holds
 * manage_options on their own site and must not reach those.
 *
 * Email templates are here because they carry reset links and login codes for any account
 * in the network. Child sites are here because they are sent whoever signs in.
 */
$networkPermissions = is_multisite() ? [\FluentAuth\App\Helpers\Helper::sharedCapability('manage_network_options')] : $permissions;

/* The main site's social login opens every account of the network - see AuthService::mayVouchFor(). */
$socialPermissions = is_main_site() ? $networkPermissions : $permissions;

$router->get('settings', ['\FluentAuth\App\Http\Controllers\SettingsController', 'getSettings'], $permissions)
    ->post('settings', ['\FluentAuth\App\Http\Controllers\SettingsController', 'updateSettings'], $permissions)
    /*
     * The setup wizard. Answers name steps rather than settings and are applied in a
     * single write at the end - see the Onboarding service, which is where every rule
     * about what an answer may mean actually lives.
     */
    ->get('onboarding', ['\FluentAuth\App\Http\Controllers\OnboardingController', 'getOnboarding'], $permissions)
    ->post('onboarding/complete', ['\FluentAuth\App\Http\Controllers\OnboardingController', 'complete'], $permissions)
    ->post('onboarding/skip', ['\FluentAuth\App\Http\Controllers\OnboardingController', 'skip'], $permissions)
    /*
     * The mailing list signup, asked on the wizard's last screen and again from the
     * dashboard aside. Two endpoints because there are two answers worth recording - see
     * the Optin service, where a "not now" is a dated thing rather than a permanent one.
     */
    ->post('optin/subscribe', ['\FluentAuth\App\Http\Controllers\OptinController', 'subscribe'], $permissions)
    ->post('optin/dismiss', ['\FluentAuth\App\Http\Controllers\OptinController', 'dismiss'], $permissions)
    /*
     * The enrollment list is the one part of this API that reports on people rather than on
     * the site - names, email addresses and what guards each account - so it asks for the
     * capability WordPress gates the user list itself with, not the app's own. They are
     * usually the same administrator; they are not the same permission, and
     * fluent_auth/app_permission exists precisely so a site can hand these screens to
     * somebody who is not one. Turning a factor off re-checks edit_user on that user on top
     * of this, in the controller.
     */
    ->get('two-fa/users', ['\FluentAuth\App\Http\Controllers\TwoFaController', 'getUsers'], $userPermissions)
    ->post('two-fa/users/{id}/reset', ['\FluentAuth\App\Http\Controllers\TwoFaController', 'resetUser'], $userPermissions)
    /* Application passwords across users: a list of people too, so the same capability. */
    ->get('app-passwords', ['\FluentAuth\App\Http\Controllers\AppPasswordsController', 'index'], $userPermissions)
    ->post('app-passwords/revoke', ['\FluentAuth\App\Http\Controllers\AppPasswordsController', 'revoke'], $userPermissions)
    ->post('app-passwords/revoke-unused', ['\FluentAuth\App\Http\Controllers\AppPasswordsController', 'revokeUnused'], $userPermissions)
    /*
     * Encryption of the authenticator secrets. Two calls to switch on rather than one,
     * because the key lives in wp-config.php and this request cannot see a line added to
     * it - see TwoFaEncryptionController.
     */
    ->get('two-fa/encryption', ['\FluentAuth\App\Http\Controllers\TwoFaEncryptionController', 'getStatus'], $permissions)
    ->post('two-fa/encryption/write-config', ['\FluentAuth\App\Http\Controllers\TwoFaEncryptionController', 'writeConfig'], $networkPermissions)
    ->post('two-fa/encryption/enable', ['\FluentAuth\App\Http\Controllers\TwoFaEncryptionController', 'enable'], $networkPermissions)
    ->post('two-fa/encryption/disable', ['\FluentAuth\App\Http\Controllers\TwoFaEncryptionController', 'disable'], $networkPermissions)
    ->post('two-fa/encryption/rekey', ['\FluentAuth\App\Http\Controllers\TwoFaEncryptionController', 'rekey'], $networkPermissions)
    ->get('auth-logs', ['\FluentAuth\App\Http\Controllers\LogsController', 'getLogs'], $permissions)
    /* The About screen. Installing checks install_plugins and activate_plugins in the service, as WordPress's own screen does. */
    ->get('about', ['\FluentAuth\App\Http\Controllers\AboutController', 'index'], $permissions)
    ->get('about/contributors', ['\FluentAuth\App\Http\Controllers\AboutController', 'contributors'], $permissions)
    ->post('about/install-plugin', ['\FluentAuth\App\Http\Controllers\AboutController', 'installPlugin'], $permissions)
    ->get('dashboard', ['\FluentAuth\App\Http\Controllers\DashboardController', 'getDashboard'], $permissions)
    /*
     * Superseded, and unreachable from this plugin's own screens: nothing calls it. The
     * checklist moved to `security-findings/fix` below, which names a check *and* a finding -
     * one check can raise several, and a file finding identifies itself by a path, which does
     * not survive a route pattern. The service underneath is still very much alive; it is
     * reached through SettingsCheck::fix() on the newer route.
     *
     * Kept because it is a public endpoint on a distributed plugin and something outside this
     * repository may post to it. It is not dead logic, only a second door to the same room.
     */
    ->post('security-checks/{key}/apply', ['\FluentAuth\App\Http\Controllers\DashboardController', 'applySecurityCheck'], $permissions)
    /*
     * The security screen. Three endpoints for every check the plugin has or will have -
     * see SecurityFindingsController. The check and finding are named in the body rather
     * than the path: a finding identifies itself with whatever its check finds meaningful,
     * which for a file check is a path, and a path does not survive a route pattern.
     */
    ->get('security-findings', ['\FluentAuth\App\Http\Controllers\SecurityFindingsController', 'getFindings'], $permissions)
    ->post('security-findings/fix', ['\FluentAuth\App\Http\Controllers\SecurityFindingsController', 'fix'], $permissions)
    ->post('security-findings/accept', ['\FluentAuth\App\Http\Controllers\SecurityFindingsController', 'accept'], $permissions)
    ->post('security-findings/unaccept', ['\FluentAuth\App\Http\Controllers\SecurityFindingsController', 'unaccept'], $permissions)
    ->get('baseline', ['\FluentAuth\App\Http\Controllers\BaselineController', 'getBaseline'], $networkPermissions)
    ->post('baseline/snapshot', ['\FluentAuth\App\Http\Controllers\BaselineController', 'takeSnapshot'], $networkPermissions)
    ->post('baseline/compare', ['\FluentAuth\App\Http\Controllers\BaselineController', 'compare'], $networkPermissions)
    ->post('baseline/clear', ['\FluentAuth\App\Http\Controllers\BaselineController', 'clear'], $networkPermissions)
    ->get('recovery', ['\FluentAuth\App\Http\Controllers\RecoveryController', 'getRecovery'], $networkPermissions)
    ->post('recovery/secure-now', ['\FluentAuth\App\Http\Controllers\RecoveryController', 'secureNow'], $networkPermissions)
    ->post('recovery/password-resets', ['\FluentAuth\App\Http\Controllers\RecoveryController', 'passwordResets'], $networkPermissions)
    ->post('recovery/reinstall-core', ['\FluentAuth\App\Http\Controllers\RecoveryController', 'reinstallCore'], $networkPermissions)
    ->post('recovery/reinstall-extension', ['\FluentAuth\App\Http\Controllers\RecoveryController', 'reinstallExtension'], $networkPermissions)
    ->get('ip-rules', ['\FluentAuth\App\Http\Controllers\IpRulesController', 'getRules'], $permissions)
    ->post('ip-rules', ['\FluentAuth\App\Http\Controllers\IpRulesController', 'saveRules'], $permissions)
    ->post('ip-rules/add', ['\FluentAuth\App\Http\Controllers\IpRulesController', 'addIp'], $permissions)
    ->get('turnstile', ['\FluentAuth\App\Http\Controllers\TurnstileController', 'getSettings'], $permissions)
    ->post('turnstile', ['\FluentAuth\App\Http\Controllers\TurnstileController', 'saveSettings'], $permissions)
    ->post('delete-log/{id}', ['\FluentAuth\App\Http\Controllers\LogsController', 'deleteLog'], $permissions)
    ->post('truncate-auth-logs', ['\FluentAuth\App\Http\Controllers\LogsController', 'deleteAllLog'], $permissions)
    ->get('social-auth-settings', ['\FluentAuth\App\Http\Controllers\SocialAuthApiController', 'getSettings'], $socialPermissions)
    ->post('social-auth-settings', ['\FluentAuth\App\Http\Controllers\SocialAuthApiController', 'saveSettings'], $socialPermissions)
    ->get('auth-forms-settings', ['\FluentAuth\App\Http\Controllers\SettingsController', 'getAuthFormSettings'], $sitePermissions)
    ->post('auth-forms-settings', ['\FluentAuth\App\Http\Controllers\SettingsController', 'saveAuthFormSettings'], $sitePermissions)
    ->get('wp-default-emails', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'getEmails'], $permissions)
    ->get('wp-default-emails/find-email', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'findEmail'], $permissions)
    ->post('wp-default-emails/preview', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'previewEmail'], $permissions)
    ->get('wp-default-emails/template-settings', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'getTemplateSettings'], $permissions)
    ->post('wp-default-emails/save-template-settings', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'saveTemplateSettings'], $networkPermissions)
    ->post('wp-default-emails/save-email-settings', ['\FluentAuth\App\Http\Controllers\SystemEmailsController', 'saveEmailSettings'], $networkPermissions)
    ->get('security-scan-settings', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'getSettings'], $networkPermissions)
    ->post('security-scan-settings/register', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'registerSite'], $networkPermissions)
    ->get('security-scan-settings/scan', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'scanSite'], $networkPermissions)
    ->get('security-scan-settings/scan/targets', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'getScanTargets'], $networkPermissions)
    ->post('security-scan-settings/scan/extension', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'scanExtension'], $networkPermissions)
    ->post('security-scan-settings/scan/report', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'reportScan'], $networkPermissions)
    ->post('security-scan-settings/scan/toggle-ignore', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'toggleIgnore'], $networkPermissions)
    ->get('security-scan-settings/mu-plugins', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'getMuPlugins'], $networkPermissions)
    ->post('security-scan-settings/mu-plugins/baseline', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'baselineMuPlugins'], $networkPermissions)
    ->get('security-scan-settings/scan/view-file', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'viewFileDiff'], $networkPermissions)
    ->post('security-scan-settings/scan/restore-file', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'restoreFile'], $networkPermissions)
    ->post('security-scan-settings/scan/delete-file', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'deleteFile'], $networkPermissions)
    ->post('security-scan-settings/scan/update-schedule-scan', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'updateScheduleScan'], $networkPermissions)
    ->post('security-scan-settings/scan/reset-api', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'resetApi'], $networkPermissions)
    ->post('security-scan-settings/scan/resume-reporting', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'resumeReporting'], $networkPermissions)
    ->post('security-scan-settings/scan/reset-ignores', ['\FluentAuth\App\Http\Controllers\SecurityScanController', 'resetIgnores'], $networkPermissions)
    ->get('auth-customizer', ['\FluentAuth\App\Http\Controllers\SettingsController', 'getAuthCustomizerSetting'], $sitePermissions)
    ->post('auth-customizer', ['\FluentAuth\App\Http\Controllers\SettingsController', 'saveAuthCustomizerSetting'], $sitePermissions)
    ->post('upload-image', ['\FluentAuth\App\Http\Controllers\SettingsController', 'uploadImage'], $sitePermissions)
    ->post('child-sites',['\FluentAuth\App\Http\Controllers\SettingsController', 'saveChildSite'], $networkPermissions)
    ->get('child-sites',['\FluentAuth\App\Http\Controllers\SettingsController', 'getChildSites'], $networkPermissions)
    ->post('child-sites/validate-token', ['\FluentAuth\App\Http\Controllers\SettingsController', 'validateChildSiteToken'], '__return_true')
    ->post('install-plugin', ['\FluentAuth\App\Http\Controllers\SettingsController', 'installPlugin'], $permissions);

