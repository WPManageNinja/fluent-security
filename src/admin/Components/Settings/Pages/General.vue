<script type="text/babel">
import settingsPage from '../settingsPage';
import SettingsHeader from '../_SettingsHeader.vue';
import SettingsCard from '../_SettingsCard.vue';

import CoreSecuritySection from '../Sections/_CoreSecurity.vue';
import AppPasswordsSection from '../Sections/_AppPasswords.vue';
import LoginSecuritySection from '../Sections/_LoginSecurity.vue';
import SessionsSection from '../Sections/_Sessions.vue';
import MagicLoginSection from '../Sections/_MagicLogin.vue';
import NotificationsSection from '../Sections/_Notifications.vue';
import AdvancedSection from '../Sections/_Advanced.vue';
import PasskeySettings from '../../TwoFa/_PasskeySettings.vue';
import TwoFaSettings from '../../TwoFa/_TwoFaSettings.vue';
import ProxySettings from '../../_ProxySettings.vue';
import RivalNotice from '../../TwoFa/_RivalNotice.vue';

/**
 * Every setting that lives in the one saved option, on one page.
 *
 * They are together because they are saved together - one Save button writes the whole
 * option - and split into separate routes they would each have had to load and post
 * the entire thing anyway. The sidebar scrolls between them instead.
 */
export default {
    name: 'GeneralSettings',
    mixins: [settingsPage],
    components: {
        SettingsHeader,
        SettingsCard,
        CoreSecuritySection,
        AppPasswordsSection,
        LoginSecuritySection,
        SessionsSection,
        MagicLoginSection,
        NotificationsSection,
        AdvancedSection,
        PasskeySettings,
        TwoFaSettings,
        ProxySettings,
        RivalNotice
    },
    methods: {
        applyRecommended() {
            /*
             * The recommendations come from the server, not from a literal here. They are
             * also what the security screen scores a site against, and this button used to
             * carry its own copy of them - which is exactly how the two came to disagree
             * about what a well configured site looks like. See
             * Helper::getRecommendedSettings(), which documents what it leaves out and why.
             *
             * Spread what is already saved first: saving replaces the whole option, so a
             * key missing from the result is a key erased.
             */
            this.settings = {
                ...this.settings,
                ...this.appVars.recommended_settings
            };

            this.$notify.success(this.$t('Recommended settings have been applied. Review the sections and save.'));
        }
    }
};
</script>

<template>
    <div>
        <SettingsHeader :heading="$t('Settings')"
                        :description="$t('One Save button saves everything on this page.')"
                        :saving="saving" :disabled="!settings" @save="saveSettings()">
            <template #actions>
                <el-button link size="large" @click="applyRecommended()">
                    {{ $t('Apply recommended') }}
                </el-button>
            </template>
        </SettingsHeader>

        <div class="fls_settings_content">
            <el-skeleton v-if="!settings" :animated="true" :rows="8"/>

            <el-form v-else label-position="top">
                <SettingsCard id="core" :title="$t('Core Security')"
                                 :description="$t('Things WordPress allows out of the box that most sites never use.')">
                    <CoreSecuritySection :settings="settings"/>
                </SettingsCard>

                <SettingsCard id="app_passwords" :title="$t('Application Passwords')"
                                 :description="$t('How outside apps and services connect to your site.')">
                    <template v-if="appVars.can_list_users" #actions>
                        <!-- A new tab, because leaving this page drops what has not been saved. -->
                        <router-link :to="{name: 'settings_app_passwords'}" target="_blank">{{ $t('See all passwords') }} &rarr;</router-link>
                    </template>
                    <AppPasswordsSection :settings="settings" :user_roles="user_roles"
                                         :app_password_counts="app_password_counts"/>
                </SettingsCard>

                <SettingsCard id="login_security" :title="$t('Login Security')"
                                 :description="$t('How many wrong passwords one IP address gets before it is blocked.')">
                    <LoginSecuritySection :settings="settings"/>
                </SettingsCard>

                <SettingsCard id="sessions" :title="$t('Staying Signed In')"
                                 :description="$t('How long people stay signed in before they must sign in again.')">
                    <SessionsSection :settings="settings"/>
                </SettingsCard>

                <!--
                    Above both cards, because it concerns both: a rival takes the session over
                    after the password, which breaks a passkey challenge and an emailed code
                    alike. Same component the dashboard draws - see _RivalNotice.vue.
                -->
                <RivalNotice :notice="two_fa_conflict"/>

                <!--
                    Above Two-Factor Authentication, and not inside it. A passkey is a way
                    in rather than a step after one - see _PasskeySettings.vue.
                -->
                <SettingsCard id="passkeys" :title="$t('Passkeys')"
                                 :description="$t('The safest way to prove who is signing in. People use a fingerprint, face or PIN, so there is no code to steal.')">
                    <PasskeySettings :settings="settings" :user_roles="user_roles"/>
                </SettingsCard>

                <SettingsCard id="two_fa" :title="$t('Two-Factor Authentication')"
                                 :description="$t('Ask for more than a password. Turn on the methods you want to offer, then decide which roles must use one.')">
                    <TwoFaSettings :settings="settings" :user_roles="user_roles"/>
                </SettingsCard>

                <SettingsCard id="magic_login" :title="$t('Magic Login')"
                                 :description="$t('Signing in from an emailed link instead of a password.')">
                    <MagicLoginSection :settings="settings" :user_roles="user_roles"/>
                </SettingsCard>

                <SettingsCard id="notifications" :title="$t('Notifications')"
                                 :description="$t('What the plugin emails you about, and where it sends it.')">
                    <NotificationsSection :settings="settings" :user_roles="user_roles"/>
                </SettingsCard>

                <SettingsCard id="visitor_ip" :title="$t('Visitor IP')"
                                 :description="$t('How the plugin tells one visitor from another. Most sites can leave this alone; it matters when traffic reaches your site through a proxy.')">
                    <ProxySettings :settings="settings" :detection="proxy_detection"
                                   :config_locked="proxy_config_locked"/>
                </SettingsCard>

                <SettingsCard id="advanced" :title="$t('Advanced')"
                                 :description="$t('How long logs are kept, and which roles can open wp-admin.')">
                    <AdvancedSection :settings="settings" :low_level_roles="low_level_roles"/>
                </SettingsCard>
            </el-form>
        </div>
    </div>
</template>
