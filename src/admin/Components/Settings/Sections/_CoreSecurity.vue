<script type="text/babel">
import SettingToggle from '../_SettingToggle.vue';

/**
 * A switch here turns a restriction on, not a feature, so each one is named after what
 * switching it on does.
 */
export default {
    name: 'CoreSecuritySection',
    components: {SettingToggle},
    props: {settings: {type: Object, required: true}}
};
</script>

<template>
    <div>
        <SettingToggle v-model="settings.disable_xmlrpc" recommend="yes"
                       :label="$t('Block XML-RPC logins and pingbacks')"
                       :description="$t('An older way for apps to sign in, now used mostly for guessing passwords. The WordPress mobile app may still need it.')">
            <SettingToggle v-if="settings.disable_xmlrpc === 'yes'"
                           v-model="settings.block_xmlrpc_file"
                           :label="$t('Block the xmlrpc.php file completely')"
                           :description="$t('Stops every request to this file. Leave it off if you use Jetpack or WooPayments.')"/>
        </SettingToggle>

        <SettingToggle v-model="settings.disable_users_rest" recommend="yes"
                       :label="$t('Hide usernames from the public')"
                       :description="$t('By default anyone can look up your usernames, which gives an attacker half of what they need.')"/>

        <SettingToggle v-model="settings.secure_signup_form" recommend="yes"
                       :label="$t('Verify email addresses on signup')"
                       :description="$t('New users get a code by email and must enter it before the account is created.')"/>
    </div>
</template>
