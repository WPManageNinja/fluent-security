<script type="text/babel">
/**
 * What setup actually changed, and where to go next.
 *
 * Every line here is something the server reported writing, not a list of features the
 * plugin has. That is the difference between a summary and a congratulation, and it is why
 * this screen does not tell anybody their site is secure: no plugin is in a position to
 * promise that, and a claim like it on the last screen of a wizard is the point at which a
 * security tool starts training people not to believe it.
 *
 * A site that answered no to everything sees a shorter, honest version rather than an
 * invented achievement.
 */
import OptinForm from '../Optin/_OptinForm.vue';

export default {
    name: 'OnboardingSummary',
    components: {OptinForm},
    props: {
        applied: {
            type: Array,
            default: () => []
        },
        steps: {
            type: Array,
            default: () => []
        }
    },
    data() {
        return {
            /*
             * Mirrors the app-wide flag rather than reading it directly, so the panel can
             * fold away the moment it is answered. `optin_required` is what decides whether
             * it is drawn at all; this only decides whether it is still drawn now.
             */
            askOptin: this.appVars.optin_required
        };
    },
    methods: {
        /*
         * Only a refusal takes the panel away - see the same note on the dashboard aside.
         * Hiding it on any answer unmounted the form's success state before anybody could
         * read the instruction in it.
         */
        onOptinAnswered(answer) {
            if (answer === 'dismissed') {
                this.askOptin = false;
            }
        }
    },
    computed: {
        changedNothing() {
            return !this.applied.length;
        }
    }
};
</script>

<template>
    <div class="fls_onb_done">
        <div class="fls_onb_done_inner">

            <div class="fls_onb_done_symbol" aria-hidden="true"><span class="dashicons dashicons-yes"></span></div>
            <p class="fls_eyebrow">{{ $t('Setup complete') }}</p>

            <h1 class="fls_onb_headline" tabindex="-1">
                {{ $t('Your settings have been saved') }}
            </h1>

            <p v-if="changedNothing" class="fls_onb_done_lead">
                {{
                    $t('Your choices are saved. The security checklist shows what is still worth doing.')
                }}
            </p>
            <p v-else class="fls_onb_done_lead">
                {{ $t('These are now on. You can change any of them in Settings.') }}
            </p>

            <ul v-if="!changedNothing" class="fls_onb_done_list">
                <li v-for="(line, i) in applied" :key="i">
                    <span class="dashicons dashicons-yes" aria-hidden="true"></span>
                    <span>{{ line }}</span>
                </li>
            </ul>

            <div class="fls_onb_done_next">
                <h2 class="fls_onb_done_next_title">{{ $t('Worth doing next') }}</h2>
                <ul class="fls_onb_done_next_list">
                    <li>
                        <router-link :to="{name: 'security_findings'}">{{ $t('Review the security checklist') }}</router-link>
                        <span>{{ $t('What this setup did not cover, and why each item matters.') }}</span>
                    </li>
                    <!--
                        Pointed to rather than asked. Requiring a second step before anybody
                        has set one up is not a wizard question - see the note in
                        Steps/_TwoFactor.vue - but it is the setting people go looking for
                        next, so the way to it is on the screen they finish on.
                    -->
                    <li>
                        <router-link :to="{name: 'settings_general', query: {section: 'two_fa'}}">{{ $t('Require two-factor for administrators') }}</router-link>
                        <span>{{ $t('Set up your own method first, then make it required for the roles that matter.') }}</span>
                    </li>
                    <li>
                        <router-link :to="{name: 'settings_ip_rules'}">{{ $t('Add your own address to the allow list') }}</router-link>
                        <span>{{ $t('So the attempt limit can never lock you out of your own site.') }}</span>
                    </li>
                    <li v-if="appVars.can_manage_network">
                        <router-link :to="{name: 'security_scans'}">{{ $t('Set up file monitoring') }}</router-link>
                        <span>{{ $t('Compare your WordPress files with the originals and flag any changes.') }}</span>
                    </li>
                </ul>
            </div>

            <!--
                The last thing the wizard asks, and the only thing on this screen that is
                for us rather than for the site. Under the security guidance on purpose: a
                mailing list should not outrank the checklist on the screen that hands
                somebody their finished setup.
            -->
            <section v-if="askOptin" class="fls_onb_done_optin" :aria-label="$t('Subscribe to updates')">
                <h2 class="fls_onb_done_next_title">{{ $t('Stay updated') }}</h2>
                <optin-form layout="wide" @answered="onOptinAnswered"/>
            </section>

            <div class="fls_onb_done_actions">
                <router-link class="el-button el-button--primary" :to="{name: 'dashboard'}">
                    {{ $t('Go to the dashboard') }}
                </router-link>
                <router-link class="el-button" :to="{name: 'settings_general'}">
                    {{ $t('See all settings') }}
                </router-link>
            </div>
        </div>
    </div>
</template>
