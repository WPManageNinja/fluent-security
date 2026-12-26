<script type="text/babel">
import isEmpty from 'lodash/isEmpty';
import icons from './icons';
import BaselinePanel from './_BaselinePanel.vue';

/*
 * The right-hand column: how scanning is set up on this site.
 *
 * Deliberately not a second copy of the result. The column beside it is what one scan
 * found; this is the standing arrangement - whether it runs on its own, where the alert
 * goes, and what it has been told to stop mentioning.
 */
export default {
    name: 'ScannerWidgets',
    components: {
        BaselinePanel
    },
    props: {
        settings: {
            type: Object,
            required: true
        },
        ignores: {
            type: Object,
            required: true
        },
        /* How much of wp-content the last scan could actually vouch for. */
        coverage: {
            type: Object,
            default: null
        },
        /* The site's own record of what the directory cannot vouch for. Owned by the screen. */
        baseline: {
            type: Object,
            default: () => ({exists: false, units: 0, files: 0, changed: 0, taken_at: '', coverable: 0})
        },
        baselineBusy: {
            type: Boolean,
            default: false
        }
    },
    emits: ['snapshot', 'clear-baseline'],
    data() {
        return {
            icons,
            scheduling: {
                auto_scan: this.settings.auto_scan,
                scan_interval: this.settings.scan_interval
            },
            /* Open only while the interval is being chosen, so the panel is not a form by default. */
            editingSchedule: false,
            saving: false
        }
    },
    computed: {
        hasIgnores() {
            return !isEmpty(this.ignores.folders) || !isEmpty(this.ignores.files);
        },
        hasCoverage() {
            return this.coverage && this.coverage.total > 0;
        },
        /*
         * Said as a fraction of everything installed, not of everything checkable. "14 of 14"
         * out of twenty-six installed plugins would be a true sentence and a misleading one.
         */
        coverageLabel() {
            // translators: %1$s is the number of plugins and themes checked, %2$s the number installed
            return this.$t('%1$s of %2$s', this.coverage.checked, this.coverage.total);
        },
        isConnected() {
            return this.settings.status === 'active';
        },
        isScheduled() {
            return this.isConnected && this.settings.auto_scan === 'yes';
        },
        /*
         * Disowned from the alerts dashboard, and still holding a working key - one click puts
         * it back. The only rejection this component ever draws.
         *
         * The other two, `revoked` and `legacy`, both set status to `unregistered` (see
         * IntegrityHelper::markRelayRejected), and this component is rendered only for
         * active/self/disabled. They are RegisterPromt.vue's to say, and it says them. Branches
         * for them lived here too and could never run.
         */
        relayDisabled() {
            return this.settings.relay_rejection === 'disabled';
        },
        /*
         * Why the relay refused, in the most specific words available.
         *
         * Three sources, in order. A reason we have a sentence for wins, because ours is
         * translated and the relay's is English whatever the site's language. Failing that,
         * the relay's own message - it knows things this build cannot, and a cause added
         * over there should reach the reader without waiting for a plugin release. Failing
         * both, null, and the generic paragraph stands as it always has.
         *
         * Interpolated as text, never v-html: this string arrives over the network.
         */
        relayReason() {
            const known = {
                superseded: '__relay_reason_superseded__',
                removed: '__relay_reason_removed__'
            };

            const key = known[this.settings.relay_rejection_reason];

            if (key) {
                return this.$t(key);
            }

            return this.settings.relay_rejection_note || null;
        },
        /*
         * One map, so the picker and the row that reports the choice cannot drift into naming
         * the same interval two different ways.
         */
        intervalLabels() {
            return {
                hourly: this.$t('Every hour'),
                six_hourly: this.$t('Every 6 hours'),
                twelve_hourly: this.$t('Every 12 hours'),
                daily: this.$t('Every day')
            };
        },
        intervalLabel() {
            return this.intervalLabels[this.settings.scan_interval] || this.intervalLabels.daily;
        },
        lastScan() {
            if (!this.settings.last_checked_human) {
                return this.$t('Not run yet');
            }

            return this.$t('%s ago', this.settings.last_checked_human);
        }
    },
    methods: {
        /*
         * Always opened on what is actually saved. The picker is reachable twice over now, and
         * a second visit that still showed the first visit's abandoned choice would be offering
         * to save something nobody asked for.
         */
        startEditingSchedule() {
            this.scheduling.scan_interval = this.settings.scan_interval;
            this.editingSchedule = true;
        },
        cancelEditingSchedule() {
            this.scheduling.scan_interval = this.settings.scan_interval;
            this.editingSchedule = false;
        },
        saveSchedulingSettings() {
            this.saving = true;
            this.scheduling.auto_scan = 'yes';

            this.$post('security-scan-settings/scan/update-schedule-scan', this.scheduling)
                .then(response => {
                    this.$notify.success(response.message);
                    this.settings.auto_scan = response.settings.auto_scan;
                    this.settings.scan_interval = response.settings.scan_interval;
                    this.editingSchedule = false;
                })
                .catch(errors => {
                    this.$handleError(errors);
                })
                .finally(() => {
                    this.saving = false;
                });
        },
        disableSchedule() {
            this.saving = true;

            this.$post('security-scan-settings/scan/update-schedule-scan', {
                auto_scan: 'no',
                scan_interval: this.scheduling.scan_interval
            })
                .then(response => {
                    this.$notify.success(response.message);
                    this.scheduling.auto_scan = 'no';
                    this.settings.auto_scan = response.settings.auto_scan;
                    this.settings.scan_interval = response.settings.scan_interval;
                })
                .catch(errors => {
                    this.$handleError(errors);
                })
                .finally(() => {
                    this.saving = false;
                });
        },
        /*
         * Disconnecting, which is a good deal more than the link used to admit.
         *
         * It tells the relay to stop accepting this site and then clears the credentials here,
         * and the key is the only copy - there is no reconnecting afterwards, only registering
         * again and confirming a new key by email. It was a bare link reading "please click
         * here" at the end of a sentence about changing an email address, with no confirmation
         * at all, next to a reset of the ignore list that asks for one.
         */
        resetApi() {
            this.$confirm(this.$t('__disconnect_confirm__'), {
                type: 'warning',
                showCancelButton: true,
                cancelButtonText: this.$t('Cancel'),
                confirmButtonText: this.$t('Yes, disconnect')
            }).then(() => {
                this.saving = true;

                this.$post('security-scan-settings/scan/reset-api')
                    .then(response => {
                        this.$notify.success(response.message);
                        window.location.reload();
                    })
                    .catch(errors => {
                        this.$handleError(errors);
                    })
                    .finally(() => {
                        this.saving = false;
                    });
            }).catch(() => {
                // Dismissed - nothing to do.
            });
        },
        /*
         * The owner re-enabled this site on the dashboard; find out whether they actually did.
         *
         * The server posts a report as the probe rather than taking the click at its word - a
         * still-disabled site answers with the same refusal, and the panel goes back to saying
         * so instead of showing a connection that is not there.
         */
        resumeReporting() {
            this.saving = true;

            this.$post('security-scan-settings/scan/resume-reporting')
                .then(response => {
                    this.$notify.success(response.message);
                    window.location.reload();
                })
                .catch(errors => {
                    this.$handleError(errors);

                    /*
                     * A refusal still moves this site: still-disabled puts it back where it
                     * was, and an unreachable relay leaves it reporting but unconfirmed. Take
                     * the state the server reports rather than reloading, which would throw
                     * away the message explaining why.
                     */
                    const settings = errors && errors.data && errors.data.settings;

                    if (settings) {
                        Object.assign(this.settings, settings);
                    }
                })
                .finally(() => {
                    this.saving = false;
                });
        },
        resetIgnores() {
            this.$confirm(this.$t('Clear the ignore list? The next scan will report those files and folders again. The files themselves are not changed.'), {
                type: 'warning',
                showCancelButton: true,
                cancelButtonText: this.$t('Cancel'),
                confirmButtonText: this.$t('Yes, Reset')
            }).then(() => {
                this.saving = true;

                this.$post('security-scan-settings/scan/reset-ignores')
                    .then(response => {
                        this.$notify.success(response.message);
                        window.location.reload();
                    })
                    .catch(errors => {
                        this.$handleError(errors);
                    })
                    .finally(() => {
                        this.saving = false;
                    });
            }).catch(() => {
                // Dismissed - nothing to do.
            });
        }
    }
}
</script>

<template>
    <aside class="fls_page_aside" v-loading="saving">
        <div class="fls_aside_block">
            <h3>{{ $t('Scheduled Scanning') }}</h3>

            <!--
                Choosing the interval. Reached from either state - switching scheduling on for
                the first time, and changing how often it runs afterwards - so the form is one
                block rather than a copy inside each.
            -->
            <template v-if="editingSchedule">
                <el-form label-position="top">
                    <el-form-item :label="$t('How often')">
                        <el-select v-model="scheduling.scan_interval"
                                   :placeholder="$t('Choose how often')">
                            <el-option v-for="(label, value) in intervalLabels"
                                       :key="value" :label="label" :value="value"/>
                        </el-select>
                    </el-form-item>
                </el-form>

                <div class="fls_scan_aside_actions">
                    <el-button type="primary" size="small" :disabled="saving"
                               @click="saveSchedulingSettings">
                        {{ $t('Save') }}
                    </el-button>
                    <el-button size="small" @click="cancelEditingSchedule">
                        {{ $t('Cancel') }}
                    </el-button>
                </div>
            </template>

            <!-- Running on a schedule: what it does, how often, and how to stop it. -->
            <template v-else-if="isScheduled">
                <ul class="fls_scan_facts">
                    <li>
                        <span class="fls_scan_fact_label">{{ $t('Runs') }}</span>
                        <span class="fls_scan_fact_value">{{ intervalLabel }}</span>
                    </li>
                    <li>
                        <span class="fls_scan_fact_label">{{ $t('Alerts go to') }}</span>
                        <span class="fls_scan_fact_value">{{ settings.account_email_id }}</span>
                    </li>
                </ul>

                <p class="fls_note">{{ $t('__autoscan_active_desc__') }}</p>

                <div class="fls_scan_aside_actions">
                    <el-button size="small" @click="startEditingSchedule">
                        {{ $t('Change interval') }}
                    </el-button>
                    <el-button size="small" :disabled="saving" @click="disableSchedule">
                        {{ $t('Turn off') }}
                    </el-button>
                </div>
            </template>

            <!-- Has an API key, has not switched scheduling on. -->
            <template v-else-if="isConnected">
                <p>{{ $t('__autoscan_promo__') }}</p>

                <div class="fls_scan_aside_actions">
                    <el-button type="primary" size="small" @click="startEditingSchedule">
                        {{ $t('Turn on scheduled scans') }}
                    </el-button>
                </div>
            </template>

            <!-- Switched off on the dashboard. The key still works, so this is one click away. -->
            <template v-else-if="relayDisabled">
                <p v-if="relayReason" class="fls_relay_notice">{{ relayReason }}</p>
                <p class="fls_relay_notice">{{ $t('__relay_disabled_desc__') }}</p>

                <div class="fls_scan_aside_actions">
                    <el-button type="primary" size="small" :disabled="saving" @click="resumeReporting">
                        {{ $t('Resume alerts') }}
                    </el-button>
                </div>
            </template>

            <!-- Scanning without the service: no key, so no alerts to send. -->
            <template v-else>
                <p>
                    {{ $t('Connect this site with a free key to scan on a schedule and get an email when a file changes.') }}
                </p>

                <div class="fls_scan_aside_actions">
                    <el-button type="primary" size="small"
                               @click="$router.push({name: 'security_scan_register'})">
                        {{ $t('Set up scheduled scans') }}
                    </el-button>
                </div>
            </template>
        </div>

        <!-- Nobody without a connection has a dashboard to open. -->
        <div v-if="isConnected || relayDisabled" class="fls_aside_block">
            <h3>{{ $t('Alerts Dashboard') }}</h3>

            <p v-if="isConnected">{{ $t('__disconnect_note__') }}</p>

            <template v-if="settings.dashboard_url">
                <p v-if="settings.account_email_id">
                    <!-- translators: %s is an email address -->
                    {{ $t('Your dashboard shows all your connected sites and can also send alerts to Telegram. Sign in with %s. You do not need a password.', settings.account_email_id) }}
                </p>

                <div class="fls_scan_aside_actions">
                    <el-button tag="a" size="small" :href="settings.dashboard_url"
                               target="_blank" rel="noopener">
                        {{ $t('Open alerts dashboard') }}
                    </el-button>
                </div>
            </template>

            <p v-if="isConnected" class="fls_note">
                <a href="#" @click.prevent="resetApi()">{{ $t('Disconnect this site') }}</a>
            </p>
        </div>

        <div class="fls_aside_block">
            <h3>{{ $t('Last Scan') }}</h3>

            <ul class="fls_scan_facts">
                <li>
                    <span class="fls_scan_fact_label">{{ $t('Ran') }}</span>
                    <span class="fls_scan_fact_value">{{ lastScan }}</span>
                </li>
                <li v-if="settings.last_checked_human">
                    <span class="fls_scan_fact_label">{{ $t('Result') }}</span>
                    <span class="fls_scan_fact_value">
                        <span class="fls_tag" :class="settings.is_ok === 'yes' ? 'is_success' : 'is_warning'">
                            {{ settings.is_ok === 'yes' ? $t('No changes') : $t('Found changes') }}
                        </span>
                    </span>
                </li>
            </ul>

            <!--
                Said here because the scheduled scan has nowhere else to say it. It runs
                unattended, so a site whose host blocks outgoing requests to wordpress.org
                stops being scanned and looks exactly like a site with nothing to report.
                Text, never v-html: the sentence is written by ChecksumException.
            -->
            <p v-if="settings.last_scan_error" class="fls_note is_warning">
                {{ settings.last_scan_error }}
            </p>
        </div>

        <!--
            What the scan was able to cover. Only plugins and themes from the WordPress.org
            directory have an official copy to compare against, so this is where the shortfall
            gets stated plainly rather than left to be inferred from a clean result.
        -->
        <div v-if="hasCoverage" class="fls_aside_block">
            <h3>{{ $t('Plugins & Themes') }}</h3>

            <ul class="fls_scan_facts">
                <li>
                    <span class="fls_scan_fact_label">{{ $t('Checked') }}</span>
                    <span class="fls_scan_fact_value">{{ coverageLabel }}</span>
                </li>
                <li v-if="coverage.with_issues">
                    <span class="fls_scan_fact_label">{{ $t('With changes') }}</span>
                    <span class="fls_scan_fact_value">
                        <span class="fls_tag is_warning">{{ coverage.with_issues }}</span>
                    </span>
                </li>
                <!-- Its own line, above the coverage note: a finding, not a gap. -->
                <li v-if="coverage.suspicious">
                    <span class="fls_scan_fact_label">{{ $t('Versions not on WordPress.org') }}</span>
                    <span class="fls_scan_fact_value">
                        <span class="fls_tag is_blocked">{{ coverage.suspicious }}</span>
                    </span>
                </li>
            </ul>

            <p v-if="coverage.unverifiable" class="fls_note">
                <!-- translators: %s is the number of plugins and themes -->
                {{ $_n('%s item is not from WordPress.org, so there is no official copy to compare it with.', '%s items are not from WordPress.org, so there is no official copy to compare them with.', coverage.unverifiable) }}
            </p>
        </div>

        <!--
            Directly under the coverage it completes: the panel above says what cannot be
            checked against WordPress.org, and this is the only other thing there is to check
            those against - the site's own record of them.
        -->
        <baseline-panel :baseline="baseline" :busy="baselineBusy"
                        @snapshot="$emit('snapshot', $event)"
                        @clear="$emit('clear-baseline')"/>

        <div v-if="hasIgnores" class="fls_aside_block">
            <h3>
                {{ $t('Ignored Files & Folders') }}
                <el-button text size="small" @click="resetIgnores()">{{ $t('Reset') }}</el-button>
            </h3>

            <ul class="fls_scan_ignores">
                <li v-for="folder in ignores.folders" :key="folder">
                    <span v-html="icons.folder"></span>
                    <span>{{ folder }}</span>
                </li>
                <li v-for="file in ignores.files" :key="file">
                    <span v-html="icons.file"></span>
                    <span>{{ file }}</span>
                </li>
            </ul>
        </div>
    </aside>
</template>
