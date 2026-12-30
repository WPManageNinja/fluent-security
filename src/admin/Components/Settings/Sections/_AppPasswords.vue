<script type="text/babel">
import SettingRow from '../_SettingRow.vue';

/**
 * Who can use application passwords, asked as one question.
 *
 * It is stored as two settings, `disable_app_login` and `app_password_roles`, and a switch
 * saying "Block" beside a list of who is allowed made the reader join the two themselves.
 *
 * No recommendation on purpose. Blocking these is sound hardening on a site that does not
 * use them and breaks every integration on a site that does, so there is no answer to
 * recommend - which is why "apply recommended" leaves them alone.
 */
export default {
    name: 'AppPasswordsSection',
    components: {SettingRow},
    props: {
        settings: {type: Object, required: true},
        user_roles: {type: Array, default: () => []},
        app_password_counts: {type: Array, default: () => []}
    },
    data() {
        return {
            /* Kept apart from the list: emptying it to pick others must not switch to "Everyone". */
            choosing: false,
            lastRoles: []
        }
    },
    computed: {
        roles() {
            return this.settings.app_password_roles || [];
        },
        access: {
            get() {
                if (this.settings.disable_app_login === 'yes') {
                    return 'nobody';
                }

                return this.choosing ? 'roles' : 'everyone';
            },
            set(access) {
                if (this.roles.length) {
                    this.lastRoles = this.roles;
                }

                this.choosing = access === 'roles';
                this.settings.disable_app_login = access === 'nobody' ? 'yes' : 'no';
                this.settings.app_password_roles = access === 'everyone' ? [] : this.lastRoles;

                if (this.choosing && !this.roles.length) {
                    this.settings.app_password_roles = this.user_roles
                        .map(role => role.id)
                        .filter(id => id === 'administrator');
                }
            }
        },
        refusedCount() {
            if (this.access === 'everyone' || (this.access === 'roles' && !this.roles.length)) {
                return 0;
            }

            return this.app_password_counts
                .filter(row => this.access === 'nobody' || !row.roles.some(role => this.roles.includes(role)))
                .reduce((total, row) => total + row.count, 0);
        },
        refusedTitle() {
            // translators: %s is how many application passwords the chosen setting refuses
            return this.$_n('%s application password will not work', '%s application passwords will not work', this.refusedCount);
        }
    },
    watch: {
        /* Replaced as a whole after a save, so the choice shown is the one that was stored. */
        settings: {
            immediate: true,
            handler() {
                this.choosing = this.roles.length > 0;
                this.lastRoles = [];
            }
        }
    }
};
</script>

<template>
    <div>
        <SettingRow :label="$t('Who can use application passwords')"
                    :description="$t('An app signs in with one instead of the user\'s own password. Signing in through a browser is not affected.')">
            <el-radio-group v-model="access" :aria-label="$t('Who can use application passwords')">
                <el-radio-button value="everyone" :label="$t('Everyone')"/>
                <el-radio-button value="roles" :label="$t('Chosen roles')"/>
                <el-radio-button value="nobody" :label="$t('Nobody')"/>
            </el-radio-group>
        </SettingRow>

        <SettingRow v-if="access === 'roles'" :label="$t('Roles that can use them')"
                    :description="$t('A user with several roles needs only one of them on the list.')"
                    :hint="roles.length ? '' : $t('With no role here, everyone can use them.')">
            <el-select v-model="settings.app_password_roles" clearable :multiple="true"
                       :placeholder="$t('Pick at least one role')">
                <el-option v-for="role in user_roles" :value="role.id" :label="role.title"
                           :key="role.id"></el-option>
            </el-select>
        </SettingRow>

        <p v-if="refusedCount" class="fls_2fa_note is_warn">
            <strong>{{ refusedTitle }}</strong>
            {{ $t('Backup services, mobile apps and other tools that use them cannot sign in. The passwords are kept, so they work again if you allow them later.') }}
        </p>
    </div>
</template>
