<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Modules\Network\NetworkMode;

trait SwitchesNetworkMode
{
    private function requireMultisite()
    {
        if (!is_multisite()) {
            $this->markTestSkipped('Multisite only: run with WP_MULTISITE=1.');
        }
    }

    private function switchOn()
    {
        update_site_option('active_sitewide_plugins', [
            plugin_basename(FLUENT_AUTH_PLUGIN_PATH . 'fluent-security.php') => time()
        ]);
        update_site_option(NetworkMode::OPTION, 'yes');

        NetworkMode::reset();
        NetworkMode::register();
        Helper::resetStatics();

        $this->assertTrue(NetworkMode::isOn());
    }
}
