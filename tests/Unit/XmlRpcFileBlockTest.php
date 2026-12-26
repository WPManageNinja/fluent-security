<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\BasicTasksHandler;
use FluentAuth\App\Http\Controllers\SettingsController;
use FluentAuth\App\Services\SecurityChecks;

/**
 * "Block the xmlrpc.php file completely", which only applies under the switch it hangs off.
 *
 * Its own class, and its own process: a define() cannot be taken back.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class XmlRpcFileBlockTest extends BaseTestCase
{
    private function isBlocked($parent, $file)
    {
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), [
            'disable_xmlrpc'    => $parent,
            'block_xmlrpc_file' => $file
        ]));
        Helper::resetStatics();

        return (new BasicTasksHandler())->isBlockedXmlRpcFileRequest();
    }

    public function testOnlyBothSwitchesTogetherBlockTheFile()
    {
        $this->assertFalse($this->isBlocked('yes', 'yes'), 'any other request is left alone');

        define('XMLRPC_REQUEST', true);

        $this->assertTrue($this->isBlocked('yes', 'yes'));
        $this->assertFalse($this->isBlocked('yes', 'no'));
        $this->assertFalse($this->isBlocked('no', 'yes'), 'a leftover value does nothing on its own');
        $this->assertFalse($this->isBlocked('no', 'no'));
    }

    public function testItIsOffByDefaultAndNeverRecommended()
    {
        delete_option('__fls_auth_settings');
        Helper::resetStatics();

        $this->assertSame('no', Helper::getSetting('block_xmlrpc_file'));
        $this->assertArrayNotHasKey('block_xmlrpc_file', Helper::getRecommendedSettings());
    }

    private function saveFromTheScreen($parent, $file)
    {
        $request = new \WP_REST_Request();
        $request->set_param('settings', array_merge(Helper::getAuthSettings(), [
            'disable_xmlrpc'    => $parent,
            'block_xmlrpc_file' => $file
        ]));

        SettingsController::updateSettings($request);
        Helper::resetStatics();
    }

    public function testTheSettingsScreenSavesIt()
    {
        $this->saveFromTheScreen('yes', 'yes');

        $this->assertSame('yes', Helper::getSetting('block_xmlrpc_file'));
    }

    public function testTheChecklistDoesNotBringBackABlockThatWasTurnedOff()
    {
        $this->saveFromTheScreen('yes', 'yes');
        $this->saveFromTheScreen('no', 'yes');

        SecurityChecks::apply('disable_xmlrpc');
        Helper::resetStatics();

        $this->assertSame('yes', Helper::getSetting('disable_xmlrpc'));
        $this->assertSame('no', Helper::getSetting('block_xmlrpc_file'));
    }

    public function testTheBlockRunsRightAfterTheSettingsMigration()
    {
        global $wp_filter;

        $priorities = [];
        foreach ($wp_filter['plugins_loaded']->callbacks as $priority => $callbacks) {
            foreach ($callbacks as $callback) {
                if (is_array($callback['function']) && $callback['function'][1] === 'maybeBlockXmlRpcFile') {
                    $priorities[] = $priority;
                }
            }
        }

        $this->assertSame([2], $priorities);
    }
}
