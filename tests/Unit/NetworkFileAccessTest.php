<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Services\Checks\Registry;
use FluentAuth\App\Services\SecurityChecks;

/**
 * Who gets the file checks, the scan and the recovery screen.
 *
 * A network shares one copy of its files, so there they are the network admin's. On a
 * single site they stay with whoever runs the plugin.
 */
class NetworkFileAccessTest extends BaseTestCase
{
    /** @var int */
    private $admin;

    /** @var string */
    private $dump;

    public function setUp(): void
    {
        parent::setUp();

        $this->admin = self::factory()->user->create(['role' => 'administrator']);
        wp_set_current_user($this->admin);

        $this->dump = untrailingslashit(ABSPATH) . '/fls-probe-dump.sql';
        file_put_contents($this->dump, 'x');

        Registry::reset();
    }

    public function tearDown(): void
    {
        unlink($this->dump);
        Registry::reset();
        wp_set_current_user(0);

        parent::tearDown();
    }

    public function test_an_administrator_of_a_single_site_gets_all_of_it()
    {
        if (is_multisite()) {
            $this->markTestSkipped('Single site only.');
        }

        $this->assertSame([], $this->refusedRoutes());
        $this->assertStringContainsString('fls-probe-dump.sql', wp_json_encode(Registry::summary()));
        $this->assertContains('integrity_scan', array_column(SecurityChecks::get()['items'], 'key'));
    }

    public function test_on_multisite_a_site_administrator_gets_none_of_it()
    {
        $this->requireMultisite();

        $this->assertSame($this->fileRoutes(), $this->refusedRoutes());

        $summary = Registry::summary();
        $this->assertStringNotContainsString('fls-probe-dump.sql', wp_json_encode($summary));

        $groups = array_column(array_merge($summary['findings'], $summary['accepted'], $summary['passed']), 'group');
        $this->assertNotContains('files', $groups);
        $this->assertContains('login', $groups);

        $this->assertWPError(Registry::accept('backup_files', 'backup_files'));
    }

    public function test_on_multisite_a_network_admin_gets_all_of_it()
    {
        $this->requireMultisite();
        grant_super_admin($this->admin);

        $this->assertSame([], $this->refusedRoutes());
        $this->assertStringContainsString('fls-probe-dump.sql', wp_json_encode(Registry::summary()));
    }

    private function requireMultisite()
    {
        if (!is_multisite()) {
            $this->markTestSkipped('Multisite only: run with WP_MULTISITE=1.');
        }
    }

    /**
     * Read from the registered routes, so one added later under these paths is covered too.
     *
     * @return string[] "METHOD path"
     */
    private function fileRoutes()
    {
        return array_keys($this->filePermissions());
    }

    /** @return string[] */
    private function refusedRoutes()
    {
        $refused = array_filter($this->filePermissions(), function ($permission) {
            return !call_user_func($permission, new \WP_REST_Request());
        });

        return array_keys($refused);
    }

    /** @return callable[] keyed by "METHOD path" */
    private function filePermissions()
    {
        $permissions = [];

        foreach (rest_get_server()->get_routes('fluent-auth') as $path => $handlers) {
            if (!preg_match('#^/fluent-auth/(baseline|recovery|security-scan-settings)(/|$)#', $path)) {
                continue;
            }

            foreach ($handlers as $handler) {
                $permissions[key($handler['methods']) . ' ' . $path] = $handler['permission_callback'];
            }
        }

        $this->assertGreaterThanOrEqual(25, count($permissions));

        return $permissions;
    }
}
