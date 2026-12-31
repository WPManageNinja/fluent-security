<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Modules\Network\NetworkMode;

/**
 * A sign-in link opens the site it was asked for on, and the account it opens belongs to the
 * whole network.
 */
class NetworkMagicLinkTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int */
    private $shop;

    /** @var int a site with a domain of its own */
    private $members;

    public function setUp(): void
    {
        parent::setUp();
        $this->requireMultisite();

        $this->shop = self::factory()->blog->create(['path' => '/shop/']);
        $this->members = self::factory()->blog->create(['domain' => 'members.test', 'path' => '/']);
    }

    public function tearDown(): void
    {
        if (is_multisite()) {
            NetworkMode::reset();
        }

        parent::tearDown();
    }

    public function test_a_site_with_another_domain_sends_links_to_its_own_people_only()
    {
        $networkAdmin = self::factory()->user->create();
        grant_super_admin($networkAdmin);
        $stranger = self::factory()->user->create();
        $member = self::factory()->user->create();

        foreach ([$this->shop, $this->members] as $site) {
            add_user_to_blog($site, $networkAdmin, 'administrator');
            add_user_to_blog($site, $member, 'subscriber');
        }

        foreach (['separate setups', 'one setup'] as $mode) {
            if ($mode === 'one setup') {
                $this->switchOn();
            }

            $this->assertSame([true, true, true], $this->whoGetsLinks($this->shop, [$networkAdmin, $stranger, $member]), $mode);
            $this->assertSame([false, false, true], $this->whoGetsLinks($this->members, [$networkAdmin, $stranger, $member]), $mode);
        }
    }

    public function test_what_somebody_may_do_on_another_site_decides_too()
    {
        $shopEditor = self::factory()->user->create();
        add_user_to_blog($this->shop, $shopEditor, 'editor');
        add_user_to_blog($this->members, $shopEditor, 'subscriber');

        $ownEditor = self::factory()->user->create();
        add_user_to_blog($this->shop, $ownEditor, 'subscriber');
        add_user_to_blog($this->members, $ownEditor, 'editor');

        foreach (['separate setups', 'one setup'] as $mode) {
            if ($mode === 'one setup') {
                $this->switchOn();
            }

            $this->assertSame([true, true], $this->whoGetsLinks($this->shop, [$shopEditor, $ownEditor]), $mode);
            $this->assertSame([false, true], $this->whoGetsLinks($this->members, [$shopEditor, $ownEditor]), $mode);
        }
    }

    public function test_a_login_page_moved_to_the_main_domain_changes_nothing()
    {
        $networkAdmin = self::factory()->user->create();
        grant_super_admin($networkAdmin);
        add_filter('login_url', function () {
            return network_site_url('wp-login.php');
        });

        $this->assertSame([false], $this->whoGetsLinks($this->members, [$networkAdmin]));
    }

    /** @return bool[] */
    private function whoGetsLinks($site, $userIds)
    {
        return NetworkMode::onSite($site, function () use ($userIds) {
            Helper::resetStatics();

            return array_map(function ($userId) {
                return Helper::mayEmailSignInLink(get_userdata($userId));
            }, $userIds);
        });
    }
}
