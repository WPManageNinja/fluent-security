<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Services\IntegrityChecker\ExtensionChecker;
use FluentAuth\App\Services\IntegrityChecker\HarmlessFiles;

/**
 * What a scan leaves out of its report, and what must never hide behind the same names.
 */
class HarmlessFilesTest extends BaseTestCase
{
    private $dir;

    private $rootFiles = [];

    private $http = null;

    private $wpVersion;

    public function setUp(): void
    {
        parent::setUp();

        $this->wpVersion = $GLOBALS['wp_version'];
        $this->dir = get_temp_dir() . 'fls-harmless-' . wp_generate_password(8, false);
        wp_mkdir_p($this->dir);
    }

    public function tearDown(): void
    {
        foreach ($this->rootFiles as $file) {
            @unlink($file);
        }

        $items = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );

        foreach ($items as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }

        @rmdir($this->dir);

        if ($this->http) {
            remove_filter('pre_http_request', $this->http, 10);
        }

        $GLOBALS['wp_version'] = $this->wpVersion;

        foreach (['7.2', '7.1', '7.0', '6.9'] as $version) {
            delete_transient('fls_bundled_hashes_' . md5($version));
        }

        parent::tearDown();
    }

    private function write($name, $contents)
    {
        $path = $this->dir . '/' . $name;
        wp_mkdir_p(dirname($path));
        file_put_contents($path, $contents);

        return $path;
    }

    private function writeToRoot($name, $contents)
    {
        $path = ABSPATH . $name;
        $this->assertFileDoesNotExist($path);
        $this->rootFiles[] = $path;
        file_put_contents($path, $contents);

        return $path;
    }

    /**
     * @dataProvider quietNewFiles
     */
    public function test_a_new_file_that_cannot_do_anything_is_quiet($name, $contents)
    {
        $this->assertTrue(HarmlessFiles::isHarmless('new', $this->write($name, $contents)));
    }

    public function quietNewFiles()
    {
        return [
            'silence is golden'     => ['index.php', "<?php\n// Silence is golden.\n"],
            'silence, closed tag'   => ['index.php', "<?php /* Silence is golden. */ ?>\n"],
            'empty index.php'       => ['index.php', ''],
            'plain text index.php'  => ['index.php', 'Kangaroos cannot jump here'],
            'plain text index.html' => ['index.html', 'Kangaroos cannot jump here'],
            'translations'          => ['akismet-fr_FR.l10n.php', "<?php\nreturn ['domain'=>'akismet','messages'=>['Spam'=>'Indésirable','%s item'=>'%s a' . \"\\0\" . '%s b']];"],
            'old array syntax'      => ['x.l10n.php', "<?php return array('a' => array('b' => 'c'));"],
            'stylesheet'            => ['style.css', 'body { color: red }'],
            'picture'               => ['a.png', "\x89PNG\r\n\x1a\n\0\0<? binary"],
            'drawing'               => ['a.svg', '<?xml version="1.0"?><svg><path d="M0 0"/></svg>'],
            'data'                  => ['config.json', '{"a": 1}'],
            'log'                   => ['error_log', 'PHP Warning'],
            'git settings'          => ['.gitignore', "node_modules\n"],
            'host php.ini'          => ['php.ini', "[PHP]\r\nmemory_limit = 256M\r\nauto_prepend_file =\r\n;extension=evil.so\r\nallow_url_include = \"Off\"\r\n"],
            'host .user.ini'        => ['.user.ini', "upload_max_filesize = 64M\nauto_append_file = none ; nothing\n"],
        ];
    }

    /**
     * @dataProvider reportedNewFiles
     */
    public function test_the_same_names_are_reported_when_the_contents_can_run($name, $contents)
    {
        $this->assertFalse(HarmlessFiles::isHarmless('new', $this->write($name, $contents)));
    }

    public function reportedNewFiles()
    {
        return [
            'code under the comment'     => ['index.php', "<?php\n// Silence is golden.\n@eval(\$_POST['x']);"],
            'code after a closed tag'    => ['index.php', "<?php // Silence is golden ?><?php system('id');"],
            'include'                    => ['index.php', "<?php include 'logo.png';"],
            'string used as a function'  => ['index.php', "<?php return 'system'('id');"],
            'array used as a function'   => ['index.php', "<?php return ['A', 'b']('id');"],
            'old array as a function'    => ['index.php', "<?php return array('A', 'b')('id');"],
            'backticks'                  => ['index.php', '<?php return [`id`];'],
            'echo tag'                   => ['index.php', "<?='x';"],
            'short tag'                  => ['index.php', "<? system('id');"],
            'data after halt'            => ['index.php', '<?php __halt_compiler(); x'],
            'html page'                  => ['index.php', '<h1>Hacked</h1>'],
            'page as index.html'         => ['index.html', '<script src="//evil.test"></script>'],
            'code in translations'       => ['x.l10n.php', "<?php return ['a' => shell_exec('id')];"],
            'interpolated translations'  => ['x.l10n.php', '<?php return ["a" => "{$_GET[0]}"];'],
            'php in a stylesheet'        => ['style.css', "body{}\n<?php system('id');"],
            'short tag in a stylesheet'  => ['style.css', '<? system($_GET[0]) ?>'],
            'php in a picture'           => ['a.png', "\x89PNG\0\0<?php system('id');"],
            'echo tag, namespaced call'  => ['style.css', "<?=\\system('id');?>"],
            'echo tag, negated call'     => ['style.css', "<?=!system('id')?>"],
            'short tag after a null byte' => ['style.css', "\0<? system('id'); ?>"],
            'handler in a drawing'       => ['a.svg', '<svg/onload=alert(1)>'],
            'script link in a drawing'   => ['a.svg', '<svg><a href="javascript:alert(1)">x</a></svg>'],
            'preloaded file'             => ['php.ini', 'opcache.preload = /tmp/evil.php'],
            'echo tag in a picture'      => ['a.gif', "GIF89a\0<?=`\$_GET[0]`?>"],
            'script in a drawing'        => ['a.svg', '<svg><script>alert(1)</script></svg>'],
            'server include in styles'   => ['a.css', '<!--#exec cmd="id" -->'],
            'php as git settings'        => ['.gitignore', "<?php system('id');"],
            'shell script as data'       => ['a.json', "#!/bin/sh\nid"],
            'unknown php'                => ['cache.php', "<?php\n// Silence is golden.\n"],
            'unknown javascript'         => ['a.js', 'var a;'],
            'text file'                  => ['victims.txt', 'x'],
            'web page'                   => ['login.html', 'x'],
            'server rules'               => ['.htaccess', 'Options -Indexes'],
            'prepended file'             => ['.user.ini', 'auto_prepend_file = /tmp/evil.php'],
            'prepended after a bare CR'  => ['.user.ini', ";x\rauto_prepend_file=/tmp/evil.php"],
            'prepended after a section'  => ['php.ini', '[PATH=/x]auto_prepend_file=/tmp/evil.php'],
            'prepended, name with ;'     => ['.user.ini', 'auto_prepend_file = ";evil.php"'],
            'one of two values is off'   => ['.user.ini', "auto_append_file=evil.png\nauto_append_file=none"],
            'extension'                  => ['php.ini', 'extension=/tmp/evil.so'],
            'remote include'             => ['php.ini', 'allow_url_include = On'],
            'firewall file elsewhere'    => ['.user.ini', "auto_prepend_file = '/tmp/wordfence-waf.php'"],
        ];
    }

    public function test_a_file_too_large_to_read_is_reported()
    {
        $path = $this->write('style.css', '');
        $handle = fopen($path, 'r+');
        ftruncate($handle, HarmlessFiles::MAX_BYTES + 1);
        fclose($handle);
        clearstatcache();

        $this->assertFalse(HarmlessFiles::isHarmless('new', $path));

        /* PHP is taken apart in memory, so its limit is lower. */
        $php = "<?php return ['a' => '" . str_repeat('x', HarmlessFiles::MAX_CODE_BYTES) . "'];";
        $this->assertFalse(HarmlessFiles::isHarmless('new', $this->write('x.l10n.php', $php)));
    }

    public function test_changed_documents_are_quiet_and_changed_code_is_not()
    {
        foreach (['readme.html', 'readme.txt', 'license.txt', 'LICENSE.md', 'LICENSE', 'CHANGELOG', 'liesmich.html'] as $name) {
            $this->assertTrue(HarmlessFiles::isHarmless('modified', $this->write($name, '<h1>WordPress</h1>')), $name);
        }

        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('readme.html', '<form action="//evil.test">')));
        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('license.txt', '<?php system("id");')));
        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('license.php', '<?php')));
        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('license-check', 'x')));
        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('style.css', 'body{}')));
        $this->assertFalse(HarmlessFiles::isHarmless('modified', $this->write('index.php', '<?php // Silence is golden.')));
    }

    public function test_the_official_readme_counts_as_a_document()
    {
        $this->assertFileExists(ABSPATH . 'readme.html');
        $this->assertTrue(HarmlessFiles::isHarmless('modified', ABSPATH . 'readme.html'));
    }

    public function test_only_missing_files_the_site_would_miss_are_reported()
    {
        foreach (['.gitignore', '.nvmrc', 'readme.html', 'license.txt', 'composer.json', 'a.css', 'a.woff2', 'LICENSE'] as $name) {
            $this->assertTrue(HarmlessFiles::isHarmless('deleted', $this->dir . '/' . $name), $name);
        }

        foreach (['class-a.php', 'a.js', 'index.html', '.htaccess'] as $name) {
            $this->assertFalse(HarmlessFiles::isHarmless('deleted', $this->dir . '/' . $name), $name);
        }
    }

    /* The test copy of WordPress has a double slash in its paths; the plugins write clean ones. */
    private static function path($path)
    {
        return wp_normalize_path($path);
    }

    private function wordfenceLoader($plugins, $logs = "__DIR__.'/wp-content/wflogs/'")
    {
        return "<?php\n// Before removing this file, please verify the PHP ini setting `auto_prepend_file` does not point to this.\n\n"
            . "if (file_exists({$plugins})) {\n\tdefine(\"WFWAF_LOG_PATH\", {$logs});\n\tinclude_once {$plugins};\n}";
    }

    public function test_the_wordfence_loader_is_quiet_with_the_ini_that_points_to_it()
    {
        $loader = $this->writeToRoot('wordfence-waf.php', $this->wordfenceLoader("__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php'"));
        $this->assertTrue(HarmlessFiles::isHarmless('new', $loader));

        $ini = $this->write('.user.ini', "; Wordfence WAF\nauto_prepend_file = '" . ABSPATH . "wordfence-waf.php'\n; END Wordfence WAF\n");
        $this->assertTrue(HarmlessFiles::isHarmless('new', $ini));

        file_put_contents($loader, $this->wordfenceLoader("'" . self::path(WP_PLUGIN_DIR) . "/wordfence/waf/bootstrap.php'", "'" . self::path(WP_CONTENT_DIR) . "/wflogs/'"));
        $this->assertTrue(HarmlessFiles::isHarmless('new', $loader), 'Older versions write the full path.');
    }

    public function test_a_changed_firewall_loader_is_reported()
    {
        $plugin = "'" . self::path(WP_PLUGIN_DIR) . "/wordfence/waf/bootstrap.php'";
        $logs = "'" . self::path(WP_CONTENT_DIR) . "/wflogs/'";
        $good = $this->wordfenceLoader($plugin, $logs);
        $loader = $this->writeToRoot('wordfence-waf.php', '');

        $bad = [
            'code added'         => $good . "\n@include '/tmp/evil.php';",
            'text before'        => 'x' . $good,
            'another plugin dir' => $this->wordfenceLoader("'/tmp/plugins/wordfence/waf/bootstrap.php'", $logs),
            'another log dir'    => $this->wordfenceLoader($plugin, "'/tmp/wflogs/'"),
            'another constant'   => str_replace('WFWAF_LOG_PATH', 'ABSPATH', $good),
            'empty'              => ''
        ];

        foreach ($bad as $case => $contents) {
            file_put_contents($loader, $contents);
            $this->assertFalse(HarmlessFiles::isHarmless('new', $loader), $case);
        }

        $this->assertFalse(HarmlessFiles::isHarmless('new', $this->write('wordfence-waf.php', $good)), 'Not in the root.');
    }

    public function test_the_all_in_one_security_loader_is_quiet()
    {
        $plugin = "'" . self::path(WP_PLUGIN_DIR) . "/all-in-one-wp-security-and-firewall/classes/firewall/wp-security-firewall.php'";

        $loader = $this->writeToRoot('aios-bootstrap.php', "<?php\n/**\n * @version 1.0.2\n */\n"
            . "\$GLOBALS['aiowps_firewall_rules_path'] = '" . self::path(WP_CONTENT_DIR) . "/uploads/aios/firewall-rules/';\n\n"
            . "\$GLOBALS['aiowps_firewall_data'] = array(\n\t'ABSPATH' => '" . self::path(ABSPATH) . "',\n);\n\n"
            . "// Begin AIOWPSEC Firewall\nif (file_exists({$plugin})) {\n\tinclude_once({$plugin});\n}\n// End AIOWPSEC Firewall\n");

        $this->assertTrue(HarmlessFiles::isHarmless('new', $loader));

        file_put_contents($loader, str_replace("'ABSPATH' => '" . self::path(ABSPATH), "'ABSPATH' => '/tmp/", file_get_contents($loader)));
        $this->assertFalse(HarmlessFiles::isHarmless('new', $loader));
    }

    public function test_a_cut_off_name_needs_the_official_contents()
    {
        $long = 'wp-includes/php-ai-client/src/Providers/Contracts/' . str_repeat('A', 44) . '.php';
        $short = substr($long, 0, 90);
        $official = [$long => 'official', 'wp-login.php' => 'other'];

        $this->assertTrue(HarmlessFiles::isCutOffCopy($short, $short, 'official', $official));
        $this->assertFalse(HarmlessFiles::isCutOffCopy($short, $short, 'planted', $official));
        $this->assertFalse(HarmlessFiles::isCutOffCopy($short, $short, 'other', $official));
        $this->assertFalse(HarmlessFiles::isCutOffCopy('wp-login', 'wp-login', 'other', $official));
    }

    /* ------------------------------------------------------- plugins and themes */

    private function serve(array $manifest, array $coreByVersion = [])
    {
        $requests = new \ArrayObject();

        $this->http = function ($pre, $args, $url) use ($manifest, $coreByVersion, $requests) {
            $requests[] = $url;
            parse_str((string)wp_parse_url($url, PHP_URL_QUERY), $query);

            if (strpos($url, ExtensionChecker::PLUGIN_CHECKSUM_URL) === 0) {
                $body = ['files' => array_map(function ($contents) {
                    return ['md5' => md5($contents), 'sha256' => hash('sha256', $contents)];
                }, $manifest)];
            } else {
                $body = ['checksums' => isset($coreByVersion[$query['version']]) ? $coreByVersion[$query['version']] : false];
            }

            return ['response' => ['code' => 200], 'body' => json_encode($body), 'headers' => [], 'cookies' => []];
        };

        add_filter('pre_http_request', $this->http, 10, 3);

        return $requests;
    }

    private function scan(array $target = [], $withHarmless = false)
    {
        return (new ExtensionChecker())->scan(array_merge([
            'type'       => 'plugin',
            'key'        => 'demo/demo.php',
            'slug'       => 'demo',
            'name'       => 'Demo',
            'version'    => '1.0.0',
            'path'       => $this->dir,
            'rel_path'   => 'wp-content/plugins/demo',
            'verifiable' => true
        ], $target), $withHarmless);
    }

    public function test_a_plugin_scan_reports_only_what_matters()
    {
        $this->serve([
            'demo.php'               => '<?php // demo',
            'missing.php'            => '<?php // gone',
            'readme.txt'             => 'old readme',
            '.gitignore'             => 'x',
            'node_modules/a/a.js'    => 'var a',
            'node_modules/a/a.php'   => '<?php // a',
            '.git/hooks/x.php'       => '<?php // a',
            'trunk/demo.php'         => '<?php // demo'
        ]);

        $this->write('demo.php', '<?php // demo');
        $this->write('readme.txt', 'new readme');
        $this->write('error_log', 'PHP Warning');
        $this->write('storage/index.php', '<?php // Silence is golden.');
        $this->write('generated.css', 'a{}');
        $this->write('shell.php', '<?php // planted');

        $this->assertSame(['missing.php', 'node_modules/a/a.php', 'shell.php'], array_keys($this->scan()['files']));
    }

    /**
     * A reinstall replaces the whole folder. Files left out of the report still have to be
     * moved to quarantine first, or the owner loses them.
     */
    public function test_a_reinstall_is_told_about_harmless_files_too()
    {
        $this->serve(['demo.php' => '<?php // demo']);
        $this->write('demo.php', '<?php // demo');
        $this->write('generated.css', 'a{}');
        $this->write('error_log', 'PHP Warning');

        $this->assertSame([], $this->scan()['files']);
        $this->assertSame(['error_log', 'generated.css'], array_keys($this->scan([], true)['files']));
    }

    public function test_the_copy_wordpress_ships_is_not_a_change()
    {
        $GLOBALS['wp_version'] = '7.2';
        $folder = 'wp-content/plugins/' . basename($this->dir) . '/';

        $requests = $this->serve(
            ['demo.php' => '<?php // from the directory', 'other.php' => '<?php // other'],
            [
                '7.2' => [$folder . 'demo.php' => md5('<?php // in 7.2')],
                '7.1' => [$folder . 'demo.php' => md5('<?php // in 7.1'), $folder . 'dropped.php' => md5('<?php // dropped')]
            ]
        );

        $this->write('other.php', '<?php // other');

        $this->write('demo.php', '<?php // in 7.2');
        $this->assertSame([], $this->scan()['files']);
        $this->assertCount(2, $requests, 'Older releases are not asked when this one explains it.');

        $this->write('demo.php', '<?php // in 7.1');
        $this->assertSame([], $this->scan()['files'], 'WordPress updates leave the bundled copy as it was.');

        $this->write('dropped.php', '<?php // dropped');
        $this->write('demo.php', '<?php // in 7.2');
        $this->assertSame([], $this->scan()['files'], 'A file only an older release has.');

        $this->write('demo.php', '<?php // tampered');
        $this->assertSame(['demo.php'], array_keys($this->scan()['files']));

        $before = count($requests);
        $this->scan();
        $this->assertCount($before + 1, $requests, 'Only the plugin checksums; the releases are cached, even a failed one.');
    }

    public function test_a_changed_plugin_wordpress_does_not_ship_asks_one_release_only()
    {
        $GLOBALS['wp_version'] = '7.2';
        $requests = $this->serve(['demo.php' => '<?php // demo'], ['7.2' => ['wp-content/plugins/hello.php' => 'x']]);
        $this->write('demo.php', '<?php // tampered');

        $this->assertSame(['demo.php'], array_keys($this->scan()['files']));
        $this->assertCount(2, $requests);
    }

    public function test_a_missing_file_is_not_looked_up_in_wordpress_releases()
    {
        $requests = $this->serve(['demo.php' => '<?php // demo', 'gone.php' => '<?php // gone']);
        $this->write('demo.php', '<?php // demo');

        $this->assertSame(['gone.php'], array_keys($this->scan()['files']));
        $this->assertCount(1, $requests);
    }

    public function test_a_plugin_file_under_a_cut_off_name_is_quiet()
    {
        $long = str_repeat('a', 80) . '.php';
        $short = substr($long, 0, 90 - strlen('wp-content/plugins/demo/'));

        $this->serve([$long => '<?php // long']);
        $this->write($long, '<?php // long');
        $this->write($short, '<?php // long');
        $this->assertSame([], $this->scan()['files']);

        $this->write($short, '<?php // planted');
        $this->assertSame([$short], array_keys($this->scan()['files']));
    }

    public function test_a_clean_plugin_does_not_ask_for_wordpress_checksums()
    {
        $requests = $this->serve(['demo.php' => '<?php // demo']);
        $this->write('demo.php', '<?php // demo');

        $this->scan();

        $this->assertCount(1, $requests);
    }
}
