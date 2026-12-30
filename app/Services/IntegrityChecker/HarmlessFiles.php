<?php

namespace FluentAuth\App\Services\IntegrityChecker;

defined('ABSPATH') || exit;

/**
 * Differences from the official copy that are not worth an alert.
 *
 * Anything that can run is judged by what is in it, never by its name: attackers know which
 * names a scanner skips. A file that cannot be read, or that is too large to look at, is
 * reported.
 */
class HarmlessFiles
{
    const MAX_BYTES = 5242880;

    /* Taking PHP apart needs about 50 times the memory of the file itself. */
    const MAX_CODE_BYTES = 524288;

    /* The longest name an old tar archive can hold, less the "wordpress/" every core zip adds. */
    const CUT_OFF_LENGTH = 90;

    const TEXT_ASSETS = ['css', 'scss', 'less', 'map', 'json', 'po', 'pot', 'svg'];

    const BINARY_ASSETS = [
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mo'
    ];

    /* A missing file of any other kind is housekeeping: hosts delete readmes and dotfiles. */
    const MISSED_WHEN_GONE = ['js', 'mjs', 'html', 'htm', 'inc'];

    const DEVELOPER_FILES = ['.gitignore', '.gitattributes', '.gitkeep', '.editorconfig', '.nvmrc'];

    const DOCUMENTS = '/^(readme|liesmich|licen[sc]e|changelog)([^\/]*\.(html?|txt|md))?$/i';

    /* php.ini settings that make PHP load code nobody asked for. */
    const INI_LOADERS = 'auto_prepend_file|auto_append_file|include_path|extension|zend_extension|extension_dir|allow_url_include|opcache\.preload';

    /**
     * The whole of what each firewall writes to the root, without spaces or comments.
     */
    const FIREWALL_LOADERS = [
        'wordfence-waf.php'  => "if(file_exists('{plugins}/wordfence/waf/bootstrap.php')){define('WFWAF_LOG_PATH','{content}/wflogs/');include_once'{plugins}/wordfence/waf/bootstrap.php';}",
        'aios-bootstrap.php' => "\$GLOBALS['aiowps_firewall_rules_path']='{content}/uploads/aios/firewall-rules/';\$GLOBALS['aiowps_firewall_data']=array('ABSPATH'=>'{root}/',);if(file_exists('{plugins}/all-in-one-wp-security-and-firewall/classes/firewall/wp-security-firewall.php')){include_once('{plugins}/all-in-one-wp-security-and-firewall/classes/firewall/wp-security-firewall.php');}"
    ];

    /**
     * @param string $status new, modified or deleted
     * @param string $path absolute
     * @return bool
     */
    public static function isHarmless($status, $path)
    {
        $name = basename($path);
        $extension = strtolower(pathinfo($name, PATHINFO_EXTENSION));

        if ($status === 'deleted') {
            return preg_match(self::DOCUMENTS, $name)
                || !in_array($extension, array_merge(RootExpectations::runnableExtensions(), self::MISSED_WHEN_GONE), true);
        }

        if ($status === 'modified') {
            return preg_match(self::DOCUMENTS, $name) && self::isInert($path);
        }

        if (RootExpectations::isSystemNoise($name)) {
            return true;
        }

        if ($name === 'index.php' || substr($name, -9) === '.l10n.php') {
            return self::holdsNoCode($path);
        }

        if ($name === 'index.html') {
            $contents = self::read($path);

            return $contents !== false && strpos($contents, '<') === false;
        }

        if ($name === '.user.ini' || $name === 'php.ini') {
            return self::isPlainIni($path);
        }

        if (isset(self::FIREWALL_LOADERS[$name])) {
            return self::isFirewallLoader($path);
        }

        return (in_array($extension, array_merge(self::TEXT_ASSETS, self::BINARY_ASSETS), true) || in_array($name, self::DEVELOPER_FILES, true))
            && self::isInert($path);
    }

    /**
     * A second copy of an official file under a shortened name.
     *
     * Some hosts unpack WordPress with a tool that cannot store long names, which leaves
     * dozens of these. The contents have to match, so nothing else can pass as one.
     *
     * @param string $path root-relative
     * @param string $file the same path as the official list spells it
     * @param string $hash
     * @param array $official file => hash, or a list of hashes
     * @return bool
     */
    public static function isCutOffCopy($path, $file, $hash, $official)
    {
        if (strlen($path) !== self::CUT_OFF_LENGTH) {
            return false;
        }

        foreach ($official as $name => $hashes) {
            if (strpos($name, $file) === 0 && in_array($hash, (array)$hashes, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Nothing in the file could run if a server or another file loaded it.
     */
    private static function isInert($path)
    {
        $contents = self::read($path);

        if ($contents === false || strpos($contents, '#!') === 0) {
            return false;
        }

        /* A picture holds "<? " by chance often enough to matter. */
        $isBinary = in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), self::BINARY_ASSETS, true);

        if (preg_match($isBinary ? '/<\?(php|=)/i' : '/<\?(php|=|\s)|<!--#/i', $contents)) {
            return false;
        }

        return !preg_match('/\.(html?|svg)$/i', $path)
            || !preg_match('/<(script|form|iframe)\b|http-equiv=["\']?refresh|[\s\/"\']on[a-z]+\s*=|javascript:/i', $contents);
    }

    /**
     * PHP made only of comments, plain text and fixed values: the "Silence is golden" file,
     * and the translation files WordPress generates.
     */
    private static function holdsNoCode($path)
    {
        $contents = self::read($path, self::MAX_CODE_BYTES);

        if ($contents === false || !function_exists('token_get_all')) {
            return false;
        }

        $skipped = [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT];
        $values = [
            T_OPEN_TAG, T_CLOSE_TAG, T_RETURN, T_ARRAY, T_DOUBLE_ARROW, T_LNUMBER,
            T_CONSTANT_ENCAPSED_STRING, '[', ']', ')', ',', ';', '.'
        ];
        $previous = null;

        foreach (token_get_all($contents) as $token) {
            $type = is_array($token) ? $token[0] : $token;

            if (in_array($type, $skipped, true)) {
                continue;
            }

            /* A bracket after anything but `array` is a call: 'system'('id') is valid PHP. */
            $allowed = in_array($type, $values, true)
                || ($type === '(' && $previous === T_ARRAY)
                || ($type === T_INLINE_HTML && strpos($token[1], '<') === false);

            if (!$allowed) {
                return false;
            }

            $previous = $type;
        }

        return true;
    }

    private static function isPlainIni($path)
    {
        $contents = self::read($path);

        if ($contents === false) {
            return false;
        }

        foreach (preg_split('/\R/', $contents) as $line) {
            if (preg_match('/^\s*;/', $line) || !preg_match('/(?<![\w.])(?:' . self::INI_LOADERS . ')\s*=\s*(.*)$/i', $line, $matches)) {
                continue;
            }

            if (preg_match('/^(""|\'\'|(["\']?)(off|0|none|no|false)\2)?\s*(;.*)?$/i', $matches[1])) {
                continue;
            }

            $value = wp_normalize_path(trim($matches[1], " \t\"'"));

            /* The loader is in the root too, so it is judged there on its own contents. */
            if (dirname($value) === self::root() && isset(self::FIREWALL_LOADERS[basename($value)])) {
                continue;
            }

            return false;
        }

        return true;
    }

    private static function isFirewallLoader($path)
    {
        $contents = self::read($path, self::MAX_CODE_BYTES);

        if ($contents === false || !function_exists('token_get_all') || dirname(wp_normalize_path($path)) !== self::root()) {
            return false;
        }

        $code = '';

        foreach (token_get_all($contents) as $token) {
            if (!is_array($token)) {
                $code .= $token;
            } elseif ($token[0] === T_CONSTANT_ENCAPSED_STRING) {
                $code .= "'" . substr($token[1], 1, -1) . "'";
            } elseif (!in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG], true)) {
                $code .= $token[1];
            }
        }

        $expected = str_replace(
            ['{plugins}', '{content}', '{root}'],
            [wp_normalize_path(WP_PLUGIN_DIR), wp_normalize_path(WP_CONTENT_DIR), self::root()],
            self::FIREWALL_LOADERS[basename($path)]
        );

        return str_replace("__DIR__.'", "'" . self::root(), $code) === $expected;
    }

    private static function root()
    {
        return untrailingslashit(wp_normalize_path(ABSPATH));
    }

    /**
     * @return string|false
     */
    private static function read($path, $maxBytes = self::MAX_BYTES)
    {
        if (!is_file($path) || @filesize($path) > $maxBytes) {
            return false;
        }

        return @file_get_contents($path);
    }
}
