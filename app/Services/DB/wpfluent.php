<?php defined('ABSPATH') or die;


if (! function_exists('flsDb')) {
    /**
     * @return \FluentAuth\App\Services\DB\QueryBuilder\QueryBuilderHandler
     */
    function flsDb()
    {
        static $FluentAuthDb, $builtFor;

        $prefix = \FluentAuth\App\Helpers\Helper::tablePrefix();

        if (! $FluentAuthDb || $builtFor !== $prefix) {
            global $wpdb;

            $connection = new \FluentAuth\App\Services\DB\Connection($wpdb, ['prefix' => $prefix]);

            $builtFor = $prefix;
            $FluentAuthDb = new \FluentAuth\App\Services\DB\QueryBuilder\QueryBuilderHandler($connection);
        }

        return $FluentAuthDb;
    }
}
