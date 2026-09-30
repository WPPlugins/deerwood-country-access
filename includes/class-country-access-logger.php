<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Logger {
    public static function table_name() {
        global $wpdb;
        return $wpdb->prefix . 'deercoac_logs';
    }

    public static function install() {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $table = self::table_name();
        $charset = $wpdb->get_charset_collate();
        // dbDelta requires the literal CREATE TABLE statement and WordPress supplies
        // the trusted table prefix used to construct this plugin-owned table name.
        $sql = "CREATE TABLE {$table} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            country_code varchar(4) NOT NULL DEFAULT '',
            ip_address varchar(100) NOT NULL DEFAULT '',
            reason varchar(64) NOT NULL DEFAULT '',
            context varchar(20) NOT NULL DEFAULT '',
            request_uri text NOT NULL,
            detection_method varchar(32) NOT NULL DEFAULT '',
            PRIMARY KEY  (id),
            KEY created_at (created_at),
            KEY country_code (country_code),
            KEY reason (reason)
        ) {$charset};";
        dbDelta($sql);
        update_option('deercoac_db_version', DEERCOAC_VERSION, false);
    }

    public static function maybe_upgrade() {
        if (get_option('deercoac_db_version') !== DEERCOAC_VERSION) {
            self::install();
        }
    }

    public function log_block($country_code, $ip, $reason, $context, $method, $settings) {
        if (empty($settings['logging_enabled'])) return;
        global $wpdb;
        $this->purge_if_needed($settings);
        $stored_ip = !empty($settings['anonymize_ips']) ? $this->anonymize_ip($ip) : $ip;
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $uri = substr($uri, 0, 1900);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Country Access writes to its own security-event table.
        $wpdb->insert(
            self::table_name(),
            array(
                'created_at' => current_time('mysql', true),
                'country_code' => sanitize_text_field($country_code),
                'ip_address' => sanitize_text_field($stored_ip),
                'reason' => sanitize_text_field($reason),
                'context' => sanitize_text_field($context),
                'request_uri' => $uri,
                'detection_method' => sanitize_text_field($method),
            ),
            array('%s','%s','%s','%s','%s','%s','%s')
        );
    }

    private function purge_if_needed($settings) {
        if (get_transient('deercoac_log_purge')) return;
        $days = isset($settings['log_retention_days']) ? max(1, min(365, (int) $settings['log_retention_days'])) : 30;
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Retention cleanup targets the plugin-owned log table.
        $wpdb->query($wpdb->prepare(
            'DELETE FROM %i WHERE created_at < %s',
            self::table_name(),
            gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS))
        ));
        set_transient('deercoac_log_purge', 1, DAY_IN_SECONDS);
    }

    private function anonymize_ip($ip) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return '';
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            $parts[3] = '0';
            return implode('.', $parts);
        }
        $packed = @inet_pton($ip);
        if (!$packed) return '';
        for ($i = 6; $i < 16; $i++) $packed[$i] = chr(0);
        return inet_ntop($packed);
    }

    public static function stats() {
        global $wpdb;
        $table = self::table_name();
        $now = current_time('timestamp', true);
        $periods = array(
            'today' => gmdate('Y-m-d 00:00:00', $now),
            'seven' => gmdate('Y-m-d H:i:s', $now - 7 * DAY_IN_SECONDS),
            'thirty' => gmdate('Y-m-d H:i:s', $now - 30 * DAY_IN_SECONDS),
        );
        $stats = array();
        foreach ($periods as $key => $since) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Live security-log totals must reflect current events.
            $stats[$key] = (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i WHERE created_at >= %s', $table, $since));
        }
        return $stats;
    }

    public static function recent($limit = 100) {
        global $wpdb;
        $limit = max(1, min(500, (int) $limit));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Admin security log intentionally shows current events.
        return $wpdb->get_results($wpdb->prepare('SELECT * FROM %i ORDER BY id DESC LIMIT %d', self::table_name(), $limit), ARRAY_A);
    }

    public static function top_countries($days = 30, $limit = 5) {
        global $wpdb;
        $since = gmdate('Y-m-d H:i:s', time() - max(1, (int) $days) * DAY_IN_SECONDS);
        $limit = max(1, min(20, (int) $limit));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Admin security summary intentionally reflects current log data.
        return $wpdb->get_results($wpdb->prepare(
            'SELECT country_code, COUNT(*) AS total FROM %i WHERE created_at >= %s GROUP BY country_code ORDER BY total DESC LIMIT %d',
            self::table_name(),
            $since,
            $limit
        ), ARRAY_A);
    }

    public static function offenders($days = 30, $limit = 50) {
        global $wpdb;
        $days = max(1, min(365, (int) $days));
        $limit = max(1, min(200, (int) $limit));
        $since = gmdate('Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Repeat-offender report intentionally queries current security events.
        return $wpdb->get_results($wpdb->prepare(
            "SELECT ip_address, country_code, COUNT(*) AS total, MAX(created_at) AS last_seen,
             SUM(CASE WHEN request_uri LIKE %s THEN 1 ELSE 0 END) AS login_hits,
             SUM(CASE WHEN request_uri LIKE %s THEN 1 ELSE 0 END) AS xmlrpc_hits
             FROM %i
             WHERE created_at >= %s AND ip_address <> ''
             GROUP BY ip_address, country_code
             ORDER BY total DESC LIMIT %d",
            '%wp-login.php%',
            '%xmlrpc.php%',
            self::table_name(),
            $since,
            $limit
        ), ARRAY_A);
    }

    public static function clear() {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Explicit administrator action clears the plugin-owned log table.
        return $wpdb->query($wpdb->prepare('TRUNCATE TABLE %i', self::table_name()));
    }
}
