<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Plugin {
    private static $instance = null;
    private $detector; private $logger; private $rules; private $rate_limiter;
    public static function instance() { if (self::$instance === null) self::$instance = new self(); return self::$instance; }
    public static function default_settings() {
        return array(
            'origin_htaccess_enabled'=>0,'enabled'=>0,'mode'=>'allow','countries'=>array('CA','US'),'block_tor'=>0,'api_fallback'=>0,'block_unknown'=>0,'admin_bypass'=>1,
            'protect_frontend'=>1,'protect_login'=>0,'protect_admin'=>0,'protect_xmlrpc'=>0,'protect_rest'=>0,'ip_whitelist'=>'','ip_blacklist'=>'',
            'blocked_message'=>'This website is not currently available in your region.','redirect_url'=>'',
            'logging_enabled'=>1,'anonymize_ips'=>0,'log_retention_days'=>30,'offender_days'=>30,
            'rate_limit_enabled'=>1,'rate_limit_profile'=>'recommended','cloudflare_geo_sync'=>0,'cloudflare_safety_bypass'=>1,'cloudflare_allow_verified_bots'=>1,
        );
    }
    public static function activate() {
        self::maybe_migrate_legacy_prefixes();
        if (get_option('deercoac_settings', null) === null) {
            add_option('deercoac_settings', self::default_settings());
            add_option(Deercoac_AI::OPTION, array('enabled'=>0,'blocked'=>Deercoac_AI::training()));
        }
        Deercoac_Logger::install();
        Deercoac_Origin_Rules::sync();
    }

    /**
     * Migrate data created by pre-1.0.8 builds to the WordPress.org-compliant
     * Deerwood-specific prefix. Legacy values are copied, not deleted, so a
     * rollback does not destroy settings or the Cloudflare connection.
     */
    private static function maybe_migrate_legacy_prefixes() {
        if (get_option('deercoac_prefix_migrated_108', 0)) return;

        $legacy_prefix = 'country' . '_access_';
        $map = array(
            'settings' => 'deercoac_settings',
            'settings_version' => 'deercoac_settings_version',
            'cloudflare' => 'deercoac_cloudflare',
            'cf_safety_bypass' => 'deercoac_cf_safety_bypass',
            'cf_geo_last_status' => 'deercoac_cf_geo_last_status',
            'cf_geo_last' => 'deercoac_cf_geo_last',
            'cf_blocked_ips' => 'deercoac_cf_blocked_ips',
            'cf_last_mutation_at' => 'deercoac_cf_last_mutation_at',
            'db_version' => 'deercoac_db_version',
        );

        foreach ($map as $legacy_suffix => $new_key) {
            if (get_option($new_key, null) !== null) continue;
            $legacy_value = get_option($legacy_prefix . $legacy_suffix, null);
            if ($legacy_value !== null) add_option($new_key, $legacy_value, '', false);
        }

        global $wpdb;
        $legacy_table = $wpdb->prefix . 'country' . '_access_logs';
        $new_table = $wpdb->prefix . 'deercoac_logs';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time migration of this plugin's own legacy table.
        $legacy_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($legacy_table))) === $legacy_table;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time migration of this plugin's own table.
        $new_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($new_table))) === $new_table;
        if ($legacy_exists && !$new_exists) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Renames only this plugin's own legacy table to its new unique prefix.
            $wpdb->query($wpdb->prepare('RENAME TABLE %i TO %i', $legacy_table, $new_table));
        }

        wp_clear_scheduled_hook($legacy_prefix . 'cf_expire_safety_bypass');
        update_option('deercoac_prefix_migrated_108', 1, false);
    }
    private static function maybe_migrate_settings() {
        $version = get_option('deercoac_settings_version', '0.0.0');
        if (version_compare($version, '0.6.0', '<')) {
            $settings = get_option('deercoac_settings', array());
            if (is_array($settings)) {
                $countries = isset($settings['countries']) && is_array($settings['countries']) ? $settings['countries'] : array();
                if (empty($settings['enabled']) && (empty($settings['mode']) || $settings['mode'] === 'block') && empty($countries)) {
                    $settings['mode'] = 'allow';
                    $settings['countries'] = array('CA','US');
                    update_option('deercoac_settings', $settings, false);
                }
            }
        }
        if (version_compare($version, '0.9.2', '<')) {
            $settings = get_option('deercoac_settings', array());
            if (is_array($settings)) {
                // Exact local IPs are required for repeat-offender and Cloudflare edge blocking.
                // Existing historical anonymized rows remain untouched; only future logs use full IPs.
                $settings['anonymize_ips'] = 0;
                update_option('deercoac_settings', $settings, false);
            }
            update_option('deercoac_settings_version', '0.9.2', false);
        }
    }
    private function __construct() {
        self::maybe_migrate_legacy_prefixes();
        self::maybe_migrate_settings();
        Deercoac_Logger::maybe_upgrade();
        $this->detector = new Deercoac_Detector(); $this->logger = new Deercoac_Logger(); $this->rate_limiter = new Deercoac_Rate_Limiter($this->detector, $this->logger); $this->rules = new Deercoac_Rules($this->detector, $this->logger, $this->rate_limiter);
        add_action('plugins_loaded', array($this,'protect_rate_limit_early'),1);
        add_action('update_option_deercoac_settings', array('Deercoac_Origin_Rules', 'sync'), 30);
        add_action('update_option_deercoac_cloudflare', array('Deercoac_Origin_Rules', 'sync'), 30);
        add_action('delete_option_deercoac_cloudflare', array('Deercoac_Origin_Rules', 'sync'), 30);
        add_action('init', array($this,'protect_origin_bypass_early'),0);
        add_action('deercoac_cf_expire_safety_bypass', array($this,'expire_cloudflare_safety_bypass'));
        add_action('template_redirect', array($this,'protect_frontend'),0); add_action('login_init',array($this,'protect_login'),0); add_action('admin_init',array($this,'protect_admin'),0); add_action('xmlrpc_call',array($this,'protect_xmlrpc'),0); add_filter('rest_pre_dispatch',array($this,'protect_rest'),1,3);
        if (is_admin()) { require_once DEERCOAC_DIR . 'admin/class-country-access-admin.php'; new Deercoac_Admin($this->detector); }
    }
    private function is_cli_request(){ return PHP_SAPI === 'cli' || (defined('WP_CLI') && WP_CLI); }
    public function protect_rate_limit_early(){ if($this->is_cli_request())return; $this->rate_limiter->maybe_handle_early(); }
    public function protect_origin_bypass_early(){
        if ($this->is_cli_request() || wp_doing_cron()) return;
        if ($this->rules->should_block_origin_bypass()) $this->rules->block_request();
    }
    public function expire_cloudflare_safety_bypass(){ (new Deercoac_Cloudflare())->expire_temporary_geo_bypass(); }
    public function protect_frontend(){ if($this->is_cli_request()||is_admin()||wp_doing_ajax()||wp_doing_cron())return; if($this->rules->should_block('frontend'))$this->rules->block_request(); }
    public function protect_login(){ if($this->is_cli_request())return; if($this->rules->should_block('login'))$this->rules->block_request(); }
    public function protect_admin(){ if($this->is_cli_request()||wp_doing_ajax()||wp_doing_cron())return; if($this->rules->should_block('admin'))$this->rules->block_request(); }
    public function protect_xmlrpc(){ if($this->is_cli_request())return; if($this->rules->should_block('xmlrpc'))$this->rules->block_request(); }
    public function protect_rest($result,$server,$request){ if($this->is_cli_request())return $result; if($this->rules->should_block('rest')){ $this->rules->log_current_block(); return new WP_Error('deercoac_blocked',__('Access is not available in your region.','deerwood-country-access'),array('status'=>403)); } return $result; }
}
