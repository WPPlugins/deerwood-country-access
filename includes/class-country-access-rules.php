<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Rules {
    private $detector;
    private $logger;
    private $options;
    private $rate_limiter;
    private $last_reason = '';
    private $last_context = '';

    public function __construct(Deercoac_Detector $detector, Deercoac_Logger $logger, Deercoac_Rate_Limiter $rate_limiter) {
        $this->detector = $detector; $this->logger = $logger; $this->rate_limiter = $rate_limiter;
        $this->options = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
    }
    public function refresh_options() { $this->options = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings()); }

    /**
     * Optional WordPress-layer protection for requests that appear to reach the
     * origin without traversing Cloudflare. This intentionally relies on portable
     * Cloudflare request markers because many hosts rewrite REMOTE_ADDR before PHP.
     * It blocks the common direct-origin bypass path, while server/firewall origin
     * lockdown remains the stronger protection when available.
     */
    public function should_block_origin_bypass() {
        $this->last_reason = '';
        $this->last_context = 'origin_bypass';

        // Origin bypass protection follows the existing Cloudflare edge-sync
        // switch. If the administrator has explicitly enabled edge protection, a
        // request that reaches WordPress without Cloudflare markers should not be
        // allowed to bypass the same policy at the origin.
        if (empty($this->options['enabled']) || empty($this->options['cloudflare_geo_sync'])) return false;

        // Only enforce after a Cloudflare zone has actually been connected. Reading
        // the stored connection is local and never triggers OAuth/API traffic.
        $connection = get_option('deercoac_cloudflare', array());
        if (!is_array($connection) || empty($connection['zone_id'])) return false;

        if ($this->is_bypassed()) return false;
        if ($this->detector->has_cloudflare_request_markers()) return false;

        $this->last_reason = 'origin_bypass';
        return true;
    }

    public function should_block($context = 'frontend') {
        $this->last_reason = ''; $this->last_context = $context;
        if (empty($this->options['enabled']) || !$this->context_enabled($context) || $this->is_bypassed()) return false;

        $ip = $this->detector->get_ip_address();
        if ($ip && $this->ip_in_list($ip, $this->options['ip_blacklist'] ?? '')) {
            $this->last_reason = 'ip_blacklisted';
            return true;
        }

        if ($this->rate_limiter->is_currently_blocked()) { $this->last_reason = 'rate_limited'; return true; }
        $code = $this->detector->get_country_code();
        if ($code === '') return false;
        if ($code === 'T1') { if (!empty($this->options['block_tor'])) { $this->last_reason = 'tor_blocked'; return true; } return false; }
        if ($code === 'XX') { if (!empty($this->options['block_unknown'])) { $this->last_reason = 'unknown_blocked'; return true; } return false; }
        $selected = isset($this->options['countries']) && is_array($this->options['countries']) ? array_map('strtoupper', $this->options['countries']) : array();
        if ($this->options['mode'] === 'allow') {
            if (!in_array($code, $selected, true)) { $this->last_reason = 'not_allowed'; $this->rate_limiter->record_country_block(); return true; }
            return false;
        }
        if (in_array($code, $selected, true)) { $this->last_reason = 'country_blocked'; $this->rate_limiter->record_country_block(); return true; }
        return false;
    }

    private function context_enabled($context) {
        $map = array('frontend'=>'protect_frontend','login'=>'protect_login','admin'=>'protect_admin','xmlrpc'=>'protect_xmlrpc','rest'=>'protect_rest');
        return isset($map[$context]) && !empty($this->options[$map[$context]]);
    }
    private function ip_in_list($ip, $raw) {
        if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) return false;
        foreach (preg_split('/\r\n|\r|\n/', (string) $raw) as $line) {
            if (trim($line) === $ip) return true;
        }
        return false;
    }

    private function is_bypassed() {
        if (!empty($this->options['admin_bypass']) && is_user_logged_in() && current_user_can('manage_options')) return true;
        $ip = $this->detector->get_ip_address();
        if ($ip && in_array($ip, Deercoac_Detector::get_origin_server_ips(), true)) return true;
        if ($ip && !empty($this->options['ip_whitelist'])) {
            foreach (preg_split('/\r\n|\r|\n/', (string)$this->options['ip_whitelist']) as $allowed) if (trim($allowed) === $ip) return true;
        }
        return (bool) apply_filters('deercoac_bypass', false, $ip, $this->detector->get_country_code());
    }

    public function log_current_block() {
        $this->logger->log_block($this->detector->get_country_code(), $this->detector->get_ip_address(), $this->last_reason ?: 'blocked', $this->last_context ?: 'frontend', $this->detector->get_method(), $this->options);
    }

    public function block_request() {
        if ($this->last_reason === 'rate_limited') { $this->rate_limiter->send_current_block(); }
        $this->log_current_block();
        nocache_headers();
        $message = !empty($this->options['blocked_message']) ? $this->options['blocked_message'] : __('This website is not currently available in your region.', 'deerwood-country-access');
        $redirect = !empty($this->options['redirect_url']) ? esc_url_raw($this->options['redirect_url']) : '';
        if ($redirect) { $validated = wp_validate_redirect($redirect, ''); if ($validated) { wp_safe_redirect($validated, 302, 'Country Access'); exit; } }
        status_header(403);
        wp_die(wp_kses_post(wpautop($message)), esc_html__('Access unavailable', 'deerwood-country-access'), array('response'=>403,'back_link'=>false));
    }
}
