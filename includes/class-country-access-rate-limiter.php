<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Rate_Limiter {
    private $detector;
    private $logger;
    private $options;

    public function __construct(Deercoac_Detector $detector, Deercoac_Logger $logger) {
        $this->detector = $detector;
        $this->logger = $logger;
        $this->options = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
    }

    public function refresh_options() {
        $this->options = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
    }

    public function maybe_handle_early() {
        if (!$this->is_enabled() || $this->is_bypassed()) return;
        $ip = $this->detector->get_ip_address();
        if (!$ip) return;

        $state = $this->get_state($ip);
        if (!empty($state['blocked_until']) && (int)$state['blocked_until'] > time()) {
            $this->send_rate_limit_response((int)$state['blocked_until']);
        }

        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $weight = $this->suspicious_path_weight($uri);
        if ($weight > 0) {
            $result = $this->record_event($weight, 'suspicious_path');
            if (!empty($result['just_blocked'])) {
                $this->logger->log_block($this->detector->get_country_code(), $ip, 'rate_limit_triggered', 'rate_limit', $this->detector->get_method(), $this->options);
                $this->send_rate_limit_response((int)$result['blocked_until']);
            }
        }
    }

    public function record_country_block() {
        if (!$this->is_enabled() || $this->is_bypassed()) return false;
        $result = $this->record_event(1, 'country_block');
        return !empty($result['just_blocked']);
    }

    public function is_currently_blocked() {
        if (!$this->is_enabled() || $this->is_bypassed()) return false;
        $ip = $this->detector->get_ip_address();
        if (!$ip) return false;
        $state = $this->get_state($ip);
        return !empty($state['blocked_until']) && (int)$state['blocked_until'] > time();
    }

    public function send_current_block() {
        $ip = $this->detector->get_ip_address();
        $state = $ip ? $this->get_state($ip) : array();
        $until = !empty($state['blocked_until']) ? (int)$state['blocked_until'] : time() + 600;
        $this->send_rate_limit_response($until);
    }

    private function is_enabled() {
        return !empty($this->options['enabled']) && !empty($this->options['rate_limit_enabled']);
    }

    private function is_bypassed() {
        if (!empty($this->options['admin_bypass']) && is_user_logged_in() && current_user_can('manage_options')) return true;
        $ip = $this->detector->get_ip_address();
        if ($ip && in_array($ip, Deercoac_Detector::get_origin_server_ips(), true)) return true;
        if ($ip && !empty($this->options['ip_whitelist'])) {
            foreach (preg_split('/\r\n|\r|\n/', (string)$this->options['ip_whitelist']) as $allowed) {
                if (trim($allowed) === $ip) return true;
            }
        }
        return false;
    }

    private function record_event($weight, $reason) {
        $ip = $this->detector->get_ip_address();
        if (!$ip) return array();
        $now = time();
        $state = $this->get_state($ip);

        if (empty($state) || empty($state['window_start']) || ($now - (int)$state['window_start']) >= 60) {
            $strikes = (!empty($state['last_strike']) && ($now - (int)$state['last_strike']) < DAY_IN_SECONDS) ? (int)$state['strikes'] : 0;
            $state = array('window_start'=>$now,'hits'=>0,'score'=>0,'strikes'=>$strikes,'last_strike'=>isset($state['last_strike'])?(int)$state['last_strike']:0,'blocked_until'=>0,'last_reason'=>'');
        }

        if (!empty($state['blocked_until']) && (int)$state['blocked_until'] > $now) return $state;

        $state['hits'] = (int)$state['hits'] + 1;
        $state['score'] = (int)$state['score'] + max(1, (int)$weight);
        $state['last_reason'] = sanitize_key($reason);
        $threshold = $this->threshold();
        $just_blocked = false;

        if ((int)$state['score'] >= $threshold) {
            $state['strikes'] = (int)$state['strikes'] + 1;
            $state['last_strike'] = $now;
            $duration = $this->block_duration((int)$state['strikes']);
            $state['blocked_until'] = $now + $duration;
            $just_blocked = true;
        }

        $state['just_blocked'] = $just_blocked ? 1 : 0;
        $this->set_state($ip, $state);
        return $state;
    }

    private function threshold() {
        $profile = isset($this->options['rate_limit_profile']) ? $this->options['rate_limit_profile'] : 'recommended';
        if ($profile === 'aggressive') return 15;
        if ($profile === 'relaxed') return 60;
        return 30;
    }

    private function block_duration($strikes) {
        if ($strikes >= 3) return DAY_IN_SECONDS;
        if ($strikes === 2) return HOUR_IN_SECONDS;
        return 10 * MINUTE_IN_SECONDS;
    }

    private function suspicious_path_weight($uri) {
        $path = strtolower((string) wp_parse_url($uri, PHP_URL_PATH));
        if ($path === '') return 0;
        $patterns = array(
            '/.env' => 10,
            '/.git/' => 10,
            '/.git' => 10,
            '/wp-config.php' => 20,
            '/wp-config.' => 20,
            '/phpmyadmin' => 10,
            '/pma/' => 10,
            '/adminer.php' => 10,
            '/vendor/phpunit' => 20,
            '/xmlrpc.php' => 5,
        );
        foreach ($patterns as $needle => $weight) {
            if (strpos($path, $needle) !== false) return $weight;
        }
        return 0;
    }

    private function key($ip) {
        $salt = function_exists('wp_salt') ? wp_salt('auth') : AUTH_KEY;
        return 'deercoac_rl_' . substr(hash_hmac('sha256', $ip, $salt), 0, 32);
    }

    private function get_state($ip) {
        $state = get_transient($this->key($ip));
        return is_array($state) ? $state : array();
    }

    private function set_state($ip, $state) {
        unset($state['just_blocked']);
        set_transient($this->key($ip), $state, 2 * DAY_IN_SECONDS);
    }

    private function send_rate_limit_response($blocked_until) {
        $retry = max(60, $blocked_until - time());
        if (!headers_sent()) {
            status_header(429);
            nocache_headers();
            header('Content-Type: text/plain; charset=UTF-8');
            header('Retry-After: ' . (int)$retry);
            header('X-Country-Access: rate-limited');
        }
        echo esc_html__('Too many requests. Please try again later.', 'deerwood-country-access');
        exit;
    }
}
