<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Detector {
    private $resolved = false;
    private $country_code = '';
    private $method = 'unavailable';
    private $fallback_status = '';

    public function get_country_code() { $this->resolve(); return $this->country_code; }
    public function get_method() { $this->resolve(); return $this->method; }
    public function get_fallback_status() { $this->resolve(); return $this->fallback_status; }

    public function get_header($name) {
        $name = strtolower($name);
        $server_key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        if (!empty($_SERVER[$server_key])) return sanitize_text_field(wp_unslash($_SERVER[$server_key]));
        if (function_exists('getallheaders')) {
            foreach ((array) getallheaders() as $key => $value) {
                if (strtolower($key) === $name) return sanitize_text_field($value);
            }
        }
        if (function_exists('apache_request_headers')) {
            foreach ((array) apache_request_headers() as $key => $value) {
                if (strtolower($key) === $name) return sanitize_text_field($value);
            }
        }
        return '';
    }

    public function is_cloudflare_available() { return $this->get_header('CF-IPCountry') !== ''; }

    /**
     * Conservative request-level Cloudflare marker check used for origin-bypass
     * protection. Some hosts restore REMOTE_ADDR to the real visitor before PHP,
     * so requiring the socket peer to be a Cloudflare IP would incorrectly block
     * legitimate proxied traffic on those platforms. CF-Ray is therefore used
     * as the portable signal that the request traversed
     * Cloudflare. This is a WordPress-layer safeguard, not a substitute for
     * firewall/vhost origin lockdown because HTTP headers can be spoofed by a
     * client that can reach the origin directly.
     */
    public function has_cloudflare_request_markers() {
        return $this->get_header('CF-Ray') !== '';
    }

    public function is_cloudflare_proxy() {
        $remote = !empty($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        $has_cf = $this->get_header('CF-Ray') !== '' || $this->is_cloudflare_available();
        if ($remote && $this->ip_in_cloudflare_ranges($remote) && $has_cf) return true;
        // LiteSpeed/cPanel can restore REMOTE_ADDR to the real visitor before PHP.
        // In that case CF-Ray + CF-IPCountry are still visible while CF-Connecting-IP
        // may have been consumed by the web server.
        if ($remote && filter_var($remote, FILTER_VALIDATE_IP) && $this->get_header('CF-Ray') !== '' && $this->is_cloudflare_available()) return true;
        return false;
    }

    public function diagnostics() {
        return array(
            'cf_proxy' => $this->is_cloudflare_proxy(),
            'cf_ipcountry' => $this->get_header('CF-IPCountry'),
            'cf_connecting_ip' => $this->get_header('CF-Connecting-IP'),
            'cf_ray' => $this->get_header('CF-Ray'),
            'remote_addr' => !empty($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '',
            'real_ip_restored' => ($this->get_header('CF-Ray') !== '' && $this->is_cloudflare_available() && !empty($_SERVER['REMOTE_ADDR']) && !$this->ip_in_cloudflare_ranges(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])))),
        );
    }

    private function resolve() {
        if ($this->resolved) return;
        $this->resolved = true;

        $header = $this->get_header('CF-IPCountry');
        if ($header !== '') {
            $code = $this->normalize_code($header);
            if ($code !== '') { $this->country_code = $code; $this->method = 'cloudflare'; return; }
        }

        $filtered = apply_filters('deercoac_detected_country', '', $this->get_ip_address());
        $filtered = $this->normalize_code($filtered);
        if ($filtered !== '') {
            $this->country_code = $filtered;
            $this->method = (string) apply_filters('deercoac_detection_method', 'custom');
            return;
        }

        $settings = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
        if (empty($settings['api_fallback'])) { $this->fallback_status = 'disabled'; return; }

        $ip = $this->get_ip_address();
        if (!$ip || !self::is_public_ip_address($ip)) { $this->fallback_status = 'non_public_ip'; return; }

        $cache_key = 'deercoac_geo_' . md5($ip);
        $cached = get_transient($cache_key);
        if (is_array($cached) && isset($cached['code'])) {
            $code = $this->normalize_code($cached['code']);
            if ($code !== '') { $this->country_code = $code; $this->method = 'ipwhois_cache'; $this->fallback_status = 'cached'; return; }
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Optional IPWhois lookup is administrator opt-in and fully disclosed in readme.txt.
        $url = 'https://ipwho.is/' . rawurlencode($ip) . '?fields=success,country_code,message';
        $response = wp_remote_get($url, array('timeout' => 2.5, 'redirection' => 2, 'user-agent' => 'Country Access/' . DEERCOAC_VERSION));
        if (is_wp_error($response)) { $this->fallback_status = 'request_error'; return; }
        $status = (int) wp_remote_retrieve_response_code($response);
        if ($status !== 200) { $this->fallback_status = ($status === 429) ? 'rate_limited' : 'http_error'; return; }
        $data = json_decode(wp_remote_retrieve_body($response), true);
        if (!is_array($data) || empty($data['success'])) { $this->fallback_status = 'lookup_failed'; return; }
        $code = isset($data['country_code']) ? $this->normalize_code($data['country_code']) : '';
        if ($code === '') { $this->fallback_status = 'lookup_failed'; return; }
        $this->country_code = $code;
        $this->method = 'ipwhois';
        $this->fallback_status = 'live';
        set_transient($cache_key, array('code' => $code), 7 * DAY_IN_SECONDS);
    }

    private function normalize_code($code) {
        $code = strtoupper(sanitize_text_field((string) $code));
        return preg_match('/^[A-Z0-9]{2}$/', $code) ? $code : '';
    }
    public static function is_public_ip_address($ip) { return (bool) filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE); }

    public static function get_origin_server_ips() {
        $ips = array();
        foreach (array('SERVER_ADDR','LOCAL_ADDR') as $key) {
            if (empty($_SERVER[$key])) continue;
            $candidate = sanitize_text_field(wp_unslash($_SERVER[$key]));
            if (self::is_public_ip_address($candidate)) $ips[$candidate] = true;
        }
        $filtered = apply_filters('deercoac_origin_server_ips', array_keys($ips));
        $safe = array();
        foreach ((array) $filtered as $candidate) {
            $candidate = trim((string) $candidate);
            if (self::is_public_ip_address($candidate)) $safe[$candidate] = true;
        }
        return array_keys($safe);
    }

    public function get_ip_address() {
        if ($this->is_cloudflare_proxy()) {
            $cf_ip = $this->get_header('CF-Connecting-IP');
            if (filter_var($cf_ip, FILTER_VALIDATE_IP)) return $cf_ip;
        }
        $ip = !empty($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }

    private function ip_in_cloudflare_ranges($ip) {
        $ranges = array(
            '173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22',
            '2400:cb00::/32','2606:4700::/32','2803:f800::/32','2405:b500::/32','2405:8100::/32','2a06:98c0::/29','2c0f:f248::/32'
        );
        $ranges = apply_filters('deercoac_cloudflare_ip_ranges', $ranges);
        foreach ($ranges as $cidr) if ($this->ip_in_cidr($ip, $cidr)) return true;
        return false;
    }

    private function ip_in_cidr($ip, $cidr) {
        if (strpos($cidr, '/') === false) return $ip === $cidr;
        list($subnet, $bits) = explode('/', $cidr, 2);
        $ip_bin = @inet_pton($ip); $subnet_bin = @inet_pton($subnet);
        if ($ip_bin === false || $subnet_bin === false || strlen($ip_bin) !== strlen($subnet_bin)) return false;
        $bits = (int) $bits; $full = intdiv($bits, 8); $remain = $bits % 8;
        if ($full && substr($ip_bin, 0, $full) !== substr($subnet_bin, 0, $full)) return false;
        if ($remain) {
            $mask = (0xFF << (8 - $remain)) & 0xFF;
            if ((ord($ip_bin[$full]) & $mask) !== (ord($subnet_bin[$full]) & $mask)) return false;
        }
        return true;
    }
}
