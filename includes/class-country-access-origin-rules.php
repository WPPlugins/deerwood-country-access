<?php
if (!defined('ABSPATH')) exit;

final class Deercoac_Origin_Rules {
    const START = '# BEGIN Deerwood Country Access (edge)';
    const END = '# END Deerwood Country Access (edge)';

    private static function path() { return trailingslashit(ABSPATH) . '.htaccess'; }
    private static function options() { return wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings()); }
    private static function ips($input) {
        $out = array();
        foreach (preg_split('/[\s,;]+/', (string) $input) as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP)) $out[$ip] = true;
        }
        return array_keys($out);
    }
    private static function pattern($values) {
        return '^(?:' . implode('|', array_map(function($v) { return preg_quote($v, '/'); }, $values)) . ')$';
    }
    private static function origin_ips() {
        $detected = Deercoac_Detector::get_origin_server_ips();
        $saved = get_option('deercoac_origin_server_ips', array());
        $saved = is_array($saved) ? $saved : array();
        $saved = array_values(array_filter($saved, function($ip) { return filter_var($ip, FILTER_VALIDATE_IP); }));
        if ($detected) {
            $merged = array_values(array_unique(array_merge($saved, $detected)));
            if ($merged !== $saved) update_option('deercoac_origin_server_ips', $merged, false);
            return $merged;
        }
        return $saved;
    }
    private static function required_origin_ips_available() {
        return (bool) self::origin_ips();
    }
    public static function generate($s = null) {
        if ($s === null) $s = self::options();
        if (empty($s['origin_htaccess_enabled']) || empty($s['enabled']) || empty($s['protect_frontend'])) return '';
        $mode = isset($s['mode']) && $s['mode'] === 'block' ? 'block' : 'allow';
        $countries = array();
        foreach ((array) (isset($s['countries']) ? $s['countries'] : array()) as $c) {
            $c = strtoupper(trim((string) $c));
            if (preg_match('/^[A-Z]{2}$/', $c) && $c !== 'XX' && $c !== 'T1') $countries[$c] = true;
        }
        if ($mode === 'allow') {
            if (empty($s['block_unknown'])) $countries['XX'] = true;
            if (empty($s['block_tor'])) $countries['T1'] = true;
        } else {
            if (!empty($s['block_unknown'])) $countries['XX'] = true;
            if (!empty($s['block_tor'])) $countries['T1'] = true;
        }
        $codes = array_keys($countries); sort($codes);
        if (!$codes) return '';
        $trusted = array_merge(array('127.0.0.1', '::1'), self::origin_ips(), self::ips(isset($s['ip_whitelist']) ? $s['ip_whitelist'] : ''));
        $trusted = array_values(array_unique($trusted));
        $black = self::ips(isset($s['ip_blacklist']) ? $s['ip_blacklist'] : '');
        $lines = array(self::START, '<IfModule mod_rewrite.c>', 'RewriteEngine On');
        // Existing plugin policy: whitelist takes precedence over blacklist.
        if ($black) {
            foreach ($trusted as $ip) $lines[] = 'RewriteCond %{REMOTE_ADDR} !^' . preg_quote($ip, '/') . '$';
            $lines[] = 'RewriteCond %{REMOTE_ADDR} ' . self::pattern($black);
            $lines[] = 'RewriteRule ^ - [F,L]';
        }
        foreach ($trusted as $ip) $lines[] = 'RewriteCond %{REMOTE_ADDR} !^' . preg_quote($ip, '/') . '$';
        $lines[] = 'RewriteCond %{REQUEST_URI} !^/\\.well-known/(?:acme-challenge/[A-Za-z0-9_-]+|pki-validation/[A-Za-z0-9_-]+(?:\\.txt)?)$';
        $connection = get_option('deercoac_cloudflare', array());
        $cf = !empty($s['cloudflare_geo_sync']) && is_array($connection) && !empty($connection['zone_id']);
        if (!$cf) $lines[] = 'RewriteCond %{HTTP:CF-IPCountry} !^$';
        $lines[] = 'RewriteCond %{HTTP:CF-IPCountry} ' . ($mode === 'allow' ? '!' : '') . self::pattern($codes) . ' [NC]';
        $lines[] = 'RewriteRule ^ - [F,L]';
        $lines[] = '</IfModule>';
        $lines[] = self::END;
        return implode("\n", $lines) . "\n";
    }
    private static function strip($contents) {
        $start = strpos($contents, self::START);
        $end = strpos($contents, self::END);
        if (($start === false) !== ($end === false)) return false;
        if ($start === false) return $contents;
        if ($end < $start || strpos($contents, self::START, $start + strlen(self::START)) !== false || strpos($contents, self::END, $end + strlen(self::END)) !== false) return false;
        $end += strlen(self::END);
        if (substr($contents, $end, 2) === "\r\n") $end += 2;
        elseif (substr($contents, $end, 1) === "\n") $end++;
        $before = substr($contents, 0, $start);
        $after = substr($contents, $end);
        // Consume separator lines left behind by previously managed blocks.
        $before = rtrim($before, "\r\n");
        $after = ltrim($after, "\r\n");
        if ($before !== '' && $after !== '') return $before . "\n" . $after;
        return $before . $after;
    }
    public static function status() {
        $file = self::path();
        if (!is_file($file)) return 'No .htaccess file';
        $contents = @file_get_contents($file);
        if ($contents === false) return 'Cannot read .htaccess';
        $has = strpos($contents, self::START) !== false;
        $wanted = self::generate();
        if ($wanted && !self::required_origin_ips_available()) return 'Origin server IP unavailable: sync blocked';
        if (!$wanted) return $has ? 'Unmanaged/legacy rule present (still active)' : 'Disabled / no rule';
        if (!$has) return 'Out of sync: rule missing';
        return strpos($contents, $wanted) !== false ? 'Written and synchronized' : 'Out of sync';
    }
    public static function sync() {
        $file = self::path();
        if (!is_file($file) || !is_readable($file) || !is_writable($file)) return update_option('deercoac_origin_error', 'Cannot safely write .htaccess', false);
        $lock = @fopen($file . '.deercoac.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX)) return update_option('deercoac_origin_error', 'Could not obtain write lock', false);
        try {
            $original = @file_get_contents($file);
            if ($original === false) throw new RuntimeException('Cannot read .htaccess');
            $base = self::strip($original);
            if ($base === false) throw new RuntimeException('Malformed or duplicate rule markers; manual review required');
            $wanted = self::generate();
            if ($wanted && !self::required_origin_ips_available()) throw new RuntimeException('Origin server IP unavailable: existing .htaccess preserved. Visit admin over HTTP or configure deercoac_origin_server_ips.');
            $settings = self::options();
            // An old manually installed block is not removed by an upgrade or by an off setting.
            if (!$wanted && empty($settings['origin_htaccess_enabled']) && strpos($original, self::START) !== false && !get_option('deercoac_origin_managed', false)) return;
            if ($wanted) {
                $position = strpos($base, '# END litespeed noabort');
                if ($position !== false) {
                    $position += strlen('# END litespeed noabort');
                    $before = rtrim(substr($base, 0, $position), "\r\n");
                    $after = ltrim(substr($base, $position), "\r\n");
                    $base = $before . "\n" . $wanted . "\n" . $after;
                } else $base = $wanted . $base;
            }
            if ($base === $original) return;
            $backup = $file . '.deercoac.bak';
            if (!is_file($backup) && !@copy($file, $backup)) throw new RuntimeException('Cannot create baseline backup');
            $latest = $file . '.deercoac.previous';
            if (!@copy($file, $latest)) throw new RuntimeException('Cannot create pre-change backup');
            @chmod($latest, fileperms($file) & 0777);
            $temp = @tempnam(dirname($file), '.deercoac-');
            if (!$temp) throw new RuntimeException('Cannot create temporary file');
            try {
                if (@file_put_contents($temp, $base) !== strlen($base)) throw new RuntimeException('Temporary write failed');
                @chmod($temp, fileperms($file) & 0777);
                if (!@rename($temp, $file)) throw new RuntimeException('Atomic replacement failed');
            } finally { if (file_exists($temp)) @unlink($temp); }
            update_option('deercoac_origin_managed', (bool) $wanted, false);
            delete_option('deercoac_origin_error');
        } catch (Exception $e) { update_option('deercoac_origin_error', $e->getMessage(), false); }
        finally { flock($lock, LOCK_UN); fclose($lock); }
    }
    public static function deactivate() {
        // Disable managed rules before attempting cleanup; legacy blocks remain untouched.
        if (!get_option('deercoac_origin_managed', false)) return;
        $s = self::options(); $s['origin_htaccess_enabled'] = 0;
        update_option('deercoac_settings', $s, false);
        self::sync();
    }
}
