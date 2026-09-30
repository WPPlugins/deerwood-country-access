<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Cloudflare {
    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Cloudflare API is an explicitly authorized external SaaS service documented in readme.txt.
    const API_BASE = 'https://api.cloudflare.com/client/v4';
    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Cloudflare OAuth is an explicitly authorized external SaaS service documented in readme.txt.
    const AUTH_BASE = 'https://dash.cloudflare.com/oauth2';
    const RULE_REF = 'country_access_protection';
    const RULE_DESCRIPTION = 'Country Access: Protection';
    const LEGACY_REPEAT_RULE_REF = 'country_access_repeat_offenders';
    const LEGACY_REPEAT_RULE_DESCRIPTION = 'Country Access: Repeat Offenders';
    const LEGACY_GEO_RULE_REF = 'country_access_geographic_access';
    const LEGACY_GEO_RULE_DESCRIPTION = 'Country Access: Geographic Access';
    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Publisher OAuth relay is disclosed in readme.txt and used only after administrator opt-in.
    const DEFAULT_OAUTH_RELAY_URL = 'https://auth.deerwoodmedia.com/start.php';

    public function get_connection() {
        $data = get_option('deercoac_cloudflare', array());
        return is_array($data) ? $data : array();
    }

    public function is_connected() {
        $c = $this->get_connection();
        return !empty($c['zone_id']) && $this->get_access_token() !== '';
    }

    public function connection_needs_refresh() {
        $c = $this->get_connection();
        if (empty($c)) return false;
        if (empty($c['auth_type']) || $c['auth_type'] !== 'oauth_pkce') return true;
        if (empty($c['plugin_version'])) return true;
        return version_compare((string) $c['plugin_version'], '0.9.5', '<');
    }

    public function reset_stale_connection() {
        // Emergency migration path for dead/legacy OAuth sessions. This intentionally
        // does NOT call Cloudflare because the stored authorization is already unusable.
        // Local Country Access settings and repeat-offender IP intelligence are preserved.
        delete_option('deercoac_cloudflare');
        delete_option('deercoac_cf_safety_bypass');
        delete_option('deercoac_cf_geo_last_status');
        wp_clear_scheduled_hook('deercoac_cf_expire_safety_bypass');
        return true;
    }

    public function get_zone_name() {
        $c = $this->get_connection();
        return !empty($c['zone_name']) ? $c['zone_name'] : '';
    }

    public function get_auth_type() {
        $c = $this->get_connection();
        return !empty($c['auth_type']) ? $c['auth_type'] : '';
    }

    public function oauth_relay_url() {
        // Production default is built into the plugin so normal users never need
        // to edit wp-config.php. The constant remains available as a developer
        // override for staging or self-hosted OAuth relays.
        $url = defined('DEERCOAC_CF_OAUTH_RELAY_URL')
            ? DEERCOAC_CF_OAUTH_RELAY_URL
            : self::DEFAULT_OAUTH_RELAY_URL;
        return esc_url_raw((string) apply_filters('deercoac_cloudflare_oauth_relay_url', $url));
    }

    public function oauth_ready() {
        return (bool) $this->oauth_relay_url();
    }

    public function begin_oauth_url() {
        $relay = $this->oauth_relay_url();
        if (!$relay) return new WP_Error('deercoac_cf_oauth_not_configured', __('One-click Cloudflare authorization has not been configured by the plugin publisher yet.', 'deerwood-country-access'));

        $state = $this->random_urlsafe(32);
        $verifier = $this->random_urlsafe(64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $callback = admin_url('admin-post.php?action=deercoac_cf_oauth_callback');

        set_transient('deercoac_cf_oauth_' . hash('sha256', $state), array(
            'state' => $state,
            'verifier' => $verifier,
            'user_id' => get_current_user_id(),
            'created_at' => time(),
        ), 15 * MINUTE_IN_SECONDS);

        return add_query_arg(array(
            'return_url' => rawurlencode($callback),
            'plugin_state' => $state,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
            'site' => wp_parse_url(home_url('/'), PHP_URL_HOST),
        ), $relay);
    }

    public function complete_oauth($params) {
        $code = isset($params['code']) ? sanitize_text_field(wp_unslash($params['code'])) : '';
        $state = isset($params['plugin_state']) ? sanitize_text_field(wp_unslash($params['plugin_state'])) : '';
        $client_id = isset($params['client_id']) ? sanitize_text_field(wp_unslash($params['client_id'])) : '';
        $redirect_uri = isset($params['redirect_uri']) ? esc_url_raw(wp_unslash($params['redirect_uri'])) : '';
        $error = isset($params['error']) ? sanitize_text_field(wp_unslash($params['error'])) : '';
        $error_description = isset($params['error_description']) ? sanitize_text_field(wp_unslash($params['error_description'])) : '';

        if ($error) return new WP_Error('deercoac_cf_oauth_denied', $error_description ?: $error);
        if (!$code || !$state || !$client_id || !$redirect_uri) return new WP_Error('deercoac_cf_oauth_incomplete', __('Cloudflare authorization returned an incomplete response.', 'deerwood-country-access'));

        $key = 'deercoac_cf_oauth_' . hash('sha256', $state);
        $pending = get_transient($key);
        delete_transient($key);
        if (!is_array($pending) || empty($pending['verifier']) || empty($pending['state']) || !hash_equals((string)$pending['state'], $state)) {
            return new WP_Error('deercoac_cf_oauth_state', __('Cloudflare authorization expired or could not be verified. Please try again.', 'deerwood-country-access'));
        }
        if ((int)($pending['user_id'] ?? 0) !== get_current_user_id()) return new WP_Error('deercoac_cf_oauth_user', __('Cloudflare authorization was started by a different WordPress user.', 'deerwood-country-access'));

        $response = wp_remote_post(self::AUTH_BASE . '/token', array(
            'timeout' => 15,
            'headers' => array('Content-Type' => 'application/x-www-form-urlencoded'),
            'body' => array(
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $redirect_uri,
                'client_id' => $client_id,
                'code_verifier' => $pending['verifier'],
            ),
        ));
        if (is_wp_error($response)) return $response;
        $http = (int) wp_remote_retrieve_response_code($response);
        $tokens = json_decode(wp_remote_retrieve_body($response), true);

        if ($http < 200 || $http >= 300 || !is_array($tokens) || empty($tokens['access_token'])) {
            $message = is_array($tokens) && !empty($tokens['error_description']) ? $tokens['error_description'] : __('Cloudflare token exchange failed.', 'deerwood-country-access');
            return new WP_Error('deercoac_cf_oauth_token', $message . ' (HTTP ' . $http . ')');
        }

        $zone = $this->discover_zone_with_access_token($tokens['access_token']);
        if (is_wp_error($zone)) return $zone;

        $data = array(
            'access_token' => $this->encrypt($tokens['access_token']),
            'refresh_token' => !empty($tokens['refresh_token']) ? $this->encrypt($tokens['refresh_token']) : '',
            'expires_at' => !empty($tokens['expires_in']) ? time() + max(60, ((int)$tokens['expires_in'] - 60)) : 0,
            'client_id' => $client_id,
            'redirect_uri' => $redirect_uri,
            'zone_id' => sanitize_text_field($zone['id']),
            'zone_name' => sanitize_text_field($zone['name']),
            'account_id' => !empty($zone['account']['id']) ? sanitize_text_field($zone['account']['id']) : '',
            'account_name' => !empty($zone['account']['name']) ? sanitize_text_field($zone['account']['name']) : '',
            'connected_at' => time(),
            'auth_type' => 'oauth_pkce',
            'plugin_version' => DEERCOAC_VERSION,
        );
        update_option('deercoac_cloudflare', $data, false);
        delete_option('deercoac_cf_auth_error');
        return $data;
    }

    public function disconnect() {
        if (!$this->is_connected()) {
            delete_option('deercoac_cloudflare');
            return true;
        }

        // Remove only Country Access-managed WAF rules before revoking OAuth.
        // If cleanup fails, keep the connection intact so the administrator can
        // retry instead of leaving an orphaned edge rule with no way to manage it.
        $protection = $this->upsert_managed_rule(self::RULE_REF, self::RULE_DESCRIPTION, '');
        if (is_wp_error($protection)) return $protection;
        $legacy_geo = $this->upsert_managed_rule(self::LEGACY_GEO_RULE_REF, self::LEGACY_GEO_RULE_DESCRIPTION, '');
        if (is_wp_error($legacy_geo)) return $legacy_geo;
        $legacy_repeat = $this->upsert_managed_rule(self::LEGACY_REPEAT_RULE_REF, self::LEGACY_REPEAT_RULE_DESCRIPTION, '');
        if (is_wp_error($legacy_repeat)) return $legacy_repeat;

        $connection = $this->get_connection();
        $client_id = !empty($connection['client_id']) ? (string) $connection['client_id'] : '';
        $refresh_token = !empty($connection['refresh_token']) ? $this->decrypt($connection['refresh_token']) : '';
        $access_token = $this->get_access_token(false);

        // Cloudflare's OAuth revocation endpoint follows RFC 7009. For our public
        // PKCE client, include client_id in the form body. Prefer revoking the
        // refresh token because that invalidates the long-lived grant; fall back
        // to the access token when no refresh token was issued.
        $token_to_revoke = $refresh_token ?: $access_token;
        $token_hint = $refresh_token ? 'refresh_token' : 'access_token';

        if ($token_to_revoke) {
            $body = array(
                'token' => $token_to_revoke,
                'token_type_hint' => $token_hint,
            );
            if ($client_id !== '') $body['client_id'] = $client_id;

            $revoked = wp_remote_post(self::AUTH_BASE . '/revoke', array(
                'timeout' => 8,
                'headers' => array(
                    'Content-Type' => 'application/x-www-form-urlencoded',
                    'Accept' => 'application/json',
                ),
                'body' => $body,
            ));

            if (is_wp_error($revoked)) return $revoked;

            $code = (int) wp_remote_retrieve_response_code($revoked);
            $response_body = (string) wp_remote_retrieve_body($revoked);
            $decoded = json_decode($response_body, true);
            $oauth_error = is_array($decoded) && !empty($decoded['error']) ? (string) $decoded['error'] : '';

            // An already-invalid token is effectively revoked. Do not strand the
            // administrator in a connected state when the grant is already gone.
            $already_revoked = in_array($oauth_error, array('invalid_token', 'invalid_grant'), true);

            if ($code >= 400 && !$already_revoked) {
                $detail = $oauth_error;
                if (is_array($decoded) && !empty($decoded['error_description'])) {
                    $detail .= ($detail ? ': ' : '') . sanitize_text_field($decoded['error_description']);
                }
                /* translators: %d: HTTP status code returned by Cloudflare. */
                $message = sprintf(__('Cloudflare rules were removed, but OAuth revocation failed (HTTP %d). The connection was kept so you can retry safely.', 'deerwood-country-access'), $code);
                if ($detail) $message .= ' ' . $detail;
                return new WP_Error('deercoac_cf_revoke_failed', $message);
            }
        }

        delete_option('deercoac_cf_blocked_ips');
        delete_option('deercoac_cf_safety_bypass');
        delete_option('deercoac_cf_geo_last');
        delete_option('deercoac_cloudflare');
        return true;
    }

    public function test_connection() {
        if (!$this->is_connected()) return new WP_Error('deercoac_cf_not_connected', __('Cloudflare is not connected.', 'deerwood-country-access'));
        $c = $this->get_connection();
        $response = $this->request('GET', '/zones/' . rawurlencode($c['zone_id']));
        if (is_wp_error($response)) return $response;
        if (empty($response['result']['id'])) return new WP_Error('deercoac_cf_bad_response', __('Cloudflare returned an unexpected response.', 'deerwood-country-access'));
        return $response['result'];
    }

    public function block_ip($ip) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return new WP_Error('deercoac_cf_bad_ip', __('Invalid IP address.', 'deerwood-country-access'));
        $ips = $this->managed_ips(); $ips[$ip] = time();
        $result = $this->sync_rule(array_keys($ips));
        if (is_wp_error($result)) return $result;
        update_option('deercoac_cf_blocked_ips', $ips, false);
        return true;
    }

    public function unblock_ip($ip) {
        $ips = $this->managed_ips(); unset($ips[$ip]);
        $result = $this->sync_rule(array_keys($ips));
        if (is_wp_error($result)) return $result;
        update_option('deercoac_cf_blocked_ips', $ips, false);
        return true;
    }

    public function managed_ips() {
        $ips = get_option('deercoac_cf_blocked_ips', array());
        if (!is_array($ips)) return array();
        return array_filter($ips, function($v, $k) { return filter_var($k, FILTER_VALIDATE_IP); }, ARRAY_FILTER_USE_BOTH);
    }

    public function dashboard_security_rules_url() {
        $c = $this->get_connection();
        $account_id = !empty($c['account_id']) ? sanitize_text_field((string) $c['account_id']) : '';
        $zone_name = !empty($c['zone_name']) ? sanitize_text_field((string) $c['zone_name']) : '';
        if ($account_id && $zone_name) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Administrator navigation link to the connected Cloudflare zone.
            return 'https://dash.cloudflare.com/' . rawurlencode($account_id) . '/' . rawurlencode($zone_name) . '/security/security-rules';
        }
        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Administrator navigation link to Cloudflare's dashboard.
        return 'https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules';
    }

    private function sync_rule($ips) {
        $settings = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
        return $this->sync_geo_rule($settings, $ips);
    }

    public function set_temporary_geo_bypass($ip, $seconds = 1800) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
        $seconds = max(300, min(3600, (int) $seconds));
        update_option('deercoac_cf_safety_bypass', array('ip'=>$ip,'expires'=>time()+$seconds), false);
        wp_clear_scheduled_hook('deercoac_cf_expire_safety_bypass');
        wp_schedule_single_event(time()+$seconds, 'deercoac_cf_expire_safety_bypass');
        return true;
    }

    public function get_temporary_geo_bypass() {
        $bypass = get_option('deercoac_cf_safety_bypass', array());
        if (!is_array($bypass) || empty($bypass['ip']) || !filter_var($bypass['ip'], FILTER_VALIDATE_IP)) return array();
        if (empty($bypass['expires']) || (int)$bypass['expires'] <= time()) { delete_option('deercoac_cf_safety_bypass'); return array(); }
        return $bypass;
    }

    public function expire_temporary_geo_bypass() {
        delete_option('deercoac_cf_safety_bypass');
        if (!$this->is_connected()) return;
        $settings = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
        if (!empty($settings['enabled']) && !empty($settings['cloudflare_geo_sync'])) $this->sync_geo_rule($settings);
    }

    private function geo_exception_ips($settings) {
        $ips = array();
        foreach (Deercoac_Detector::get_origin_server_ips() as $origin_ip) $ips[$origin_ip] = true;
        if (!empty($settings['ip_whitelist'])) {
            foreach (preg_split('/\r\n|\r|\n/', (string)$settings['ip_whitelist']) as $line) {
                $line = trim($line);
                if (filter_var($line, FILTER_VALIDATE_IP)) $ips[$line] = true;
            }
        }
        $bypass = $this->get_temporary_geo_bypass();
        if (!empty($bypass['ip'])) $ips[$bypass['ip']] = true;
        return array_keys($ips);
    }

    private function settings_ip_list($settings, $key) {
        $ips = array();
        if (!empty($settings[$key])) {
            foreach (preg_split('/\r\n|\r|\n/', (string) $settings[$key]) as $line) {
                $ip = trim($line);
                if (filter_var($ip, FILTER_VALIDATE_IP)) $ips[$ip] = true;
            }
        }
        return array_keys($ips);
    }

    public function sync_geo_rule($settings = null, $repeat_ips = null) {
        if (!$this->is_connected()) return new WP_Error('deercoac_cf_not_connected', __('Connect Cloudflare first.', 'deerwood-country-access'));
        if ($settings === null) $settings = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
        if ($repeat_ips === null) $repeat_ips = array_keys($this->managed_ips());

        $whitelist_ips = $this->settings_ip_list($settings, 'ip_whitelist');
        $manual_blacklist_ips = $this->settings_ip_list($settings, 'ip_blacklist');
        $origin_ips = Deercoac_Detector::get_origin_server_ips();
        $protected_ips = array_values(array_unique(array_merge($whitelist_ips, $origin_ips)));

        // Trusted IPs and the WordPress origin server are safety overrides.
        // Never send either into any Country Access-managed Cloudflare block.
        $repeat_ips = array_values(array_diff((array) $repeat_ips, $protected_ips));
        $manual_blacklist_ips = array_values(array_diff($manual_blacklist_ips, $protected_ips));

        $parts = array();
        $enabled = !empty($settings['enabled']) && !empty($settings['cloudflare_geo_sync']);

        if ($enabled) {
            $countries = isset($settings['countries']) && is_array($settings['countries']) ? array_values(array_unique(array_filter(array_map('strtoupper', $settings['countries'])))) : array();
            $countries = array_values(array_filter($countries, function($code){ return preg_match('/^[A-Z]{2}$/', $code); }));
            $mode = !empty($settings['mode']) && $settings['mode'] === 'allow' ? 'allow' : 'block';

            if ($mode === 'allow' && empty($countries)) {
                return new WP_Error('deercoac_cf_geo_empty_allow', __('Cloudflare geographic protection was not changed because Allow Only mode has no countries selected. Select at least one country first.', 'deerwood-country-access'));
            }
            if (!empty($countries)) {
                $quoted = array_map(function($code){ return '"' . $code . '"'; }, $countries);
                $set = '{' . implode(' ', $quoted) . '}';
                $geo = $mode === 'allow' ? '(not ip.src.country in ' . $set . ')' : '(ip.src.country in ' . $set . ')';
                $exception_ips = $this->geo_exception_ips($settings);
                if (!empty($exception_ips)) {
                    $ipset = '{' . implode(' ', $exception_ips) . '}';
                    $geo = '(' . $geo . ' and not ip.src in ' . $ipset . ')';
                }
                $parts[] = $geo;
            }
        }

        $repeat_ips = array_values(array_unique(array_filter((array)$repeat_ips, function($ip){ return filter_var($ip, FILTER_VALIDATE_IP); })));
        if (!empty($repeat_ips)) $parts[] = '(' . $this->expression_for_ips($repeat_ips) . ')';

        $manual_blacklist_ips = array_values(array_unique(array_filter($manual_blacklist_ips, function($ip){ return filter_var($ip, FILTER_VALIDATE_IP); })));
        $manual_expression = !empty($manual_blacklist_ips) ? '(' . $this->expression_for_ips($manual_blacklist_ips) . ')' : '';

        // Only exempt Cloudflare-verified Google and Bing search crawlers.
        // The previous `not cf.client.bot` exception was too broad because it
        // also exempted other known crawlers (for example PetalBot), allowing
        // them through a geographic block. Requiring cf.client.bot means a
        // spoofed User-Agent alone can never bypass Country Access.
        $automatic_expression = '';
        if (!empty($parts)) {
            $core_expression = '(' . implode(' or ', $parts) . ')';
            if (!empty($settings['cloudflare_allow_verified_bots'])) {
                $verified_search_bot = '(cf.client.bot and ('
                    . 'http.user_agent contains "Googlebot"'
                    . ' or http.user_agent contains "Google-InspectionTool"'
                    . ' or http.user_agent contains "GoogleOther"'
                    . ' or http.user_agent contains "bingbot"'
                    . '))';
                $automatic_expression = '(not ' . $verified_search_bot . ' and ' . $core_expression . ')';
            } else {
                $automatic_expression = $core_expression;
            }
        }

        $expression_parts = array_values(array_filter(array($manual_expression, $automatic_expression)));
        $expression = empty($expression_parts) ? '' : '(' . implode(' or ', $expression_parts) . ')';
        $result = $this->upsert_managed_rule(self::RULE_REF, self::RULE_DESCRIPTION, $expression);
        if (is_wp_error($result)) return $result;

        // Migration: once the unified rule is safely written, remove RC-era split rules.
        $legacy_geo = $this->upsert_managed_rule(self::LEGACY_GEO_RULE_REF, self::LEGACY_GEO_RULE_DESCRIPTION, '');
        if (is_wp_error($legacy_geo)) return $legacy_geo;
        $legacy_repeat = $this->upsert_managed_rule(self::LEGACY_REPEAT_RULE_REF, self::LEGACY_REPEAT_RULE_DESCRIPTION, '');
        if (is_wp_error($legacy_repeat)) return $legacy_repeat;
        return true;
    }

    public function remove_geo_rule() {
        if (!$this->is_connected()) return new WP_Error('deercoac_cf_not_connected', __('Connect Cloudflare first.', 'deerwood-country-access'));
        // Turning off geographic sync keeps repeat-offender edge protection in the one managed rule.
        $settings = wp_parse_args(get_option('deercoac_settings', array()), Deercoac_Plugin::default_settings());
        $settings['cloudflare_geo_sync'] = 0;
        return $this->sync_geo_rule($settings);
    }

    public function managed_rule_status() {
        $status = array(
            'repeat'=>false,
            'geo'=>false,
            'rule_count'=>0,
            'ruleset_exists'=>false,
            'verified'=>false,
            'error'=>'',
        );
        $c = $this->get_connection();
        if (empty($c['zone_id'])) {
            $status['error'] = __('Cloudflare is not connected.', 'deerwood-country-access');
            return $status;
        }

        // Do not report "Not created" just because Cloudflare could not be
        // queried. An authentication/API failure means the rule state is
        // unknown, not absent.
        $entry = $this->get_entrypoint($c['zone_id']);
        if (is_wp_error($entry)) {
            $status['error'] = $entry->get_error_message();
            return $status;
        }

        $status['verified'] = true;
        $status['ruleset_exists'] = true;
        $rules = (array)($entry['rules'] ?? array());
        $status['rule_count'] = count($rules);
        foreach ($rules as $rule) {
            $ref = isset($rule['ref']) ? $rule['ref'] : '';
            $desc = isset($rule['description']) ? $rule['description'] : '';
            if ($ref === self::RULE_REF || $desc === self::RULE_DESCRIPTION) { $status['repeat'] = true; $status['geo'] = true; }
            if ($ref === self::LEGACY_REPEAT_RULE_REF || $desc === self::LEGACY_REPEAT_RULE_DESCRIPTION) $status['repeat'] = true;
            if ($ref === self::LEGACY_GEO_RULE_REF || $desc === self::LEGACY_GEO_RULE_DESCRIPTION) $status['geo'] = true;
        }
        return $status;
    }

    private function upsert_managed_rule($ref, $description, $expression) {
        if (!$this->is_connected()) return new WP_Error('deercoac_cf_not_connected', __('Connect Cloudflare first.', 'deerwood-country-access'));
        $c = $this->get_connection();
        $entry = $this->get_entrypoint($c['zone_id']);
        if (is_wp_error($entry) && $entry->get_error_code() !== 'deercoac_cf_entrypoint_missing') return $entry;
        $rule = null; $ruleset_id = '';
        if (!is_wp_error($entry)) {
            $ruleset_id = !empty($entry['id']) ? $entry['id'] : '';
            foreach ((array)($entry['rules'] ?? array()) as $candidate) {
                if ((!empty($candidate['ref']) && $candidate['ref'] === $ref) || (!empty($candidate['description']) && $candidate['description'] === $description)) { $rule = $candidate; break; }
            }
        }
        if ($expression === '') {
            if ($rule && $ruleset_id) {
                $deleted = $this->request('DELETE', '/zones/' . rawurlencode($c['zone_id']) . '/rulesets/' . rawurlencode($ruleset_id) . '/rules/' . rawurlencode($rule['id']));
                if (is_wp_error($deleted)) return $deleted;
            }
            return true;
        }
        $body = array('action'=>'block','expression'=>$expression,'description'=>$description,'ref'=>$ref,'enabled'=>true);
        if (is_wp_error($entry)) {
            $created = $this->request('POST', '/zones/' . rawurlencode($c['zone_id']) . '/rulesets', array('name'=>'zone','description'=>'Zone-level phase entry point','kind'=>'zone','phase'=>'http_request_firewall_custom','rules'=>array($body)));
            return is_wp_error($created) ? $this->friendly_rule_error($created) : true;
        }
        if (!$ruleset_id) return new WP_Error('deercoac_cf_ruleset_missing', __('Cloudflare WAF ruleset ID is missing.', 'deerwood-country-access'));
        if ($rule) {
            $updated = $this->request('PATCH', '/zones/' . rawurlencode($c['zone_id']) . '/rulesets/' . rawurlencode($ruleset_id) . '/rules/' . rawurlencode($rule['id']), $body);
            return is_wp_error($updated) ? $this->friendly_rule_error($updated) : true;
        }
        $created = $this->request('POST', '/zones/' . rawurlencode($c['zone_id']) . '/rulesets/' . rawurlencode($ruleset_id) . '/rules', $body);
        return is_wp_error($created) ? $this->friendly_rule_error($created) : true;
    }

    private function friendly_rule_error($error) {
        if (!is_wp_error($error)) return $error;
        $message = $error->get_error_message();
        if (stripos($message, 'limit') !== false || stripos($message, 'maximum') !== false || stripos($message, 'quota') !== false) {
            return new WP_Error('deercoac_cf_rule_limit', __('Cloudflare would not create another custom WAF rule because this zone appears to be at its plan limit. Country Access did not modify or remove any existing third-party rules. Local WordPress blocking will continue to work.', 'deerwood-country-access') . ' ' . $message);
        }
        return $error;
    }

    private function get_entrypoint($zone_id) {
        $result = $this->request('GET', '/zones/' . rawurlencode($zone_id) . '/rulesets/phases/http_request_firewall_custom/entrypoint', null, true);
        if (is_wp_error($result)) return $result;
        if (!empty($result['_http_code']) && (int)$result['_http_code'] === 404) return new WP_Error('deercoac_cf_entrypoint_missing', __('No Cloudflare custom ruleset exists yet.', 'deerwood-country-access'));
        if (empty($result['success'])) return $this->api_error($result);
        return $result['result'];
    }

    private function expression_for_ips($ips) {
        $v4=array(); $v6=array();
        foreach ($ips as $ip) { if (!filter_var($ip,FILTER_VALIDATE_IP)) continue; if (filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)) $v4[]=$ip; else $v6[]=$ip; }
        $parts=array();
        if ($v4) $parts[]='ip.src in {'.implode(' ',array_map(array($this,'escape_ip_token'),$v4)).'}';
        if ($v6) $parts[]='ip.src in {'.implode(' ',array_map(array($this,'escape_ip_token'),$v6)).'}';
        return count($parts)>1 ? '('.implode(' or ',$parts).')' : reset($parts);
    }
    private function escape_ip_token($ip){ return preg_replace('/[^0-9a-fA-F:\.]/','',$ip); }

    private function discover_zone_with_access_token($token) {
        $host = strtolower(trim((string) wp_parse_url(home_url('/'), PHP_URL_HOST), '.'));
        $host = preg_replace('/^www\./i', '', $host);
        if (!$host) {
            return new WP_Error('deercoac_cf_host', __('Could not determine this site domain.', 'deerwood-country-access'));
        }

        // Query Cloudflare by exact zone name instead of scanning the first page
        // of zones. This matters for agencies/accounts with more than 50 zones.
        // For a WordPress install on a subdomain, walk up the hostname until a
        // matching Cloudflare zone is found (e.g. dev.example.com -> example.com).
        $labels = array_values(array_filter(explode('.', $host)));
        $candidates = array();
        for ($i = 0; $i <= max(0, count($labels) - 2); $i++) {
            $candidate = implode('.', array_slice($labels, $i));
            if (substr_count($candidate, '.') >= 1) {
                $candidates[] = $candidate;
            }
        }
        $candidates = array_values(array_unique($candidates));

        $last_api_error = null;
        foreach ($candidates as $candidate) {
            $path = '/zones?' . http_build_query(array(
                'name' => $candidate,
                'status' => 'active',
                'per_page' => 50,
            ), '', '&', PHP_QUERY_RFC3986);

            $response = $this->request_with_access_token($token, 'GET', $path);
            if (is_wp_error($response)) {
                $last_api_error = $response;
                continue;
            }

            foreach ((array) ($response['result'] ?? array()) as $zone) {
                $name = strtolower((string) ($zone['name'] ?? ''));
                $status = strtolower((string) ($zone['status'] ?? ''));
                if ($name === $candidate && ($status === '' || $status === 'active')) {
                    return $zone;
                }
            }
        }

        if ($last_api_error instanceof WP_Error) {
            return new WP_Error(
                'deercoac_cf_zone_lookup_failed',
                sprintf(
                    /* translators: 1: website hostname, 2: Cloudflare API error message. */
                    __('Cloudflare authorization succeeded, but Country Access could not read the zone for %1$s. Cloudflare reported: %2$s', 'deerwood-country-access'),
                    $host,
                    $last_api_error->get_error_message()
                )
            );
        }

        return new WP_Error(
            'deercoac_cf_zone_not_found',
            sprintf(
                /* translators: %s: website hostname. */
                __('Cloudflare authorization succeeded, but no active zone matching %s was returned to Country Access. Make sure the Cloudflare account you authorized contains this domain.', 'deerwood-country-access'),
                $host
            )
        );
    }

    private function request($method,$path,$body=null,$allow_http_error=false) {
        $token=$this->get_access_token();
        if (!$token) {
            $auth_error = get_option('deercoac_cf_auth_error', '');
            return new WP_Error(
                'deercoac_cf_token_missing',
                $auth_error ? (string) $auth_error : __('Cloudflare access token is unavailable. Reconnect Cloudflare to continue.', 'deerwood-country-access')
            );
        }

        $result = $this->request_with_access_token($token,$method,$path,$body,$allow_http_error);

        // If Cloudflare rejects an apparently valid token, try exactly one
        // forced refresh before asking the administrator to reconnect. This
        // covers clock skew and tokens revoked/rotated before expires_at.
        if (is_wp_error($result)) {
            $error_data = $result->get_error_data();
            $http_code = is_array($error_data) && !empty($error_data['http_code']) ? (int) $error_data['http_code'] : 0;
            if ($http_code === 401) {
                $c = $this->get_connection();
                if (!empty($c['refresh_token']) && !empty($c['client_id'])) {
                    $refreshed = $this->refresh_oauth_token($c);
                    if (!is_wp_error($refreshed) && !empty($refreshed['access_token'])) {
                        return $this->request_with_access_token($refreshed['access_token'],$method,$path,$body,$allow_http_error);
                    }
                    if (is_wp_error($refreshed)) return $refreshed;
                }
            }
        }

        return $result;
    }

    private function request_with_access_token($token,$method,$path,$body=null,$allow_http_error=false) {
        $method = strtoupper((string) $method);
        $is_mutation = in_array($method, array('POST','PUT','PATCH','DELETE'), true);

        // Keep rapid admin clicks from creating a burst of Cloudflare writes.
        // This is intentionally small: it smooths bursts without making normal
        // Country Access actions feel slow.
        if ($is_mutation) {
            $last = (float) get_option('deercoac_cf_last_mutation_at', 0);
            $elapsed = microtime(true) - $last;
            if ($elapsed < 1.25) {
                $wait_us = (int) ((1.25 - $elapsed) * 1000000);
                if ($wait_us > 0 && $wait_us <= 1250000) usleep($wait_us);
            }
        }

        $args=array('method'=>$method,'timeout'=>12,'headers'=>array('Authorization'=>'Bearer '.$token,'Content-Type'=>'application/json'));
        if ($body!==null) $args['body']=wp_json_encode($body);

        $attempt = 0;
        do {
            $attempt++;
            $response=wp_remote_request(self::API_BASE.$path,$args);
            if (is_wp_error($response)) return $response;

            $code=(int)wp_remote_retrieve_response_code($response);

            if ($code === 429 && $attempt === 1) {
                $retry_after = (int) wp_remote_retrieve_header($response, 'retry-after');
                if ($retry_after <= 0) $retry_after = 2;
                $retry_after = min(3, max(1, $retry_after));
                sleep($retry_after);
                continue;
            }
            break;
        } while ($attempt < 2);

        if ($is_mutation) update_option('deercoac_cf_last_mutation_at', microtime(true), false);

        $data=json_decode(wp_remote_retrieve_body($response),true);
        if (!is_array($data)) $data=array('success'=>false,'errors'=>array(array('message'=>__('Invalid response from Cloudflare.','deerwood-country-access'))));
        $data['_http_code']=$code;
        if ($allow_http_error) return $data;
        if ($code<200 || $code>=300 || empty($data['success'])) return $this->api_error($data);
        return $data;
    }

    private function get_access_token($refresh=true) {
        if (defined('DEERCOAC_CF_API_TOKEN') && DEERCOAC_CF_API_TOKEN) return trim((string)DEERCOAC_CF_API_TOKEN); // backwards-compatible developer override
        $c=$this->get_connection();
        if (!empty($c['token'])) return $this->decrypt($c['token']); // v0.4 legacy connection remains usable
        $token=!empty($c['access_token']) ? $this->decrypt($c['access_token']) : '';
        if (!$token) return '';

        $expired = !empty($c['expires_at']) && time() >= (int)$c['expires_at'];
        if ($refresh && $expired) {
            if (!empty($c['refresh_token'])) {
                $new=$this->refresh_oauth_token($c);
                if (!is_wp_error($new) && !empty($new['access_token'])) return $new['access_token'];
                // Never knowingly send an expired token after refresh failed.
                return '';
            }

            $message = __('Cloudflare authorization has expired and this connection has no refresh token. Re-authorize Cloudflare once to restore automatic renewal.', 'deerwood-country-access');
            update_option('deercoac_cf_auth_error', $message, false);
            return '';
        }
        return $token;
    }

    private function refresh_oauth_token($c) {
        $refresh=!empty($c['refresh_token']) ? $this->decrypt($c['refresh_token']) : '';
        if (!$refresh || empty($c['client_id'])) {
            $message = __('Cloudflare refresh token is unavailable. Reconnect Cloudflare once to restore automatic renewal.', 'deerwood-country-access');
            update_option('deercoac_cf_auth_error', $message, false);
            return new WP_Error('deercoac_cf_refresh_missing', $message);
        }

        $response=wp_remote_post(self::AUTH_BASE.'/token',array(
            'timeout'=>15,
            'headers'=>array(
                'Content-Type'=>'application/x-www-form-urlencoded',
                'Accept'=>'application/json',
            ),
            'body'=>array(
                'grant_type'=>'refresh_token',
                'refresh_token'=>$refresh,
                'client_id'=>$c['client_id'],
            ),
        ));
        if (is_wp_error($response)) {
            update_option('deercoac_cf_auth_error', $response->get_error_message(), false);
            return $response;
        }

        $http=(int)wp_remote_retrieve_response_code($response);
        $tokens=json_decode(wp_remote_retrieve_body($response),true);
        if ($http<200 || $http>=300 || !is_array($tokens) || empty($tokens['access_token'])) {
            $detail = '';
            if (is_array($tokens)) {
                if (!empty($tokens['error_description'])) $detail = sanitize_text_field((string)$tokens['error_description']);
                elseif (!empty($tokens['error'])) $detail = sanitize_text_field((string)$tokens['error']);
            }
            $message = __('Cloudflare could not renew the authorization automatically. Reconnect Cloudflare once, then Country Access will continue renewing it automatically.', 'deerwood-country-access');
            if ($detail) $message .= ' ' . $detail;
            $message .= ' (HTTP ' . $http . ')';
            update_option('deercoac_cf_auth_error', $message, false);
            return new WP_Error('deercoac_cf_refresh_failed', $message, array('http_code'=>$http));
        }

        $c['access_token']=$this->encrypt($tokens['access_token']);
        if (!empty($tokens['refresh_token'])) $c['refresh_token']=$this->encrypt($tokens['refresh_token']);
        $c['expires_at']=!empty($tokens['expires_in']) ? time()+max(60,((int)$tokens['expires_in']-60)) : 0;
        $c['plugin_version']=DEERCOAC_VERSION;
        update_option('deercoac_cloudflare',$c,false);
        delete_option('deercoac_cf_auth_error');
        return array('access_token'=>$tokens['access_token']);
    }

    private function api_error($data) {
        $messages=array(); foreach ((array)($data['errors'] ?? array()) as $error) if (!empty($error['message'])) $messages[]=$error['message'];
        $message=$messages ? implode(' ',$messages) : __('Cloudflare API request failed.','deerwood-country-access');
        if (!empty($data['_http_code']) && (int)$data['_http_code'] === 401) $message = __('Cloudflare authorization has expired or is incompatible with this Country Access version. Reset the stale connection and reconnect Cloudflare, then try again.','deerwood-country-access');
        if (!empty($data['_http_code']) && (int)$data['_http_code'] === 429) $message = __('Cloudflare is temporarily rate limiting requests. Country Access already paused and retried once. Wait a few seconds before making another Cloudflare change.','deerwood-country-access');
        if (!empty($data['_http_code'])) $message.=' (HTTP '.(int)$data['_http_code'].')';
        return new WP_Error('deercoac_cf_api',$message,array('http_code'=>!empty($data['_http_code'])?(int)$data['_http_code']:0));
    }

    private function random_urlsafe($bytes) {
        try { $raw=random_bytes($bytes); } catch (Exception $e) { $raw=wp_generate_password($bytes*2,true,true); }
        return rtrim(strtr(base64_encode($raw),'+/','-_'),'=');
    }
    private function crypto_key(){ $material=(defined('AUTH_KEY')?AUTH_KEY:'').'|'.(defined('SECURE_AUTH_KEY')?SECURE_AUTH_KEY:'').'|country-access'; return hash('sha256',$material,true); }
    private function encrypt($plain){ if (!function_exists('openssl_encrypt')) return 'plain:'.base64_encode($plain); $iv=random_bytes(16); $cipher=openssl_encrypt($plain,'AES-256-CBC',$this->crypto_key(),OPENSSL_RAW_DATA,$iv); if($cipher===false)return 'plain:'.base64_encode($plain); return 'enc:'.base64_encode($iv.$cipher); }
    private function decrypt($stored){ if(strpos($stored,'plain:')===0)return (string)base64_decode(substr($stored,6),true); if(strpos($stored,'enc:')!==0||!function_exists('openssl_decrypt'))return ''; $raw=base64_decode(substr($stored,4),true); if($raw===false||strlen($raw)<17)return ''; $iv=substr($raw,0,16);$cipher=substr($raw,16);$plain=openssl_decrypt($cipher,'AES-256-CBC',$this->crypto_key(),OPENSSL_RAW_DATA,$iv);return $plain===false?'':$plain; }
}
