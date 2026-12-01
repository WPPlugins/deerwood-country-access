<?php
if (!defined('ABSPATH')) exit;

class Deercoac_Admin {
    private $detector;
    private $master_toggle_update = false;
    public function __construct(Deercoac_Detector $detector) {
        $this->detector = $detector;
        add_action('admin_menu', array($this, 'menu'));
        add_action('admin_init', array($this, 'settings'));
        add_action('admin_post_deercoac_save_all', array($this, 'save_all'));
        add_action('admin_enqueue_scripts', array($this, 'assets'));
        add_action('admin_post_deercoac_clear_logs', array($this, 'clear_logs'));
        add_action('admin_post_deercoac_export_logs', array($this, 'export_logs'));
        add_action('admin_post_deercoac_block_logged_ip', array($this, 'block_logged_ip'));
        add_action('admin_post_deercoac_cf_oauth_start', array($this, 'cf_oauth_start'));
        add_action('admin_post_deercoac_cf_oauth_callback', array($this, 'cf_oauth_callback'));
        add_action('admin_post_deercoac_cf_disconnect', array($this, 'cf_disconnect'));
        add_action('admin_post_deercoac_cf_reset_stale', array($this, 'cf_reset_stale'));
        add_action('admin_post_deercoac_cf_test', array($this, 'cf_test'));
        add_action('admin_post_deercoac_cf_block_ip', array($this, 'cf_block_ip'));
        add_action('admin_post_deercoac_cf_unblock_ip', array($this, 'cf_unblock_ip'));
        add_action('admin_post_deercoac_cf_sync_geo', array($this, 'cf_sync_geo'));
        add_action('admin_post_deercoac_cf_remove_geo', array($this, 'cf_remove_geo'));
        add_action('admin_post_deercoac_allow_my_country', array($this, 'allow_my_country'));
        add_action('admin_post_deercoac_whitelist_my_ip', array($this, 'whitelist_my_ip'));
        add_action('admin_post_deercoac_toggle', array($this, 'toggle_protection'));
        add_action('admin_post_deercoac_origin_sync', array($this, 'origin_sync')); 
        add_action('update_option_deercoac_settings', array($this, 'sync_geo_after_save'), 10, 2);
    }
    public function save_all() {
        if (!current_user_can('manage_options')) wp_die('Forbidden');
        check_admin_referer('deercoac_save_all');
        if (!isset($_POST['deercoac_settings']) || !is_array($_POST['deercoac_settings']) || !isset($_POST['deercoac_ai_present'])) wp_die('Incomplete settings submission.');
        Deercoac_AI::store_submission();
        update_option('deercoac_settings', wp_unslash($_POST['deercoac_settings']), false);
        $cf = new Deercoac_Cloudflare();
        $ai_result = Deercoac_AI::sync();
        $geo = get_option('deercoac_settings', array());
        if ($cf->is_connected() && !empty($geo['cloudflare_geo_sync'])) {
            $result = $cf->sync_geo_rule($geo);
            update_option('deercoac_cf_geo_last_status', array('ok'=>is_wp_error($result)?0:1,'time'=>time(),'message'=>is_wp_error($result)?$result->get_error_message():__('Cloudflare geographic rule synchronized.','deerwood-country-access')), false);
            if (is_wp_error($result)) add_settings_error('deercoac_settings','geo_sync',esc_html($result->get_error_message()));
        }
        if (is_wp_error($ai_result)) add_settings_error('deercoac_settings','ai_sync',esc_html($ai_result->get_error_message()));
        add_settings_error('deercoac_settings','saved',__('Settings saved locally. See Cloudflare sync status for edge enforcement.','deerwood-country-access'),'success');
        set_transient('settings_errors', get_settings_errors(), 30);
        $this->cf_redirect(array('settings-updated'=>'true'));
    }
    public function origin_sync() {
        if (!current_user_can('manage_options')) wp_die('Forbidden');
        check_admin_referer('deercoac_origin_sync');
        Deercoac_Origin_Rules::sync();
        wp_safe_redirect(admin_url('options-general.php?page=deerwood-country-access'));
        exit;
    }
    public function menu() { add_options_page(__('Country Access','deerwood-country-access'),__('Country Access','deerwood-country-access'),'manage_options','deerwood-country-access',array($this,'page')); }
    public function settings() { register_setting('deercoac_group','deercoac_settings',array($this,'sanitize')); }
    public function sanitize($input) {
        $defaults = Deercoac_Plugin::default_settings(); $out = $defaults;

        // The master protection switch is a separate form/action and is not
        // submitted with the normal Settings API form. Preserve its current
        // value here so clicking "Save Country Access Settings" cannot
        // accidentally disable protection and remove the Cloudflare rule.
        $current = wp_parse_args(get_option('deercoac_settings', array()), $defaults);
        if ($this->master_toggle_update) {
            $out['enabled'] = !empty($input['enabled']) ? 1 : 0;
        } else {
            $out['enabled'] = !empty($current['enabled']) ? 1 : 0;
        }

        $checkboxes = array('origin_htaccess_enabled','api_fallback','block_tor','block_unknown','admin_bypass','protect_frontend','protect_login','protect_admin','protect_xmlrpc','protect_rest','logging_enabled','rate_limit_enabled','cloudflare_geo_sync','cloudflare_safety_bypass','cloudflare_allow_verified_bots');
        foreach ($checkboxes as $key) $out[$key] = !empty($input[$key]) ? 1 : 0;
        $mode = isset($input['mode']) ? sanitize_key($input['mode']) : '';
        $out['mode'] = $mode === 'allow' ? 'allow' : 'block';
        $valid = array_keys(Deercoac_Countries::all());
        $countries = isset($input['countries']) && is_array($input['countries']) ? array_map('strtoupper',array_map('sanitize_text_field',$input['countries'])) : array();
        $out['countries'] = array_values(array_intersect($countries,$valid));
        $out['ip_whitelist'] = isset($input['ip_whitelist']) ? $this->sanitize_ip_list($input['ip_whitelist']) : '';
        $out['ip_blacklist'] = isset($input['ip_blacklist']) ? $this->sanitize_ip_list($input['ip_blacklist']) : '';
        $out['blocked_message'] = isset($input['blocked_message']) ? wp_kses_post($input['blocked_message']) : $defaults['blocked_message'];
        $out['redirect_url'] = isset($input['redirect_url']) ? esc_url_raw($input['redirect_url']) : '';
        $out['log_retention_days'] = isset($input['log_retention_days']) ? max(1,min(365,(int)$input['log_retention_days'])) : 30;
        $out['offender_days'] = isset($input['offender_days']) ? max(1,min(90,(int)$input['offender_days'])) : 30;
        $profiles = array('relaxed','recommended','aggressive');
        $rate_limit_profile = isset($input['rate_limit_profile']) ? sanitize_key($input['rate_limit_profile']) : '';
        $out['rate_limit_profile'] = in_array($rate_limit_profile,$profiles,true) ? $rate_limit_profile : 'recommended';

        // Anti-lockout guard: if Cloudflare edge sync would block the country
        // the current administrator is using, keep that country accessible
        // unless the administrator explicitly confirms the risky change.
        $current_country = $this->detector->get_country_code();
        $current_ip = $this->detector->get_ip_address();
        $force_unsafe = !empty($input['confirm_block_current_country']);
        if (!empty($out['enabled']) && !empty($out['cloudflare_geo_sync']) && $current_country && !$force_unsafe && $this->settings_block_country($out, $current_country) && !$this->ip_is_whitelisted($current_ip, $out['ip_whitelist'])) {
            if ($out['mode'] === 'allow') {
                if (!in_array($current_country, $out['countries'], true)) $out['countries'][] = $current_country;
            } else {
                $out['countries'] = array_values(array_diff($out['countries'], array($current_country)));
            }
            $country_name = Deercoac_Countries::all()[$current_country] ?? $current_country;
            /* translators: %s: detected administrator country name. */
            add_settings_error('deercoac_settings','deercoac_lockout_prevented',sprintf(__('Country Access prevented a Cloudflare rule that would block your current location (%s). Your country was kept accessible. Use the advanced confirmation only if you intentionally want to proceed.','deerwood-country-access'),$country_name),'warning');
        }
        return $out;
    }
    private function sanitize_ip_list($raw) {
        $clean = array();
        foreach (preg_split('/\r\n|\r|\n/', sanitize_textarea_field((string) $raw)) as $line) {
            $ip = trim($line);
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) $clean[$ip] = true;
        }
        return implode("\n", array_keys($clean));
    }

    private function settings_block_country($settings, $country) {
        $country = strtoupper((string)$country);
        $selected = !empty($settings['countries']) && is_array($settings['countries']) ? $settings['countries'] : array();
        return $settings['mode'] === 'allow' ? !in_array($country, $selected, true) : in_array($country, $selected, true);
    }
    private function ip_is_whitelisted($ip, $raw) {
        if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) return false;
        foreach (preg_split('/\r\n|\r|\n/', (string)$raw) as $line) if (trim($line) === $ip) return true;
        return false;
    }
    public function toggle_protection() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_toggle');
        $enabled = isset($_POST['enabled']) && '1' === sanitize_text_field(wp_unslash($_POST['enabled'])) ? 1 : 0;
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $s['enabled'] = $enabled;

        // register_setting() attaches our sanitizer to update_option() too.
        // Allow only this dedicated action to change the master enabled state.
        $this->master_toggle_update = true;
        update_option('deercoac_settings',$s,false);
        $this->master_toggle_update = false;

        $this->cf_redirect(array('deercoac_toggled'=>$enabled ? 'on' : 'off'));
    }
    public function allow_my_country() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_allow_my_country');
        $code = $this->detector->get_country_code();
        if (!$code) $this->cf_redirect(array('deercoac_cf_error'=>__('Your current country could not be detected.','deerwood-country-access')));
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        if ($s['mode'] === 'allow') { if (!in_array($code,$s['countries'],true)) $s['countries'][]=$code; }
        else { $s['countries']=array_values(array_diff($s['countries'],array($code))); }
        update_option('deercoac_settings',$s,false);
        $this->cf_redirect(array('deercoac_safety_country_allowed'=>'1'));
    }
    public function whitelist_my_ip() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_whitelist_my_ip');
        $ip = $this->detector->get_ip_address();
        if (!$ip || !filter_var($ip,FILTER_VALIDATE_IP)) $this->cf_redirect(array('deercoac_cf_error'=>__('Your current IP address could not be detected.','deerwood-country-access')));
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $lines=array_filter(array_map('trim',preg_split('/\r\n|\r|\n/',(string)$s['ip_whitelist'])));
        if (!in_array($ip,$lines,true)) $lines[]=$ip;
        $s['ip_whitelist']=implode("\n",$lines);
        update_option('deercoac_settings',$s,false);
        $this->cf_redirect(array('deercoac_safety_ip_whitelisted'=>'1'));
    }
    public function assets($hook) {
        if ($hook !== 'settings_page_deerwood-country-access') return;
        wp_enqueue_style('country-access-admin',DEERCOAC_URL.'admin/assets/admin.css',array(),DEERCOAC_VERSION);
        wp_enqueue_script('country-access-admin',DEERCOAC_URL.'admin/assets/admin.js',array(),DEERCOAC_VERSION,true);
        wp_localize_script('country-access-admin', 'deercoacAdmin', array(
            'unsavedWarning' => __('You have unsaved Country Access changes. Click OK to leave without saving, or Cancel to stay and save your changes.', 'deerwood-country-access'),
        ));
    }
    public function clear_logs() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_clear_logs'); Deercoac_Logger::clear();
        wp_safe_redirect(add_query_arg(array('page'=>'deerwood-country-access','deercoac_logs_cleared'=>'1'),admin_url('options-general.php'))); exit;
    }
    public function block_logged_ip() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_block_logged_ip');

        $ip = isset($_GET['ip']) ? sanitize_text_field(wp_unslash($_GET['ip'])) : '';
        if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) {
            $this->cf_redirect(array('deercoac_block_ip_error'=>__('That log entry does not contain a valid IP address.','deerwood-country-access')));
        }

        $current_ip = $this->detector->get_ip_address();
        if ($current_ip && hash_equals((string)$current_ip, (string)$ip)) {
            $this->cf_redirect(array('deercoac_block_ip_error'=>__('Country Access will not add your current IP address to the blacklist.','deerwood-country-access')));
        }

        $s = wp_parse_args(get_option('deercoac_settings',array()), Deercoac_Plugin::default_settings());
        $whitelist = array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', (string)$s['ip_whitelist'])));
        if (in_array($ip, $whitelist, true)) {
            $this->cf_redirect(array('deercoac_block_ip_error'=>__('That IP is currently whitelisted. Remove it from the whitelist before blocking it.','deerwood-country-access')));
        }

        $blacklist = array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', (string)$s['ip_blacklist'])));
        if (!in_array($ip, $blacklist, true)) {
            $blacklist[] = $ip;
            $s['ip_blacklist'] = implode("\n", array_values(array_unique($blacklist)));
            update_option('deercoac_settings', $s, false);
        }

        $this->cf_redirect(array('deercoac_ip_blocked'=>$ip));
    }

    public function export_logs() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_export_logs');
        $rows = Deercoac_Logger::recent(5000);
        nocache_headers(); header('Content-Type: text/csv; charset=utf-8'); header('Content-Disposition: attachment; filename=country-access-logs-'.gmdate('Y-m-d').'.csv');
        $out = fopen('php://output','w'); fputcsv($out,array('Time (UTC)','Country','IP','Reason','Context','Page','Detection'));
        foreach ($rows as $row) fputcsv($out,array($row['created_at'],$row['country_code'],$row['ip_address'],$row['reason'],$row['context'],$row['request_uri'],$row['detection_method']));
        exit;
    }
    private function query_arg($key) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin notice/status parameter; it does not change site state.
        return isset($_GET[$key]) ? sanitize_text_field(wp_unslash($_GET[$key])) : '';
    }

    private function cf_redirect($args = array()) {
        wp_safe_redirect(add_query_arg(array_merge(array('page'=>'deerwood-country-access'), $args), admin_url('options-general.php'))); exit;
    }
    public function cf_oauth_start() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_oauth_start');
        $url = (new Deercoac_Cloudflare())->begin_oauth_url();
        if (is_wp_error($url)) $this->cf_redirect(array('deercoac_cf_error'=>$url->get_error_message()));
        $oauth_host = wp_parse_url($url, PHP_URL_HOST);
        if ($oauth_host) {
            add_filter('allowed_redirect_hosts', function($hosts) use ($oauth_host) {
                $hosts[] = $oauth_host;
                return array_values(array_unique($hosts));
            });
        }
        wp_safe_redirect($url);
        exit;
    }
    public function cf_oauth_callback() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Please log in to WordPress as an administrator and try connecting Cloudflare again.','deerwood-country-access'));
        $cf = new Deercoac_Cloudflare();
        $oauth_params = array();
        $oauth_keys = array('code','plugin_state','client_id','redirect_uri','error','error_description');
        foreach ($oauth_keys as $oauth_key) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- OAuth callback is protected by the one-time PKCE/state validation in complete_oauth().
            if (!isset($_GET[$oauth_key])) continue;
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See OAuth state/PKCE validation above.
            $oauth_value = wp_unslash($_GET[$oauth_key]);
            $oauth_params[$oauth_key] = $oauth_key === 'redirect_uri' ? esc_url_raw($oauth_value) : sanitize_text_field($oauth_value);
        }
        $result = $cf->complete_oauth($oauth_params);
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));

        // A successful Cloudflare connection should feel complete: enable edge
        // country sync automatically, while preserving the anti-lockout guard.
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $s['cloudflare_geo_sync'] = 1;
        $current_country = $this->detector->get_country_code();
        $current_ip = $this->detector->get_ip_address();
        if (!empty($s['enabled']) && $current_country && $this->settings_block_country($s, $current_country) && !$this->ip_is_whitelisted($current_ip, $s['ip_whitelist'])) {
            if ($s['mode'] === 'allow') {
                if (!in_array($current_country, $s['countries'], true)) $s['countries'][] = $current_country;
            } else {
                $s['countries'] = array_values(array_diff($s['countries'], array($current_country)));
            }
        }
        update_option('deercoac_settings',$s,false);

        Deercoac_AI::sync();
        // Reconcile Cloudflare after EVERY successful authorization, including
        // reconnects after a previous disconnect. update_option() alone may not
        // fire the settings-sync hook in a way that recreates a removed rule.
        if (!empty($s['enabled']) && !empty($s['cloudflare_geo_sync'])) {
            if (!empty($s['cloudflare_safety_bypass'])) {
                $cf->set_temporary_geo_bypass($current_ip, 30 * MINUTE_IN_SECONDS);
            }
            $sync = $cf->sync_geo_rule($s);
            update_option('deercoac_cf_geo_last_status', array(
                'ok' => is_wp_error($sync) ? 0 : 1,
                'time' => time(),
                'message' => is_wp_error($sync)
                    ? $sync->get_error_message()
                    : __('Cloudflare geographic rule restored and synced after authorization.', 'deerwood-country-access'),
            ), false);
            if (is_wp_error($sync)) {
                $this->cf_redirect(array(
                    'deercoac_cf_connected' => '1',
                    'deercoac_cf_error' => $sync->get_error_message(),
                ));
            }
        }

        $this->cf_redirect(array('deercoac_cf_connected'=>'1'));
    }
    public function cf_disconnect() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_disconnect');
        $result = (new Deercoac_Cloudflare())->disconnect();
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_disconnected'=>'1'));
    }

    public function cf_reset_stale() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_reset_stale');
        (new Deercoac_Cloudflare())->reset_stale_connection();
        $this->cf_redirect(array('deercoac_cf_reset'=>'1'));
    }
    public function cf_test() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_test');
        $result = (new Deercoac_Cloudflare())->test_connection();
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_tested'=>'1'));
    }
    public function cf_block_ip() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_block_ip');
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $ip = isset($_GET['ip']) ? sanitize_text_field(wp_unslash($_GET['ip'])) : '';
        $result = (new Deercoac_Cloudflare())->block_ip($ip);
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_blocked'=>'1'));
    }
    public function cf_unblock_ip() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_unblock_ip');
        $ip = isset($_GET['ip']) ? sanitize_text_field(wp_unslash($_GET['ip'])) : '';
        $result = (new Deercoac_Cloudflare())->unblock_ip($ip);
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_unblocked'=>'1'));
    }
    public function cf_sync_geo() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_sync_geo');
        $settings = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $settings['cloudflare_geo_sync'] = 1;
        $cf = new Deercoac_Cloudflare();
        if (!empty($settings['cloudflare_safety_bypass'])) $cf->set_temporary_geo_bypass($this->detector->get_ip_address(), 30 * MINUTE_IN_SECONDS);
        $result = $cf->sync_geo_rule($settings);
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_geo_synced'=>'1'));
    }
    public function cf_remove_geo() {
        if (!current_user_can('manage_options')) wp_die(esc_html__('Permission denied.','deerwood-country-access'));
        check_admin_referer('deercoac_cf_remove_geo');
        $result = (new Deercoac_Cloudflare())->remove_geo_rule();
        if (is_wp_error($result)) $this->cf_redirect(array('deercoac_cf_error'=>$result->get_error_message()));
        $this->cf_redirect(array('deercoac_cf_geo_removed'=>'1'));
    }
    public function sync_geo_after_save($old_value, $new_value) {
        $old = wp_parse_args(is_array($old_value)?$old_value:array(), Deercoac_Plugin::default_settings());
        $new = wp_parse_args(is_array($new_value)?$new_value:array(), Deercoac_Plugin::default_settings());
        $was = !empty($old['cloudflare_geo_sync']);
        $is = !empty($new['cloudflare_geo_sync']);
        if (!$was && !$is) return;
        $geo_keys = array('enabled','mode','countries','ip_whitelist','ip_blacklist','cloudflare_geo_sync','cloudflare_safety_bypass','cloudflare_allow_verified_bots');
        $geo_changed = false;
        foreach ($geo_keys as $key) {
            if (($old[$key] ?? null) !== ($new[$key] ?? null)) { $geo_changed = true; break; }
        }
        if (!$geo_changed) return;
        $cf = new Deercoac_Cloudflare();
        if (!$cf->is_connected()) {
            if ($is) update_option('deercoac_cf_geo_last_status', array('ok'=>0,'time'=>time(),'message'=>__('Country settings were saved locally. Connect Cloudflare before geographic edge syncing can be enabled.','deerwood-country-access')), false);
            return;
        }
        if ($is && !empty($new['cloudflare_safety_bypass'])) $cf->set_temporary_geo_bypass($this->detector->get_ip_address(), 30 * MINUTE_IN_SECONDS);
        $result = $is ? $cf->sync_geo_rule($new) : $cf->remove_geo_rule();
        update_option('deercoac_cf_geo_last_status', array('ok'=>is_wp_error($result)?0:1,'time'=>time(),'message'=>is_wp_error($result)?$result->get_error_message():($is?__('Cloudflare geographic rule updated from the saved Country Access settings.','deerwood-country-access'):__('Country Access geographic rule removed from Cloudflare.','deerwood-country-access'))), false);
    }
    public function page() {
        if (!current_user_can('manage_options')) return;
        $s = wp_parse_args(get_option('deercoac_settings',array()),Deercoac_Plugin::default_settings());
        $countries = Deercoac_Countries::all(); $code = $this->detector->get_country_code(); $method = $this->detector->get_method(); $ip = $this->detector->get_ip_address(); $origin_ips = Deercoac_Detector::get_origin_server_ips();
        $diag = $this->detector->diagnostics(); $stats = Deercoac_Logger::stats(); $recent = Deercoac_Logger::recent(100); $top = Deercoac_Logger::top_countries(30,5);
        $cf = new Deercoac_Cloudflare(); $cf_conn = $cf->get_connection(); $cf_ips = $cf->managed_ips(); $cf_rule_status = $cf->managed_rule_status(); $cf_geo_last = get_option('deercoac_cf_geo_last_status', array()); $cf_safety = $cf->get_temporary_geo_bypass(); $offenders = Deercoac_Logger::offenders((int)$s['offender_days'],50);
        $deercoac_logs_cleared = $this->query_arg('deercoac_logs_cleared');
        $deercoac_ip_blocked = $this->query_arg('deercoac_ip_blocked');
        $deercoac_block_ip_error = $this->query_arg('deercoac_block_ip_error');
        $deercoac_cf_connected = $this->query_arg('deercoac_cf_connected');
        $deercoac_cf_tested = $this->query_arg('deercoac_cf_tested');
        $deercoac_cf_disconnected = $this->query_arg('deercoac_cf_disconnected');
        $deercoac_cf_reset = $this->query_arg('deercoac_cf_reset');
        $deercoac_cf_blocked = $this->query_arg('deercoac_cf_blocked');
        $deercoac_cf_unblocked = $this->query_arg('deercoac_cf_unblocked');
        $deercoac_cf_geo_synced = $this->query_arg('deercoac_cf_geo_synced');
        $deercoac_cf_geo_removed = $this->query_arg('deercoac_cf_geo_removed');
        $deercoac_cf_error = $this->query_arg('deercoac_cf_error');
        $deercoac_safety_country_allowed = $this->query_arg('deercoac_safety_country_allowed');
        $deercoac_safety_ip_whitelisted = $this->query_arg('deercoac_safety_ip_whitelisted');
        $deercoac_toggled = $this->query_arg('deercoac_toggled');
        $deercoac_protection_test = $this->query_arg('deercoac_protection_test');
        ?>
        <div class="wrap country-access-wrap">
            <div class="ca-header"><div><h1><?php esc_html_e('Deerwood Country Access','deerwood-country-access'); ?></h1><p><?php esc_html_e('Country blocking and intelligent IP protection for WordPress, powered by Cloudflare.','deerwood-country-access'); ?></p></div><span class="ca-version">v<?php echo esc_html(DEERCOAC_VERSION); ?></span></div>
            <?php if (!empty($deercoac_logs_cleared)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Country Access logs cleared.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_ip_blocked)) : ?><div class="notice notice-success is-dismissible"><p><?php echo esc_html(sprintf(__('IP %s was added to the Country Access blacklist.','deerwood-country-access'),$deercoac_ip_blocked)); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_block_ip_error)) : ?><div class="notice notice-error is-dismissible"><p><?php echo esc_html($deercoac_block_ip_error); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_connected)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Cloudflare connected successfully.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_tested)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Cloudflare connection test passed.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_disconnected)) : ?><div class="notice notice-info is-dismissible"><p><?php esc_html_e('Cloudflare disconnected successfully. Country Access removed its managed geographic and repeat-offender rules first. Other Cloudflare rules were left untouched.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_reset)) : ?><div class="notice notice-warning is-dismissible"><p><strong><?php esc_html_e('Stale Cloudflare connection reset locally.','deerwood-country-access'); ?></strong> <?php esc_html_e('The previous authorization was unusable, so Country Access could not verify or remove any old Cloudflare rules. Your Country Access settings and repeat-offender list were preserved. Check Cloudflare for any old Country Access rules, then reconnect.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_blocked)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('IP added to the Country Access Cloudflare edge block.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_unblocked)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('IP removed from the Country Access Cloudflare edge block.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_geo_synced)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Cloudflare geographic access rule synced successfully.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_cf_geo_removed)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Country Access geographic rule removed from Cloudflare.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php settings_errors('deercoac_settings'); ?>
            <?php if (!empty($deercoac_cf_error)) : ?><div class="notice notice-error is-dismissible"><p><?php echo esc_html($deercoac_cf_error); ?></p></div><?php endif; ?>
            <?php $deercoac_cf_auth_error = !empty($deercoac_cf_error) && (strpos((string)$deercoac_cf_error, '401') !== false || stripos((string)$deercoac_cf_error, 'Authentication') !== false); ?>
            <?php if ($deercoac_cf_auth_error) : ?><div class="notice notice-warning"><p><strong><?php esc_html_e('Cloudflare authorization has expired.','deerwood-country-access'); ?></strong> <?php esc_html_e('The stored authorization can no longer manage or clean up Cloudflare rules. Reset the stale local connection, check Cloudflare for any old Country Access rules, then authorize Cloudflare again.','deerwood-country-access'); ?> <a class="button button-primary" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_reset_stale'),'deercoac_cf_reset_stale')); ?>" data-deercoac-confirm="<?php echo esc_js(__('Reset this stale Cloudflare connection locally? Country Access cannot verify or remove old Cloudflare rules with an expired authorization. Your local settings and offender list will be preserved.','deerwood-country-access')); ?>"><?php esc_html_e('Reset Cloudflare Connection','deerwood-country-access'); ?></a></p></div><?php endif; ?>
            <?php if (!empty($deercoac_safety_country_allowed)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Your current country has been kept accessible and the Cloudflare geographic rule was refreshed.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_safety_ip_whitelisted)) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Your current IP was added to Trusted IPs and excluded from the Cloudflare geographic block.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if ($deercoac_toggled !== '') : ?><div class="notice notice-success is-dismissible"><p><?php echo $deercoac_toggled === 'on' ? esc_html__('Country Access is now ON.','deerwood-country-access') : esc_html__('Country Access is now OFF.','deerwood-country-access'); ?></p></div><?php endif; ?>
            <?php if (!empty($deercoac_protection_test)) :
                $would_block = $code ? $this->settings_block_country($s, $code) : false;
                $test_country = $code && isset($countries[$code]) ? $countries[$code].' ('.$code.')' : ($code ?: __('Unknown','deerwood-country-access'));
                $test_result = empty($s['enabled']) ? __('Protection is OFF, so this request would currently be allowed.','deerwood-country-access') : ($would_block ? __('Your current country matches the blocked policy. Administrator safety bypass may still allow your logged-in session.','deerwood-country-access') : __('Your current country is allowed by the active policy.','deerwood-country-access'));
                ?><div class="notice notice-info is-dismissible"><p><strong><?php esc_html_e('Protection test:','deerwood-country-access'); ?></strong> <?php echo esc_html($test_country); ?> · <?php echo esc_html($ip ?: __('Unknown IP','deerwood-country-access')); ?><br><?php echo esc_html($test_result); ?> <?php echo $cf->is_connected() ? esc_html__('Cloudflare is connected.','deerwood-country-access') : esc_html__('Cloudflare is not connected; enforcement is local to WordPress.','deerwood-country-access'); ?></p></div><?php endif; ?>

            <?php if (!$deercoac_cf_auth_error && $cf->is_connected() && $cf->connection_needs_refresh()) : ?><div class="notice notice-warning"><p><strong><?php esc_html_e('Legacy Cloudflare connection detected.','deerwood-country-access'); ?></strong> <?php esc_html_e('This authorization was created by an older Country Access version and should be refreshed before 1.0.','deerwood-country-access'); ?> <a class="button button-primary" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_reset_stale'),'deercoac_cf_reset_stale')); ?>" data-deercoac-confirm="<?php echo esc_js(__('Reset the legacy Cloudflare connection locally? Check Cloudflare for any old Country Access rules before reconnecting. Your local settings and offender list will be preserved.','deerwood-country-access')); ?>"><?php esc_html_e('Reset & Reconnect','deerwood-country-access'); ?></a></p></div><?php endif; ?>

            <div class="ca-top-controls">
                <section class="ca-card ca-primary-control <?php echo esc_attr(!empty($s['enabled']) ? 'is-on' : 'is-off'); ?>">
                    <div>
                        <span class="ca-eyebrow"><?php esc_html_e('Site protection','deerwood-country-access'); ?></span>
                        <h2><?php echo !empty($s['enabled']) ? esc_html__('Country Access is ON','deerwood-country-access') : esc_html__('Country Access is OFF','deerwood-country-access'); ?></h2>
                        <p><?php echo !empty($s['enabled']) ? esc_html__('Country rules and smart rate limiting are actively protecting this site.','deerwood-country-access') : esc_html__('Turn protection on when you are ready to enforce the selected country rules.','deerwood-country-access'); ?></p>
                        <p><a class="button" href="<?php echo esc_url(add_query_arg(array('page'=>'deerwood-country-access','deercoac_protection_test'=>'1'),admin_url('options-general.php'))); ?>"><?php esc_html_e('Test Protection','deerwood-country-access'); ?></a></p>
                    </div>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="ca-toggle-form">
                        <input type="hidden" name="action" value="deercoac_toggle">
                        <input type="hidden" name="enabled" value="<?php echo esc_attr(!empty($s['enabled']) ? '0' : '1'); ?>">
                        <?php wp_nonce_field('deercoac_toggle'); ?>
                        <button type="submit" class="ca-master-toggle <?php echo !empty($s['enabled']) ? 'on' : 'off'; ?>" aria-label="<?php echo esc_attr(!empty($s['enabled']) ? __('Turn Country Access off','deerwood-country-access') : __('Turn Country Access on','deerwood-country-access')); ?>">
                            <span class="ca-toggle-track"><span class="ca-toggle-knob"></span></span>
                            <strong><?php echo !empty($s['enabled']) ? esc_html__('ON','deerwood-country-access') : esc_html__('Enable Country Access','deerwood-country-access'); ?></strong>
                        </button>
                    </form>
                </section>

                <section class="ca-card ca-cloudflare-top">
                    <div>
                        <span class="ca-eyebrow"><?php esc_html_e('Cloudflare Protection','deerwood-country-access'); ?></span>
                        <?php if ($cf->is_connected()) : ?>
                            <h2><span class="ca-connected-dot"></span><?php esc_html_e('Cloudflare connected','deerwood-country-access'); ?></h2>
                            <p><?php echo esc_html($cf->get_zone_name()); ?></p>
                            <div class="ca-inline-status"><span>✓ <?php esc_html_e('Repeat offender blocking ready','deerwood-country-access'); ?></span><span><?php echo !empty($s['cloudflare_geo_sync']) ? '✓ ' . esc_html__('Country sync on','deerwood-country-access') : '○ ' . esc_html__('Country sync off','deerwood-country-access'); ?></span></div>
                        <?php else : ?>
                            <h2><?php esc_html_e('Connect Cloudflare','deerwood-country-access'); ?></h2>
                            <p><?php esc_html_e('Move country blocking and repeat offenders to Cloudflare so unwanted traffic can be stopped before it reaches WordPress.','deerwood-country-access'); ?></p>
                        <?php endif; ?>
                    </div>
                    <div class="ca-top-action">
                        <?php if ($cf->is_connected()) : ?>
                            <a class="button" href="#ca-cloudflare-details"><?php esc_html_e('Manage Cloudflare','deerwood-country-access'); ?></a>
                        <?php elseif ($cf->oauth_ready()) : ?>
                            <a class="button button-primary button-hero" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_oauth_start'),'deercoac_cf_oauth_start')); ?>"><?php esc_html_e('Connect Cloudflare','deerwood-country-access'); ?></a>
                        <?php endif; ?>
                    </div>
                </section>
            </div>

            <div class="ca-status <?php echo esc_attr($code ? 'good' : 'warn'); ?>">
                <strong><?php echo esc_html($method==='cloudflare' ? __('Cloudflare country detection is active','deerwood-country-access') : (($method==='ipwhois'||$method==='ipwhois_cache') ? __('Automatic fallback country detection is active','deerwood-country-access') : __('Country could not be detected','deerwood-country-access'))); ?></strong>
                <span><?php echo esc_html($method==='cloudflare' ? __('Cloudflare is supplying the visitor country. No API key is required.','deerwood-country-access') : (($method==='ipwhois'||$method==='ipwhois_cache') ? ($diag['cf_proxy'] ? __('This request is passing through Cloudflare, but CF-IPCountry is missing. Country Access is correctly using CF-Connecting-IP for the fallback lookup.','deerwood-country-access') : __('Cloudflare country headers are unavailable, so Country Access is using its automatic IP geolocation fallback. If Cloudflare or IP Geolocation was just enabled, the headers may take a little time to begin appearing consistently.','deerwood-country-access')) : __('Neither Cloudflare nor the fallback lookup could determine a country. The plugin fails open.','deerwood-country-access'))); ?></span>
            </div>

            <?php if (!empty($s['enabled']) && !empty($s['cloudflare_geo_sync']) && !empty($cf_conn) && $method !== 'cloudflare') : ?>
                <div class="notice notice-warning"><p><strong><?php esc_html_e('Cloudflare edge bypass detected for this request.','deerwood-country-access'); ?></strong> <?php esc_html_e("Country Access is configured for Cloudflare edge protection, but this administrator request did not contain a trusted Cloudflare country header. Verify that the site's apex and www DNS records are proxied through Cloudflare and that visitors cannot reach the origin directly. Local Country Access protection remains active.",'deerwood-country-access'); ?></p></div>
            <?php endif; ?>

            <div class="ca-grid">
                <section class="ca-card ca-diagnostic">
                    <h2><?php esc_html_e('Cloudflare diagnostics','deerwood-country-access'); ?></h2>
                    <dl>
                        <div><dt><?php esc_html_e('Cloudflare','deerwood-country-access'); ?></dt><dd><?php echo $diag['cf_proxy'] ? '<span class="ca-ok">Detected</span>' : '<span class="ca-bad">Not detected</span>'; ?></dd></div><?php if (!empty($diag['real_ip_restored'])) : ?><div><dt><?php esc_html_e('Server real-IP handling','deerwood-country-access'); ?></dt><dd><span class="ca-ok"><?php esc_html_e('Active','deerwood-country-access'); ?></span></dd></div><?php endif; ?>
                        <div><dt>CF-IPCountry</dt><dd><?php echo esc_html($diag['cf_ipcountry'] ?: 'Missing'); ?></dd></div>
                        <div><dt>CF-Connecting-IP</dt><dd><?php echo esc_html($diag['cf_connecting_ip'] ?: 'Missing'); ?></dd></div>
                        <div><dt>CF-Ray</dt><dd><?php echo esc_html($diag['cf_ray'] ?: 'Missing'); ?></dd></div>
                        <div><dt>REMOTE_ADDR</dt><dd><?php echo esc_html($diag['remote_addr'] ?: 'Unknown'); ?></dd></div>
                    </dl>
                    <?php if ($diag['cf_proxy'] && !$diag['cf_ipcountry']) : ?><p class="ca-callout"><strong><?php esc_html_e('Cloudflare is definitely in front of the site, but PHP is not receiving CF-IPCountry.','deerwood-country-access'); ?></strong><br><?php esc_html_e('The fallback now still uses the real visitor IP from CF-Connecting-IP instead of geolocating the Cloudflare edge server.','deerwood-country-access'); ?></p><?php endif; ?>
                </section>
                <section class="ca-card ca-diagnostic">
                    <h2><?php esc_html_e('Your connection','deerwood-country-access'); ?></h2>
                    <dl><div><dt><?php esc_html_e('Visitor IP','deerwood-country-access'); ?></dt><dd><?php echo esc_html($ip ?: 'Unknown'); ?></dd></div><div><dt><?php esc_html_e('Country','deerwood-country-access'); ?></dt><dd><?php echo esc_html($code && isset($countries[$code]) ? $countries[$code].' ('.$code.')' : ($code ?: 'Unknown')); ?></dd></div><div><dt><?php esc_html_e('Detection','deerwood-country-access'); ?></dt><dd><?php echo esc_html($method==='cloudflare' ? 'Cloudflare' : (($method==='ipwhois'||$method==='ipwhois_cache') ? 'Automatic fallback' : 'Unavailable')); ?></dd></div><div><dt><?php esc_html_e('WordPress server IP','deerwood-country-access'); ?></dt><dd><?php echo !empty($origin_ips) ? esc_html(implode(', ', $origin_ips)) . ' <span class="ca-ok">' . esc_html__('Protected','deerwood-country-access') . '</span>' : '<span class="ca-muted">' . esc_html__('Public IP not auto-detected','deerwood-country-access') . '</span>'; ?></dd></div></dl>
                    <p class="description"><?php esc_html_e('Cloudflare headers are trusted only when the request comes from an official Cloudflare proxy IP range.','deerwood-country-access'); ?></p>
                </section>
            </div>

            <section class="ca-card"><h2>LiteSpeed / .htaccess enforcement (staging)</h2>
                <p>Optional origin rule for cached pages and static files. Covers all paths when enabled, including login and REST. Admin cookies cannot bypass it. Add your IP to the allowlist before enabling. Cloudflare country headers can be spoofed through direct origin access unless the origin is secured.</p>
                <p><strong>Status:</strong> <?php echo esc_html(Deercoac_Origin_Rules::status()); ?></p>
                <p><a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_origin_sync'), 'deercoac_origin_sync')); ?>">Rewrite rules now</a></p>
                <p>Enable the optional rule in the settings form below. A pre-existing manual block is preserved when this setting is off; it must be explicitly adopted and later disabled to remove it.</p>
            </section>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" id="country-access-settings-form">
                <input type="hidden" name="action" value="deercoac_save_all">
                <?php wp_nonce_field('deercoac_save_all'); ?>
                <p><label><input type="checkbox" name="deercoac_settings[origin_htaccess_enabled]" value="1" <?php checked(!empty($s['origin_htaccess_enabled'])); ?>> Enable .htaccess country enforcement (advanced, staging only)</label></p>
                <div class="ca-grid">
                    <section class="ca-card"><h2><?php esc_html_e('Protection','deerwood-country-access'); ?></h2><p class="description"><?php esc_html_e('Use the master switch at the top of this page to turn Country Access on or off.','deerwood-country-access'); ?></p><h3><?php esc_html_e('Access mode','deerwood-country-access'); ?></h3><label class="ca-radio"><input type="radio" name="deercoac_settings[mode]" value="block" <?php checked($s['mode'],'block'); ?>><span><strong><?php esc_html_e('Block selected countries','deerwood-country-access'); ?></strong><small><?php esc_html_e('Everyone can visit except the countries you select.','deerwood-country-access'); ?></small></span></label><label class="ca-radio"><input type="radio" name="deercoac_settings[mode]" value="allow" <?php checked($s['mode'],'allow'); ?>><span><strong><?php esc_html_e('Allow selected countries only','deerwood-country-access'); ?></strong><small><?php esc_html_e('Only visitors from selected countries can visit.','deerwood-country-access'); ?></small></span></label></section>
                    <section class="ca-card"><h2><?php esc_html_e('Detection & protection','deerwood-country-access'); ?></h2><?php $this->checkbox('api_fallback',__('Automatic fallback detection','deerwood-country-access'),__('If enabled, and CF-IPCountry is unavailable, the visitor IP is sent to IPWhois (ipwho.is) to determine the country. Results are cached locally for 7 days. This option is OFF by default.','deerwood-country-access'),$s); ?><?php $this->checkbox('block_tor',__('Block Tor visitors','deerwood-country-access'),__('Cloudflare identifies Tor visitors with T1.','deerwood-country-access'),$s); ?><?php $this->checkbox('block_unknown',__('Block unknown locations','deerwood-country-access'),__('Blocks Cloudflare code XX.','deerwood-country-access'),$s); ?><?php $this->checkbox('admin_bypass',__('Administrator safety bypass','deerwood-country-access'),__('Always allow logged-in administrators.','deerwood-country-access'),$s); ?></section>
                </div>

                <section class="ca-card"><div class="ca-section-title"><div><h2><?php esc_html_e('Countries','deerwood-country-access'); ?></h2><p><?php esc_html_e('Search and select the countries used by your access mode.','deerwood-country-access'); ?></p></div><div class="ca-actions"><button type="button" class="button" id="ca-select-all"><?php esc_html_e('Select all','deerwood-country-access'); ?></button> <button type="button" class="button" id="ca-clear"><?php esc_html_e('Clear','deerwood-country-access'); ?></button></div></div><input type="search" id="ca-country-search" class="regular-text ca-search" placeholder="Search countries..."><div class="ca-countries"><?php foreach($countries as $country_code=>$name): ?><label class="ca-country" data-name="<?php echo esc_attr(strtolower($name.' '.$country_code)); ?>"><input type="checkbox" name="deercoac_settings[countries][]" value="<?php echo esc_attr($country_code); ?>" <?php checked(in_array($country_code,$s['countries'],true)); ?>><span class="ca-flag"><?php echo esc_html($this->flag($country_code)); ?></span><span><?php echo esc_html($name); ?></span><small><?php echo esc_html($country_code); ?></small></label><?php endforeach; ?></div></section>
                <?php Deercoac_AI::panel(); ?>

                <div class="ca-grid">
                    <section class="ca-card"><h2><?php esc_html_e('Protect these areas','deerwood-country-access'); ?></h2><?php $this->checkbox('protect_frontend',__('Website','deerwood-country-access'),__('Normal public website pages.','deerwood-country-access'),$s); ?><?php $this->checkbox('protect_login',__('WordPress login','deerwood-country-access'),__('Protect wp-login.php.','deerwood-country-access'),$s); ?><?php $this->checkbox('protect_admin',__('WordPress admin','deerwood-country-access'),__('Protect wp-admin.','deerwood-country-access'),$s); ?><?php $this->checkbox('protect_xmlrpc',__('XML-RPC','deerwood-country-access'),__('Protect XML-RPC requests.','deerwood-country-access'),$s); ?><?php $this->checkbox('protect_rest',__('REST API','deerwood-country-access'),__('Protect WordPress REST API requests.','deerwood-country-access'),$s); ?></section>
                    <section class="ca-card"><h2><?php esc_html_e('Logging','deerwood-country-access'); ?></h2><?php $this->checkbox('logging_enabled',__('Log blocked requests','deerwood-country-access'),__('Keep a local WordPress log whenever Country Access blocks a request.','deerwood-country-access'),$s); ?><label class="ca-label"><strong><?php esc_html_e('Keep logs for','deerwood-country-access'); ?></strong></label><div><input type="number" min="1" max="365" name="deercoac_settings[log_retention_days]" value="<?php echo esc_attr((int)$s['log_retention_days']); ?>" class="ca-number-input"> <?php esc_html_e('days','deerwood-country-access'); ?></div><label class="ca-label"><strong><?php esc_html_e('Repeat offender window','deerwood-country-access'); ?></strong></label><div><input type="number" min="1" max="90" name="deercoac_settings[offender_days]" value="<?php echo esc_attr((int)$s['offender_days']); ?>" class="ca-number-input"> <?php esc_html_e('days','deerwood-country-access'); ?></div></section>
                </div>

                <div class="ca-grid">
                    <section class="ca-card"><h2><?php esc_html_e('Rate limiting','deerwood-country-access'); ?></h2><?php $this->checkbox('rate_limit_enabled',__('Enable smart rate limiting','deerwood-country-access'),__('Temporarily stop IPs that generate bursts of blocked or clearly malicious requests.','deerwood-country-access'),$s); ?><p class="description"><?php esc_html_e('Country-blocked requests count toward the limit. High-risk probes such as .env, .git, wp-config and phpMyAdmin are weighted much more heavily. Logged-in administrators and whitelisted IPs are excluded.','deerwood-country-access'); ?></p><label class="ca-label"><strong><?php esc_html_e('Sensitivity','deerwood-country-access'); ?></strong></label><select name="deercoac_settings[rate_limit_profile]"><option value="relaxed" <?php selected($s['rate_limit_profile'],'relaxed'); ?>><?php esc_html_e('Relaxed','deerwood-country-access'); ?></option><option value="recommended" <?php selected($s['rate_limit_profile'],'recommended'); ?>><?php esc_html_e('Recommended','deerwood-country-access'); ?></option><option value="aggressive" <?php selected($s['rate_limit_profile'],'aggressive'); ?>><?php esc_html_e('Aggressive','deerwood-country-access'); ?></option></select><p><strong><?php esc_html_e('Recommended behavior:','deerwood-country-access'); ?></strong> <?php esc_html_e('30 blocked points in 60 seconds triggers a 10 minute block. Repeat strikes escalate to 1 hour, then 24 hours. A .env probe counts as 10 points.','deerwood-country-access'); ?></p></section>
                    <section class="ca-card"><h2><?php esc_html_e('Cloudflare country sync','deerwood-country-access'); ?></h2><?php $this->checkbox('cloudflare_geo_sync',__('Keep protection synced to Cloudflare','deerwood-country-access'),__('When Cloudflare is connected, Country Access updates its single managed protection rule in place. Geographic access follows this setting while repeat-offender edge protection can remain active.','deerwood-country-access'),$s); ?><?php $this->checkbox('cloudflare_safety_bypass',__('30-minute administrator safety window','deerwood-country-access'),__('Whenever the geographic edge rule changes, temporarily exempt your current IP for 30 minutes so you have time to recover from a mistake.','deerwood-country-access'),$s); ?><div class="ca-soft-note ca-soft-note-spaced"><strong><?php esc_html_e('Search engine safety','deerwood-country-access'); ?></strong></div><?php $this->checkbox('cloudflare_allow_verified_bots',__('Allow selected verified search crawlers','deerwood-country-access'),__('Recommended and enabled by default. Selected Cloudflare-verified search crawlers bypass geographic restrictions only. IP blocks and other security rules still apply.','deerwood-country-access'),$s); ?><p><strong>🇨🇦 Canada + 🇺🇸 United States</strong></p><p><?php esc_html_e('New installations start in Allow Only mode with Canada and the United States preselected. Country protection remains off until you enable it.','deerwood-country-access'); ?></p><p><a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_allow_my_country'),'deercoac_allow_my_country')); ?>"><?php esc_html_e('Allow my current country','deerwood-country-access'); ?></a> <a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_whitelist_my_ip'),'deercoac_whitelist_my_ip')); ?>"><?php esc_html_e('Whitelist my current IP','deerwood-country-access'); ?></a></p><?php if (!empty($cf_safety)) : ?><p class="ca-callout"><strong><?php esc_html_e('Temporary Cloudflare safety bypass active.','deerwood-country-access'); ?></strong><br><?php echo esc_html(sprintf(
                            /* translators: 1: administrator IP address, 2: safety bypass expiration time. */
                            __('IP %1$s is exempt from the geographic edge rule until %2$s.','deerwood-country-access'),
                            $cf_safety['ip'],
                            wp_date('g:i a',(int)$cf_safety['expires'])
                        )); ?></p><?php endif; ?><label class="ca-check-row"><input type="checkbox" name="deercoac_settings[confirm_block_current_country]" value="1"><span><strong><?php esc_html_e('Advanced: allow me to block my current country','deerwood-country-access'); ?></strong><small><?php esc_html_e('Normally Country Access prevents a save that would lock out your current country. Check this only if you intentionally want to proceed; the temporary IP safety window will still apply when enabled.','deerwood-country-access'); ?></small></span></label></section>
                </div>

                <div class="ca-grid">
                    <section class="ca-card">
                        <h2><?php esc_html_e('IP whitelist','deerwood-country-access'); ?></h2>
                        <p><?php esc_html_e('Always allow these exact IP addresses. One per line. Whitelist takes priority over the manual blacklist.','deerwood-country-access'); ?></p>
                        <textarea name="deercoac_settings[ip_whitelist]" rows="6" class="large-text code"><?php echo esc_textarea($s['ip_whitelist']); ?></textarea>
                    </section>
                    <section class="ca-card">
                        <h2><?php esc_html_e('IP blacklist','deerwood-country-access'); ?></h2>
                        <p><?php esc_html_e('Always block these exact IP addresses. One per line. When Cloudflare sync is active, these IPs are added to the existing Country Access: Protection rule even if their country is otherwise allowed.','deerwood-country-access'); ?></p>
                        <textarea name="deercoac_settings[ip_blacklist]" rows="6" class="large-text code"><?php echo esc_textarea($s['ip_blacklist']); ?></textarea>
                    </section>
                </div>
                <section class="ca-card">
                    <h2><?php esc_html_e('Blocked visitor response','deerwood-country-access'); ?></h2>
                    <label><strong><?php esc_html_e('Message','deerwood-country-access'); ?></strong></label>
                    <textarea name="deercoac_settings[blocked_message]" rows="4" class="large-text"><?php echo esc_textarea($s['blocked_message']); ?></textarea>
                    <label class="ca-label"><strong><?php esc_html_e('Optional redirect URL','deerwood-country-access'); ?></strong></label>
                    <input type="url" class="large-text" name="deercoac_settings[redirect_url]" value="<?php echo esc_attr($s['redirect_url']); ?>">
                </section>
                <?php submit_button(__('Save All Settings','deerwood-country-access')); ?>
            </form>

            <div id="ca-unsaved-bar" class="ca-unsaved-bar">
                <div><strong><?php esc_html_e('You have unsaved Country Access changes.','deerwood-country-access'); ?></strong> <span><?php esc_html_e('Save them before leaving this page.','deerwood-country-access'); ?></span></div>
                <button type="button" class="button button-primary" id="ca-unsaved-save"><?php esc_html_e('Save Changes','deerwood-country-access'); ?></button>
            </div>

            <div class="ca-grid">
                <section class="ca-card ca-cloudflare-card" id="ca-cloudflare-details">
                    <h2><?php esc_html_e('Cloudflare Edge Protection','deerwood-country-access'); ?></h2>
                    <?php if ($cf->is_connected()) : ?>
                        <p><span class="ca-pill good">● <?php esc_html_e('Connected with Cloudflare','deerwood-country-access'); ?></span></p>
                        <dl class="ca-mini-dl"><div><dt><?php esc_html_e('Zone','deerwood-country-access'); ?></dt><dd><?php echo esc_html($cf->get_zone_name()); ?></dd></div><div><dt><?php esc_html_e('Custom WAF rules in use','deerwood-country-access'); ?></dt><dd><?php echo !empty($cf_rule_status['verified']) ? esc_html((int)$cf_rule_status['rule_count']) : '&mdash;'; ?></dd></div><div><dt><?php esc_html_e('Country Access: Protection','deerwood-country-access'); ?></dt><dd><?php if (empty($cf_rule_status['verified'])) { echo '<span class="ca-muted">' . esc_html__('Unable to verify','deerwood-country-access') . '</span>'; } else { echo (!empty($cf_rule_status['geo']) || !empty($cf_rule_status['repeat'])) ? '<span class="ca-ok">' . esc_html__('Active','deerwood-country-access') . '</span>' : '<span class="ca-muted">' . esc_html__('Not created','deerwood-country-access') . '</span>'; } ?></dd></div><div><dt><?php esc_html_e('SSL Validation Protection','deerwood-country-access'); ?></dt><dd><?php $acme_status = isset($cf_rule_status['acme_status']) ? $cf_rule_status['acme_status'] : 'unknown'; if ($acme_status === 'configured') { echo '<span class="ca-ok">' . esc_html__('Configured','deerwood-country-access') . '</span>'; } elseif ($acme_status === 'needs_sync') { echo '<span class="ca-muted">' . esc_html__('Needs Sync','deerwood-country-access') . '</span>'; } else { echo '<span class="ca-muted">' . esc_html__('Unable to Verify','deerwood-country-access') . '</span>'; } ?></dd></div><div><dt><?php esc_html_e('Managed edge IPs','deerwood-country-access'); ?></dt><dd><?php echo esc_html(count($cf_ips)); ?></dd></div></dl>
                        <?php if (empty($cf_rule_status['verified']) && !empty($cf_rule_status['error'])) : ?><p class="ca-callout"><strong><?php esc_html_e('Cloudflare rule status could not be verified.','deerwood-country-access'); ?></strong><br><?php echo esc_html($cf_rule_status['error']); ?></p><?php endif; ?>
                        <p class="description"><?php esc_html_e('Country Access uses a single managed Cloudflare custom rule for geographic access and repeat-offender protection. The rule is updated in place; unrelated Cloudflare rules are never modified or deleted.','deerwood-country-access'); ?></p>
                        <?php if (!empty($cf_geo_last['message'])) : ?><p class="ca-soft-note"><strong><?php echo !empty($cf_geo_last['ok']) ? '✓ ' : '⚠ '; ?></strong><?php echo esc_html($cf_geo_last['message']); ?></p><?php endif; ?>
                        <?php $deercoac_cf_rules_url = $cf->dashboard_security_rules_url(); ?>
                        <p><a class="button button-primary" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_sync_geo'),'deercoac_cf_sync_geo')); ?>"><?php esc_html_e('Sync protection now','deerwood-country-access'); ?></a> <a class="button" href="<?php echo esc_url($deercoac_cf_rules_url); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e('View rules in Cloudflare ↗','deerwood-country-access'); ?></a></p>
                        <p><a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_test'),'deercoac_cf_test')); ?>"><?php esc_html_e('Test connection','deerwood-country-access'); ?></a> <a class="button" data-deercoac-confirm="Disconnect Cloudflare? Country Access will remove its managed protection rule first, then disconnect. Your other Cloudflare rules will not be affected." href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_disconnect'),'deercoac_cf_disconnect')); ?>"><?php esc_html_e('Disconnect','deerwood-country-access'); ?></a></p>
                    <?php else : ?>
                        <p><?php esc_html_e('Connect your Cloudflare account to stop repeat offenders at the edge before they reach WordPress.','deerwood-country-access'); ?></p>
                        <?php if ($cf->oauth_ready()) : ?>
                            <p><a class="button button-primary button-hero" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_cf_oauth_start'),'deercoac_cf_oauth_start')); ?>"><?php esc_html_e('Authorize in Cloudflare','deerwood-country-access'); ?></a></p>
                            <p class="description"><?php esc_html_e('You will be sent to Cloudflare to choose an account and approve access. No API token or Cloudflare password is entered into WordPress.','deerwood-country-access'); ?></p>
                        <?php else : ?>
                            <p class="ca-callout"><strong><?php esc_html_e('One-click Cloudflare authorization is ready in the plugin, but the publisher OAuth relay has not been configured yet.','deerwood-country-access'); ?></strong><br><?php esc_html_e('Once the publisher relay URL is configured, this becomes a single Authorize in Cloudflare button for every site.','deerwood-country-access'); ?></p>
                        <?php endif; ?>
                    <?php endif; ?>
                </section>
                <section class="ca-card">
                    <h2><?php esc_html_e('Edge-block privacy','deerwood-country-access'); ?></h2>
                    <p><span class="ca-pill good">● <?php esc_html_e('Security IP logging active','deerwood-country-access'); ?></span></p><p><?php esc_html_e('Exact offender IPs are stored locally so Country Access can rate-limit and send repeat offenders to Cloudflare. Detailed logs are automatically removed after the configured retention period.','deerwood-country-access'); ?></p>
                    <p><strong><?php echo esc_html(count($offenders)); ?></strong> <?php esc_html_e('offender IPs seen in the selected window.','deerwood-country-access'); ?></p>
                </section>
            </div>

            <section class="ca-card">
                <div class="ca-section-title"><div><h2><?php esc_html_e('Repeat offenders','deerwood-country-access'); ?></h2><p><?php
                    /* translators: %d: number of days in the repeat-offender reporting window. */
                    echo esc_html(sprintf(__('Aggregated blocked activity from the last %d days.','deerwood-country-access'),(int)$s['offender_days']));
                ?></p></div></div>
                <div class="ca-table-wrap"><table class="widefat striped"><thead><tr><th><?php esc_html_e('IP','deerwood-country-access'); ?></th><th><?php esc_html_e('Country','deerwood-country-access'); ?></th><th><?php esc_html_e('Blocks','deerwood-country-access'); ?></th><th><?php esc_html_e('Login hits','deerwood-country-access'); ?></th><th><?php esc_html_e('XML-RPC hits','deerwood-country-access'); ?></th><th><?php esc_html_e('Last seen','deerwood-country-access'); ?></th><th><?php esc_html_e('Cloudflare','deerwood-country-access'); ?></th></tr></thead><tbody>
                <?php if (!$offenders): ?><tr><td colspan="7"><?php esc_html_e('No repeat offenders yet.','deerwood-country-access'); ?></td></tr><?php else: foreach($offenders as $off): $off_ip=$off['ip_address']; $is_cf=isset($cf_ips[$off_ip]); ?>
                    <tr><td><code><?php echo esc_html($off_ip); ?></code></td><td><?php echo esc_html(isset($countries[$off['country_code']])?$countries[$off['country_code']].' ('.$off['country_code'].')':$off['country_code']); ?></td><td><strong><?php echo esc_html((int)$off['total']); ?></strong></td><td><?php echo esc_html((int)$off['login_hits']); ?></td><td><?php echo esc_html((int)$off['xmlrpc_hits']); ?></td><td><?php echo esc_html(get_date_from_gmt($off['last_seen'],'M j, Y g:i a')); ?></td><td>
                    <?php if ($is_cf): ?><a class="button button-small" href="<?php echo esc_url(wp_nonce_url(add_query_arg(array('action'=>'deercoac_cf_unblock_ip','ip'=>$off_ip),admin_url('admin-post.php')),'deercoac_cf_unblock_ip')); ?>"><?php esc_html_e('Remove edge block','deerwood-country-access'); ?></a>
                    <?php elseif ($cf->is_connected()): ?><a class="button button-small button-primary" data-deercoac-confirm="Block this IP at Cloudflare?" href="<?php echo esc_url(wp_nonce_url(add_query_arg(array('action'=>'deercoac_cf_block_ip','ip'=>$off_ip),admin_url('admin-post.php')),'deercoac_cf_block_ip')); ?>"><?php esc_html_e('Block at Cloudflare','deerwood-country-access'); ?></a>
                    <?php else: ?><span class="description"><?php echo $cf->is_connected() ? esc_html__('Needs full IP','deerwood-country-access') : esc_html__('Connect Cloudflare','deerwood-country-access'); ?></span><?php endif; ?>
                    </td></tr>
                <?php endforeach; endif; ?></tbody></table></div>
            </section>

            <section class="ca-card">
                <div class="ca-section-title"><div><h2><?php esc_html_e('Blocked request log','deerwood-country-access'); ?></h2><p><?php esc_html_e('Recent requests blocked by this plugin.','deerwood-country-access'); ?></p></div><div class="ca-actions"><a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_export_logs'),'deercoac_export_logs')); ?>"><?php esc_html_e('Export CSV','deerwood-country-access'); ?></a> <a class="button" data-deercoac-confirm="Clear all Country Access logs?" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=deercoac_clear_logs'),'deercoac_clear_logs')); ?>"><?php esc_html_e('Clear logs','deerwood-country-access'); ?></a></div></div>
                <div class="ca-stats"><div><strong><?php echo esc_html($stats['today']); ?></strong><span><?php esc_html_e('Today','deerwood-country-access'); ?></span></div><div><strong><?php echo esc_html($stats['seven']); ?></strong><span><?php esc_html_e('Last 7 days','deerwood-country-access'); ?></span></div><div><strong><?php echo esc_html($stats['thirty']); ?></strong><span><?php esc_html_e('Last 30 days','deerwood-country-access'); ?></span></div><div><strong><?php echo esc_html(count($top)); ?></strong><span><?php esc_html_e('Countries blocked','deerwood-country-access'); ?></span></div></div>
                <?php if ($top): ?><p><strong><?php esc_html_e('Top countries:','deerwood-country-access'); ?></strong> <?php $bits=array(); foreach($top as $row){$n=isset($countries[$row['country_code']])?$countries[$row['country_code']]:$row['country_code'];$bits[]=$n.' ('.(int)$row['total'].')';} echo esc_html(implode(', ',$bits)); ?></p><?php endif; ?>
                <?php $blacklisted_ips = array_filter(array_map('trim',preg_split('/\r\n|\r|\n/',(string)$s['ip_blacklist']))); $whitelisted_ips = array_filter(array_map('trim',preg_split('/\r\n|\r|\n/',(string)$s['ip_whitelist']))); ?>
                <div class="ca-table-wrap"><table class="widefat striped"><thead><tr><th><?php esc_html_e('Time','deerwood-country-access'); ?></th><th><?php esc_html_e('Country','deerwood-country-access'); ?></th><th><?php esc_html_e('IP','deerwood-country-access'); ?></th><th><?php esc_html_e('Reason','deerwood-country-access'); ?></th><th><?php esc_html_e('Area','deerwood-country-access'); ?></th><th><?php esc_html_e('Page','deerwood-country-access'); ?></th><th><?php esc_html_e('Detection','deerwood-country-access'); ?></th><th><?php esc_html_e('Action','deerwood-country-access'); ?></th></tr></thead><tbody><?php if(!$recent): ?><tr><td colspan="8"><?php esc_html_e('No blocked requests have been logged yet.','deerwood-country-access'); ?></td></tr><?php else: foreach($recent as $row): $log_ip=trim((string)$row['ip_address']); $is_blacklisted=in_array($log_ip,$blacklisted_ips,true); $is_whitelisted=in_array($log_ip,$whitelisted_ips,true); $is_current_ip=($ip && $log_ip && hash_equals((string)$ip,(string)$log_ip)); ?><tr><td><?php echo esc_html(get_date_from_gmt($row['created_at'],'M j, Y g:i a')); ?></td><td><?php echo esc_html(isset($countries[$row['country_code']])?$countries[$row['country_code']].' ('.$row['country_code'].')':$row['country_code']); ?></td><td><code><?php echo esc_html($log_ip); ?></code></td><td><?php echo esc_html($this->reason_label($row['reason'])); ?></td><td><?php echo esc_html($row['context']); ?></td><td><code><?php echo esc_html($row['request_uri']); ?></code></td><td><?php echo esc_html($row['detection_method']); ?></td><td>
                    <?php if ($is_blacklisted): ?><span class="ca-ok"><?php esc_html_e('✓ Blocked','deerwood-country-access'); ?></span>
                    <?php elseif ($is_whitelisted): ?><span class="description"><?php esc_html_e('Whitelisted','deerwood-country-access'); ?></span>
                    <?php elseif ($is_current_ip): ?><span class="description"><?php esc_html_e('Your IP','deerwood-country-access'); ?></span>
                    <?php elseif (!filter_var($log_ip,FILTER_VALIDATE_IP)): ?><span class="description">—</span>
                    <?php else: $confirm = ($row['context']==='origin_bypass' || $row['reason']==='origin_bypass') ? __('This was detected as an Origin Bypass. Verify the IP before permanently blocking it. Block this IP?','deerwood-country-access') : __('Add this IP to the Country Access blacklist?','deerwood-country-access'); ?><a class="button button-small" data-deercoac-confirm="<?php echo esc_attr($confirm); ?>" href="<?php echo esc_url(wp_nonce_url(add_query_arg(array('action'=>'deercoac_block_logged_ip','ip'=>$log_ip),admin_url('admin-post.php')),'deercoac_block_logged_ip')); ?>"><?php esc_html_e('Block IP','deerwood-country-access'); ?></a><?php endif; ?>
                </td></tr><?php endforeach; endif; ?></tbody></table></div>
            </section>


        </div><?php
    }
    private function reason_label($reason){$map=array('country_blocked'=>'Country blocked','not_allowed'=>'Country not allowed','tor_blocked'=>'Tor blocked','unknown_blocked'=>'Unknown location blocked','rate_limit_triggered'=>'Rate limit triggered','rate_limited'=>'Rate limited');return isset($map[$reason])?$map[$reason]:ucwords(str_replace('_',' ',$reason));}
    private function checkbox($key,$title,$desc,$s){ ?><label class="ca-check-row"><input type="checkbox" name="deercoac_settings[<?php echo esc_attr($key); ?>]" value="1" <?php checked(!empty($s[$key]),1); ?>><span><strong><?php echo esc_html($title); ?></strong><small><?php echo esc_html($desc); ?></small></span></label><?php }
    private function flag($code){ if(strlen($code)!==2)return ''; $a=ord($code[0])-65+0x1F1E6;$b=ord($code[1])-65+0x1F1E6;return html_entity_decode('&#'.$a.';&#'.$b.';',ENT_NOQUOTES,'UTF-8'); }
}
