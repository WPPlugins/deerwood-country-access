<?php
if (!defined('ABSPATH')) exit;

final class Deercoac_AI {
    const OPTION = 'deercoac_ai_settings';
    public static function training() { return array('GPTBot','Google-Extended','ClaudeBot','anthropic-ai','Claude-Web','Applebot-Extended'); }
    public static function discovery() { return array('Google-CloudVertexBot','OAI-SearchBot','ChatGPT-User','Claude-SearchBot','Claude-User','PerplexityBot','Googlebot','bingbot','Applebot'); }
    public static function bots() { return array_merge(self::training(), self::discovery()); }
    public static function settings() { return wp_parse_args(get_option(self::OPTION, array()), array('enabled'=>0,'blocked'=>self::training())); }
    public static function blocked($http = false) {
        $s = self::settings();
        if (empty($s['enabled'])) return array();
        $bots = array_values(array_intersect(self::bots(), (array)$s['blocked']));
        return $http ? array_values(array_diff($bots,array('Google-Extended','Applebot-Extended'))) : $bots;
    }
    public static function matches($ua, $bot) { return (bool)preg_match('/(?<![a-z0-9_-])'.preg_quote($bot,'/').'(?![a-z0-9_-])/i', $ua); }
    public static function protect() {
        if (PHP_SAPI === 'cli' || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) return;
        $path = isset($_SERVER['REQUEST_URI']) ? wp_parse_url(wp_unslash($_SERVER['REQUEST_URI']), PHP_URL_PATH) : '';
        if ($path === '/robots.txt' || strpos((string)$path,'/.well-known/') === 0) return;
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        foreach (self::blocked(true) as $bot) if (self::matches($ua,$bot)) {
            nocache_headers();
            wp_die(esc_html__('Crawler access is restricted.','deerwood-country-access'), '', array('response'=>403));
        }
    }
    public static function robots($output,$public) {
        // Preserve WordPress visibility directives; AI restrictions are independent.
        $bots = self::blocked();
        if (!$bots) return $output;
        // A separate group can override wildcard restrictions. Disallow everything for selected agents.
        foreach ($bots as $bot) $output .= "\nUser-agent: " . $bot . "\nDisallow: /\n";
        return $output;
    }
    public static function init() {
        add_action('init',array(__CLASS__,'protect'),-1);
        add_action('admin_init',array(__CLASS__,'upgrade'));
        add_action('do_robotstxt',array(__CLASS__,'robots_nocache'),0);
        add_filter('robots_txt',array(__CLASS__,'robots'),PHP_INT_MAX,2);
    }
    public static function robots_nocache() { nocache_headers(); do_action('litespeed_control_set_nocache','Country Access robots.txt'); }
    public static function store_submission() {
        $raw = isset($_POST['deercoac_ai_bots']) && is_array($_POST['deercoac_ai_bots']) ? wp_unslash($_POST['deercoac_ai_bots']) : array();
        $raw = array_filter($raw,'is_string');
        update_option(self::OPTION,array('enabled'=>empty($_POST['deercoac_ai_enabled'])?0:1,'blocked'=>array_values(array_intersect(self::bots(),$raw))),false);
    }
    const START = '# BEGIN Deerwood Country Access AI';
    const END = '# END Deerwood Country Access AI';
    public static function origin_block() {
        $bots = self::blocked(true);
        if (!$bots) return '';
        $pattern = implode('|', array_map(function($bot) { return preg_quote($bot, '/'); }, $bots));
        return implode("\n", array(self::START, '<IfModule mod_rewrite.c>', 'RewriteEngine On',
            'RewriteCond %{REQUEST_URI} !^/robots\\.txt$',
            'RewriteCond %{REQUEST_URI} !^/\\.well-known/',
            'RewriteCond %{HTTP_USER_AGENT} (^|[^a-z0-9_-])(' . $pattern . ')([^a-z0-9_-]|$) [NC]',
            'RewriteRule ^ - [F,L]', '</IfModule>', self::END)) . "\n";
    }
    public static function sync_origin($remove = false) {
        $file = ABSPATH . '.htaccess';
        $wanted = $remove ? '' : self::origin_block();
        if (!$wanted && !is_file($file)) return true;
        if (!is_file($file) || !is_writable($file)) return new WP_Error('ai_origin', 'AI server rules require a writable .htaccess file; PHP fallback may not protect cached pages.');
        $lock = fopen($file . '.deercoac.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX)) return new WP_Error('ai_origin', 'Cannot lock .htaccess');
        try {
            $old = file_get_contents($file);
            if ($old === false) throw new RuntimeException('Cannot read .htaccess');
            $a = substr_count($old,self::START); $b = substr_count($old,self::END);
            if ($a !== $b || $a > 1) throw new RuntimeException('Invalid AI rule markers');
            $base = $old;
            if ($a) {
                $start = strpos($old,self::START); $end = strpos($old,self::END);
                if ($end < $start) throw new RuntimeException('Invalid AI rule order');
                $end += strlen(self::END);
                if (substr($old,$end,2) === "\r\n") $end += 2;
                elseif (substr($old,$end,1) === "\n") $end++;
                $base = substr($old,0,$start) . substr($old,$end);
            }
            $new = $wanted . $base;
            if ($new === $old) return true;
            if (!copy($file,$file.'.deercoac.previous')) throw new RuntimeException('Cannot back up .htaccess');
            $tmp = tempnam(dirname($file),'.deercoac-ai-');
            if (!$tmp) throw new RuntimeException('Cannot create temporary file');
            try {
                if (file_put_contents($tmp,$new) !== strlen($new) || !chmod($tmp,fileperms($file)&0777) || !rename($tmp,$file)) throw new RuntimeException('Cannot replace .htaccess');
            } finally { if (is_file($tmp)) unlink($tmp); }
            return true;
        } catch (Exception $e) { return new WP_Error('ai_origin',$e->getMessage()); }
        finally { flock($lock,LOCK_UN); fclose($lock); }
    }
    public static function reconcile_origin() {
        $result = self::sync_origin();
        update_option('deercoac_ai_origin_status',is_wp_error($result)?$result->get_error_message():'AI server rules synchronized.',false);
        return $result;
    }
    public static function upgrade() {
        if (get_option('deercoac_ai_build') === DEERCOAC_VERSION) return;
        self::reconcile_origin();
        update_option('deercoac_ai_build',DEERCOAC_VERSION,false);
    }
    public static function sync() {
        $origin = self::reconcile_origin();
        do_action('litespeed_purge_url',home_url('/robots.txt'));
        $cf = new Deercoac_Cloudflare();
        if (!$cf->is_connected()) return $origin;
        $result = $cf->sync_ai_rule();
        update_option('deercoac_ai_status',is_wp_error($result)?$result->get_error_message():__('Cloudflare AI rule synchronized.','deerwood-country-access'),false);
        return is_wp_error($result) ? $result : $origin;
    }
    public static function deactivate() {
        self::sync_origin(true);
        delete_option('deercoac_ai_build');
        $cf = new Deercoac_Cloudflare();
        if ($cf->is_connected()) {
            $result = $cf->remove_ai_rule();
            if (is_wp_error($result)) update_option('deercoac_ai_status',$result->get_error_message(),false);
        }
    }
    public static function panel() {
        $s = self::settings(); ?>
        <details class="ca-card" id="deercoac-ai"><summary class="ca-ai-summary"><strong><?php esc_html_e('AI Bot Access Control','deerwood-country-access'); ?></strong> <span id="ca-ai-summary" data-on="<?php esc_attr_e('Enabled','deerwood-country-access'); ?>" data-off="<?php esc_attr_e('Disabled','deerwood-country-access'); ?>" data-count="<?php esc_attr_e('selected for blocking','deerwood-country-access'); ?>"><?php echo esc_html(($s['enabled'] ? __('Enabled','deerwood-country-access') : __('Disabled','deerwood-country-access')) . ' · ' . count(array_intersect(self::bots(), (array)$s['blocked'])) . ' / ' . count(self::bots()) . ' ' . __('selected for blocking','deerwood-country-access')); ?></span></summary>
        <p><?php esc_html_e('Block AI training crawlers while keeping search and discovery available. Independent of country protection. Unchecked bots still follow other security rules.','deerwood-country-access'); ?></p>
        <input type="hidden" name="deercoac_ai_present" value="1">
        <label><input type="checkbox" name="deercoac_ai_enabled" value="1" <?php checked($s['enabled'],1); ?>> <?php esc_html_e('Enable AI bot protection','deerwood-country-access'); ?></label>
        <?php foreach (array(__('AI Training Crawlers','deerwood-country-access')=>self::training(),__('Search & Discovery Crawlers','deerwood-country-access')=>self::discovery()) as $heading=>$bots): ?>
        <h3><?php echo esc_html($heading); ?></h3>
        <?php if ($bots === self::discovery()): ?><p class="ca-callout"><?php esc_html_e('Blocking these crawlers may reduce search and AI discovery visibility. We recommend leaving them unchecked.','deerwood-country-access'); ?></p><?php endif; ?>
        <?php foreach ($bots as $bot): ?><label class="ca-check-row"><input type="checkbox" name="deercoac_ai_bots[]" value="<?php echo esc_attr($bot); ?>" <?php checked(in_array($bot,(array)$s['blocked'],true)); ?>><span><?php echo esc_html($bot); ?> — <?php esc_html_e('Block','deerwood-country-access'); ?><?php if (in_array($bot,array('Google-Extended','Applebot-Extended'),true)) echo ' (robots.txt only)'; ?></span></label><?php endforeach; endforeach; ?>
        <p><?php esc_html_e('Robots.txt directives are voluntary. Existing robots.txt rules, cache, and external bot protection may affect results.','deerwood-country-access'); ?></p>
        <?php if (is_file(ABSPATH.'robots.txt') || (function_exists('get_home_path') && is_file(get_home_path().'robots.txt'))): ?><p class="ca-callout"><?php esc_html_e('Physical robots.txt detected. Add the selected directives manually; WordPress cannot override a static file.','deerwood-country-access'); ?></p><?php endif; ?>
        <?php if ((new Deercoac_Cloudflare())->is_connected()): ?><p><?php echo esc_html(get_option('deercoac_ai_status',__('Save to synchronize the Cloudflare AI rule.','deerwood-country-access'))); ?></p><?php endif; ?>
        <p><?php echo esc_html(get_option('deercoac_ai_origin_status','Save to synchronize server rules.')); ?></p>
        </details><?php
    }
}
