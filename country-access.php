<?php
/**
 * Plugin Name: Deerwood Country Access
 * Description: Country blocking and intelligent IP protection for WordPress, powered by Cloudflare.
 * Version: 1.1.0
 * Author: Deerwood Media
 * Author URI: https://deerwoodmedia.com/
 * Text Domain: deerwood-country-access
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if (!defined('ABSPATH')) {
    exit;
}

define('DEERCOAC_VERSION', '1.1.0');
define('DEERCOAC_FILE', __FILE__);
define('DEERCOAC_DIR', plugin_dir_path(__FILE__));
define('DEERCOAC_URL', plugin_dir_url(__FILE__));

require_once DEERCOAC_DIR . 'includes/class-country-access-countries.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-detector.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-logger.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-cloudflare.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-rate-limiter.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-rules.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-origin-rules.php';
require_once DEERCOAC_DIR . 'includes/class-country-access-plugin.php';


/**
 * Add a convenient Settings link on the WordPress Plugins screen.
 */
function deercoac_plugin_action_links($links) {
    $settings_url = admin_url('options-general.php?page=deerwood-country-access');
    $settings_link = '<a href="' . esc_url($settings_url) . '">' . esc_html__('Settings', 'deerwood-country-access') . '</a>';
    array_unshift($links, $settings_link);
    return $links;
}
add_filter('plugin_action_links_' . plugin_basename(__FILE__), 'deercoac_plugin_action_links');

register_activation_hook(__FILE__, array('Deercoac_Plugin', 'activate'));

require_once DEERCOAC_DIR . 'includes/class-country-access-ai.php';
Deercoac_AI::init();
Deercoac_Plugin::instance();
register_deactivation_hook(__FILE__, array('Deercoac_AI', 'deactivate'));

register_deactivation_hook(__FILE__, array('Deercoac_Origin_Rules', 'deactivate'));
