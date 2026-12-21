<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace auth_relogin;

/**
 * Helper for the permanent relogin cookie and the session storage it points to.
 *
 * @package    auth_relogin
 * @copyright  2023 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class cookie {
    /** Default cookie lifetime in seconds (30 days). */
    const DEFAULT_LIFETIME = 30 * DAYSECS;

    /**
     * The name of the relogin cookie, built from the site short name.
     *
     * @return string
     */
    public static function get_name(): string {
        global $SITE;
        $shortname = '';
        if (!empty($SITE->shortname)) {
            // Transliterate to ASCII (drops Arabic and other non-latin characters).
            $translit = @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $SITE->shortname);
            if ($translit === false) {
                $translit = '';
            }
            // Keep a-z, A-Z and 0-9 only, and avoid very long cookie names.
            $shortname = substr(preg_replace('/[^a-zA-Z0-9]/', '', $translit), 0, 50);
        }
        return 'ReLoginMoodle' . $shortname;
    }

    /**
     * The name of the core Moodle session cookie.
     *
     * @return string
     */
    public static function get_session_cookie_name(): string {
        global $CFG;
        return 'MoodleSession' . ($CFG->sessioncookie ?? '');
    }

    /**
     * The configured cookie lifetime in seconds.
     *
     * @return int
     */
    public static function get_lifetime(): int {
        $lifetime = (int)get_config('auth_relogin', 'cookielifetime');
        return $lifetime > 0 ? $lifetime : self::DEFAULT_LIFETIME;
    }

    /**
     * Cookie options matching the ones core uses for the session cookie.
     *
     * @param int $expires
     * @return array
     */
    public static function get_options(int $expires): array {
        global $CFG;
        return [
            'expires'  => $expires,
            'path'     => $CFG->sessioncookiepath ?? '/',
            'domain'   => $CFG->sessioncookiedomain ?? '',
            'secure'   => is_moodle_cookie_secure(),
            // The cookie holds a session id, scripts never need to read it.
            'httponly' => true,
            // Same as core: the mobile app needs None to embed content, otherwise Lax.
            'samesite' => \core_useragent::is_moodle_app() ? 'None' : 'Lax',
        ];
    }

    /**
     * Store the session id in the permanent relogin cookie.
     *
     * @param string $sid
     * @return void
     */
    public static function set(string $sid): void {
        $name = self::get_name();
        self::send($name, $sid, self::get_options(time() + self::get_lifetime()));
        $_COOKIE[$name] = $sid;
    }

    /**
     * Expire the relogin cookie.
     *
     * @return void
     */
    public static function unset(): void {
        $name = self::get_name();
        self::send($name, '', self::get_options(time() - self::DEFAULT_LIFETIME));
        unset($_COOKIE[$name]);
    }

    /**
     * Name of the cookie that remembers the last "Keep me logged in" choice on this device.
     *
     * @return string
     */
    public static function get_choice_name(): string {
        return self::get_name() . 'Choice';
    }

    /**
     * Remember the last "Keep me logged in" choice on this device for one year.
     *
     * @param bool $remember
     * @return void
     */
    public static function set_device_choice(bool $remember): void {
        $name = self::get_choice_name();
        $value = $remember ? '1' : '0';
        self::send($name, $value, self::get_options(time() + YEARSECS));
        $_COOKIE[$name] = $value;
    }

    /**
     * The last "Keep me logged in" choice on this device, null if none.
     *
     * @return bool|null
     */
    public static function get_device_choice(): ?bool {
        $name = self::get_choice_name();
        if (!isset($_COOKIE[$name]) || !in_array($_COOKIE[$name], ['0', '1'], true)) {
            return null;
        }
        return $_COOKIE[$name] === '1';
    }

    /**
     * Send the cookie header if it is still possible.
     *
     * @param string $name
     * @param string $value
     * @param array $options
     * @return void
     */
    protected static function send(string $name, string $value, array $options): void {
        if (headers_sent() || (defined('PHPUNIT_TEST') && PHPUNIT_TEST)) {
            return;
        }
        setcookie($name, $value, $options);
    }

    /**
     * Get the stored session record for a session id from whatever session storage is used.
     *
     * @param string $sid
     * @return \stdClass|null null if there is no session with a user.
     */
    public static function get_session(string $sid): ?\stdClass {
        global $DB;
        if ($sid === '') {
            return null;
        }
        if (method_exists(\core\session\manager::class, 'get_session_by_sid')) {
            // Moodle 4.4+, works for any session handler (database, redis, ...).
            $session = \core\session\manager::get_session_by_sid($sid);
        } else {
            $session = $DB->get_record('sessions', ['sid' => $sid]);
        }
        if (empty($session) || empty($session->userid)) {
            return null;
        }
        return $session;
    }
}
