<?php
// This file is part of Moodle - https://moodle.org/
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
// along with Moodle.  If not, see <https://www.gnu.org/licenses/>.

/**
 * Authentication class for relogin is defined here.
 *
 * @package     auth_relogin
 * @copyright   2023 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license     https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();
global $CFG;
require_once($CFG->libdir . '/authlib.php');

use auth_relogin\cookie;

/**
 * Authentication class for relogin.
 */
class auth_plugin_relogin extends auth_plugin_base {
    /**
     * Set the properties of the instance.
     */
    public function __construct() {
        $this->authtype = 'relogin';
    }

    /**
     * This plugin never authenticates a username and password.
     *
     * @param string $username The username.
     * @param string $password The password.
     * @return bool Always false.
     */
    public function user_login($username, $password) {
        return false;
    }

    /**
     * Returns true if this authentication plugin can change the user's password.
     *
     * @return bool
     */
    public function can_change_password() {
        return false;
    }

    /**
     * Returns true if this authentication plugin can edit the users'profile.
     *
     * @return bool
     */
    public function can_edit_profile() {
        return false;
    }

    /**
     * Returns true if this authentication plugin is "internal".
     *
     * Internal plugins use password hashes from Moodle user table for authentication.
     *
     * @return bool
     */
    public function is_internal() {
        return false;
    }

    /**
     * Indicates if password hashes should be stored in local moodle database.
     *
     * @return bool True means password hash stored in user table, false means flag 'not_cached' stored there instead.
     */
    public function prevent_local_passwords() {
        return false;
    }

    /**
     * Indicates if moodle should automatically update internal user
     * records with data from external sources using the information
     * from get_userinfo() method.
     *
     * @return bool True means automatically copy data from ext to user table.
     */
    public function is_synchronised_with_external() {
        return false;
    }

    /**
     * Returns true if plugin allows resetting of internal password.
     *
     * @return bool.
     */
    public function can_reset_password() {
        return false;
    }

    /**
     * Returns true if plugin allows signup and user creation.
     *
     * @return bool
     */
    public function can_signup() {
        return false;
    }

    /**
     * Returns true if plugin allows confirming of new users.
     *
     * @return bool
     */
    public function can_confirm() {
        return false;
    }

    /**
     * Returns whether or not this authentication plugin can be manually set
     * for users, for example, when bulk uploading users.
     *
     * @return bool
     */
    public function can_be_manually_set() {
        return false;
    }

    /**
     * Hook for overriding behavior of login page.
     * This method is called from login/index.php page for all enabled auth plugins.
     */
    public function loginpage_hook() {
        global $CFG;
        if (!empty(get_config('auth_relogin', 'loginpage'))) {
            $done = $this->pre_loginpage_hook();
            if ($done) {
                require_once($CFG->dirroot . '/login/lib.php');
                $redirect = core_login_get_return_url();
                redirect(new \moodle_url($redirect));
            }
        }
    }

    /**
     * Hook for overriding behavior before going to the login page.
     *
     * Called from require_login() for all enabled auth plugins: if the browser
     * holds a cookie of a still valid session, the user is logged in again.
     *
     * @return bool true if the user was logged in again.
     */
    public function pre_loginpage_hook() {
        global $SESSION;

        if (isloggedin() && !isguestuser()) {
            return false;
        }

        if (AJAX_SCRIPT || CLI_SCRIPT || WS_SERVER) {
            return false;
        }

        if (!$this->relogin_from_cookies()) {
            return false;
        }

        if (optional_param('sesskey', '', PARAM_RAW) !== '') {
            // The request carries a sesskey of the old session (a submitted form or an action link),
            // it is not valid any more, so go back to the page without it to avoid an invalid sesskey error.
            $url = new moodle_url(!empty($SESSION->wantsurl) ? $SESSION->wantsurl : qualified_me());
            $url->remove_params('sesskey');
            redirect($url);
        }

        return true;
    }

    /**
     * Log the user in again from the relogin or session cookie if possible.
     *
     * This is the work behind pre_loginpage_hook() without the request checks,
     * so it can be called from tests.
     *
     * @return bool true if a user is logged in.
     */
    public function relogin_from_cookies(): bool {
        global $SESSION;

        $found = self::get_user_by_cookies();
        if (empty($found)) {
            return false;
        }
        [$user, $sid] = $found;

        if (!self::can_relogin($user)) {
            return false;
        }

        if (self::logged_out_from_session($user->id, $sid)) {
            debugging('Relogin cookie was not deleted properly after logging out.', DEBUG_DEVELOPER);
            return false;
        }

        if (!empty($SESSION->has_timed_out)) {
            unset($SESSION->has_timed_out);
        }
        // Never carry a multi-factor authentication pass into the new login, MFA must ask again.
        unset($SESSION->tool_mfa_authenticated);

        $user = complete_user_login($user, ['method' => 'auth_relogin']);
        if (empty($user->id) || isguestuser($user)) {
            return false;
        }

        // Logging in creates a new session, so the old one is not needed any more.
        if ($sid !== session_id()) {
            if (method_exists(\core\session\manager::class, 'destroy')) {
                \core\session\manager::destroy($sid);
            } else {
                // Moodle before 4.4.
                \core\session\manager::kill_session($sid);
            }
        }
        \core\session\manager::apply_concurrent_login_limit($user->id, session_id());

        \auth_relogin\event\user_relogged_in::create_from_userid($user->id)->trigger();

        return true;
    }

    /**
     * Check if the user exists in moodle and not guest, suspended or deleted.
     *
     * @param object|bool|null $user
     * @return bool
     */
    public static function is_valid_user($user) {
        if (
            empty($user)
            || empty($user->id)
            || !core_user::is_real_user($user->id, true)
            || isguestuser($user)
            || !empty($user->deleted)
            || !empty($user->suspended)
        ) {
            return false;
        }
        return true;
    }

    /**
     * Check if a valid user is still allowed to be logged in automatically.
     *
     * @param \stdClass $user
     * @return bool
     */
    public static function can_relogin($user): bool {
        if (!self::is_valid_user($user) || empty($user->confirmed)) {
            return false;
        }
        $userauth = empty($user->auth) ? 'manual' : $user->auth;
        if ($userauth === 'nologin' || !is_enabled_auth($userauth)) {
            return false;
        }
        return true;
    }

    /**
     * Check the logs whether the user logged out from that session.
     *
     * The cookie is deleted on logout, this is a second line of defense.
     *
     * @param int $userid
     * @param string $sid
     * @return bool
     */
    public static function logged_out_from_session(int $userid, string $sid): bool {
        $readers = get_log_manager()->get_readers('core\log\sql_reader');
        $reader = array_pop($readers);
        if ($reader === null) {
            return false;
        }

        $params = [
            'userid'   => $userid,
            'objectid' => $userid,
            'action'   => 'loggedout',
            'target'   => 'user',
            'time'     => time() - cookie::get_lifetime(),
        ];
        $where = 'userid = :userid AND objectid = :objectid AND action = :action AND target = :target'
                . ' AND timecreated >= :time';
        $loggedout = $reader->get_events_select($where, $params, 'timecreated DESC', 0, 0);
        foreach ($loggedout as $event) {
            if (isset($event->other['sessionid']) && $event->other['sessionid'] === $sid) {
                return true;
            }
        }
        return false;
    }

    /**
     * Parse the cookies name.
     *
     * @deprecated since 1.4, use \auth_relogin\cookie::get_name()
     * @return string
     */
    public static function get_relogin_cookies_name() {
        return cookie::get_name();
    }

    /**
     * Find a user with a valid session from the relogin cookie or the Moodle session cookie.
     *
     * @return array|null [user object, session id] or null.
     */
    public static function get_user_by_cookies() {
        $sids = [];
        foreach ([cookie::get_name(), cookie::get_session_cookie_name()] as $name) {
            if (!empty($_COOKIE[$name]) && is_string($_COOKIE[$name])) {
                $sids[] = $_COOKIE[$name];
            }
        }

        foreach (array_unique($sids) as $sid) {
            $session = cookie::get_session($sid);
            if ($session === null) {
                // The session does not exist or has no user.
                continue;
            }

            $user = get_complete_user_data('id', $session->userid);
            if (!self::is_valid_user($user)) {
                continue;
            }

            // Double check that the session has not timed out.
            if (!\core\session\manager::session_exists($sid)) {
                continue;
            }
            return [$user, $sid];
        }
        return null;
    }

    /**
     * Post logout hook: delete the relogin cookie so the user is not logged in again.
     *
     * @param stdClass $user clone of USER object before the user session was terminated
     */
    public function postlogout_hook($user) {
        cookie::unset();
    }
}
