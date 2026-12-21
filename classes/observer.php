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

/**
 * Observers
 *
 * @package    auth_relogin
 * @copyright  2023 Mo Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace auth_relogin;

use auth_plugin_relogin;

/**
 * Observer class.
 *
 * @package    auth_relogin
 * @copyright  2023 Mo Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class observer {
    /**
     * Save the relogin cookie after any successful login (including oauth2 and
     * others that don't call user_authenticated_hook).
     *
     * @param \core\event\user_loggedin $event
     * @return void
     */
    public static function save_cookies(\core\event\user_loggedin $event) {
        self::handle_login($event, (string)session_id());
    }

    /**
     * Set or clear the relogin cookie for a login in the session with that id.
     *
     * @param \core\event\user_loggedin $event
     * @param string $sid The PHP session id, empty without a browser session.
     * @return void
     */
    public static function handle_login(\core\event\user_loggedin $event, string $sid): void {
        global $CFG;
        require_once($CFG->dirroot . '/auth/relogin/auth.php');

        if (!is_enabled_auth('relogin')) {
            return;
        }

        // Without a browser session (CLI, web services) there is no cookie to set.
        if ($sid === '') {
            return;
        }

        $user = \core_user::get_user($event->userid);
        if (!auth_plugin_relogin::is_valid_user($user)) {
            return;
        }

        $formchoice = remember::get_form_choice();
        if ($formchoice !== null) {
            cookie::set_device_choice($formchoice);
        }

        $other = $event->other;
        $isrelogin = ($other['extrauserinfo']['method'] ?? '') === 'auth_relogin';
        if (!remember::should_remember($user->id, $isrelogin)) {
            cookie::unset();
            return;
        }

        cookie::set($sid);
    }
}
