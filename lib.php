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
 * Auth relogin lib.
 *
 * @package     auth_relogin
 * @copyright   2023 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license     https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */


/**
 * Fire up each time require_login() called and re-login valid session.
 * @return void
 */
function auth_relogin_after_require_login() {
    if (!get_config('auth_relogin', 'anypage')) {
        return;
    }
    auth_relogin_apply_login();
}

/**
 * Add the "Keep me logged in" checkbox to login forms (Moodle before 4.4, newer versions use db/hooks.php).
 *
 * @return string
 */
function auth_relogin_before_footer() {
    \auth_relogin\remember::add_checkbox_js();
    return '';
}

/**
 * Add the "Keep me logged in" preference page to the user preferences.
 *
 * @param navigation_node $navigation
 * @param stdClass $user
 * @param context_user $usercontext
 * @param stdClass $course
 * @param context_course $coursecontext
 * @return void
 */
function auth_relogin_extend_navigation_user_settings(
    navigation_node $navigation,
    $user,
    $usercontext,
    $course,
    $coursecontext
) {
    global $USER;
    if (!is_enabled_auth('relogin') || !\auth_relogin\remember::is_user_choice_enabled()) {
        return;
    }
    if ($user->id != $USER->id || isguestuser($user)) {
        return;
    }
    $usernode = $navigation->find('useraccount', navigation_node::TYPE_CONTAINER);
    if (!$usernode) {
        return;
    }
    $usernode->add(
        get_string('rememberme', 'auth_relogin'),
        new moodle_url('/auth/relogin/preferences.php'),
        navigation_node::TYPE_SETTING,
        null,
        'auth_relogin_preferences'
    );
}

/**
 * Definition of the user preferences of this plugin.
 *
 * @return array
 */
function auth_relogin_user_preferences() {
    return \auth_relogin\remember::get_preference_definition();
}

/**
 * Apply re-logging in the user using cookies.
 */
function auth_relogin_apply_login() {
    if (!is_enabled_auth('relogin')) {
        return;
    }

    if (CLI_SCRIPT || AJAX_SCRIPT) {
        return;
    }

    if (!isloggedin() || isguestuser()) {
        $auth = get_auth_plugin('relogin');
        if ($auth->pre_loginpage_hook()) {
            global $SESSION;
            if (!empty($SESSION->wantsurl)) {
                redirect($SESSION->wantsurl);
            }
        }
    }
}
