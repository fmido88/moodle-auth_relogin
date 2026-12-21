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
 * Plugin strings are defined here.
 *
 * @package     auth_relogin
 * @category    string
 * @copyright   2023 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license     https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();
$string['anypage'] = 'Also on pages open to guests';
$string['anypage_help'] = 'Users are always logged in again when a page asks them to log in. If enabled, they are also logged in again on pages they could open as a guest, for example courses with guest access or when "Auto-login guests" is on, so they do not keep browsing as a guest.';
$string['cookielifetime'] = 'Cookie lifetime';
$string['cookielifetime_help'] = 'How long the relogin cookie is kept in the browser. The user is only logged in again while their session has not timed out (see the sessiontimeout setting), so a lifetime longer than the session timeout has no extra effect.';
$string['eventuserreloggedin'] = 'User logged in again automatically';
$string['loginpage'] = 'Also on the login page';
$string['loginpage_help'] = 'If enabled, users who open the login page are logged in again and sent on if their session has not expired yet.';
$string['plugin_desc'] = 'Moodle uses session cookies only which will be deleted if the user closed the browser or the browser tab becomes inactive. This plugin aims to store a permanent cookies which store the session id to re-login the user again automatically only if the session hasn\'t timed out yet, so make sure to set the setting sessiontimeout to a proper value';
$string['pluginname'] = 'ReLogin';
$string['privacy:metadata:preference:auth_relogin_remember'] = 'Whether the user wants to be kept logged in. The plugin also keeps a cookie with the session id, and a cookie with the last choice, in the user\'s browser.';
$string['rememberdefault'] = 'Keep users logged in by default';
$string['rememberdefault_help'] = 'Used when a user did not choose: the initial state of the "Keep me logged in" checkbox on a device where it was never used, and logins without the checkbox (for example OAuth 2) of users who have no preference.';
$string['rememberme'] = 'Keep me logged in';
$string['rememberme_help'] = 'Log you in again automatically on a device you logged in from, as long as your session has not expired. Choose "No" on shared or public computers. The checkbox on the login form overrides this for that device.';
$string['remembersitedefault'] = 'Site default ({$a})';
$string['userchoice'] = 'Let users choose';
$string['userchoice_help'] = 'Add a "Keep me logged in" checkbox to login forms (works with any theme, including login forms outside the login page) and a preference page. If disabled, all users are kept logged in.';
$string['userchoicedisabled'] = 'Users cannot choose whether they are kept logged in on this site.';
