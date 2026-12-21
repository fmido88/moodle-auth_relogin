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
 * Decides whether a user wants to be logged in again automatically ("Keep me logged in").
 *
 * Order: the checkbox on the submitted login form, then the last choice made on this
 * device, then the user preference, then the site default.
 *
 * @package    auth_relogin
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class remember {
    /** User preference name, '1' keep logged in, '0' don't, missing means site default. */
    const PREFERENCE = 'auth_relogin_remember';

    /** Name of the checkbox added to login forms. */
    const FIELD = 'relogin_remember';

    /** Hidden field telling that the checkbox was shown on the submitted form. */
    const FIELD_SHOWN = 'relogin_remember_shown';

    /**
     * Whether users may choose (checkbox and preference), otherwise everybody is kept logged in.
     *
     * @return bool
     */
    public static function is_user_choice_enabled(): bool {
        $value = get_config('auth_relogin', 'userchoice');
        return $value === false || !empty($value);
    }

    /**
     * The site default for users who did not choose.
     *
     * @return bool
     */
    public static function get_site_default(): bool {
        $value = get_config('auth_relogin', 'rememberdefault');
        return $value === false || !empty($value);
    }

    /**
     * The user preference, null if the user did not set it.
     *
     * @param int $userid
     * @return bool|null
     */
    public static function get_user_preference(int $userid): ?bool {
        $value = get_user_preferences(self::PREFERENCE, null, $userid);
        if ($value === null || $value === '') {
            return null;
        }
        return !empty($value);
    }

    /**
     * Set or clear (null) the user preference.
     *
     * @param int $userid
     * @param bool|null $remember
     * @return void
     */
    public static function set_user_preference(int $userid, ?bool $remember): void {
        if ($remember === null) {
            unset_user_preference(self::PREFERENCE, $userid);
        } else {
            set_user_preference(self::PREFERENCE, $remember ? 1 : 0, $userid);
        }
    }

    /**
     * The choice made on the submitted login form, null if the form had no checkbox.
     *
     * @return bool|null
     */
    public static function get_form_choice(): ?bool {
        // Login forms are posted, a link must not be able to make the choice.
        $shown = $_POST[self::FIELD_SHOWN] ?? '';
        if (!is_string($shown) || !clean_param($shown, PARAM_BOOL)) {
            return null;
        }
        $checked = $_POST[self::FIELD] ?? '';
        return is_string($checked) && (bool)clean_param($checked, PARAM_BOOL);
    }

    /**
     * Whether the user should get the relogin cookie on this login.
     *
     * @param int $userid
     * @param bool $isrelogin true if this login was done by this plugin from an existing cookie.
     * @return bool
     */
    public static function should_remember(int $userid, bool $isrelogin = false): bool {
        if (!self::is_user_choice_enabled() || $isrelogin) {
            // A relogin means the user already chose to be kept logged in on this device.
            return true;
        }
        $formchoice = self::get_form_choice();
        if ($formchoice !== null) {
            return $formchoice;
        }
        $devicechoice = cookie::get_device_choice();
        if ($devicechoice !== null) {
            return $devicechoice;
        }
        $preference = self::get_user_preference($userid);
        if ($preference !== null) {
            return $preference;
        }
        return self::get_site_default();
    }

    /**
     * Whether the checkbox should be ticked when the login form is shown on this device.
     *
     * @return bool
     */
    public static function is_checked_by_default(): bool {
        $devicechoice = cookie::get_device_choice();
        if ($devicechoice !== null) {
            return $devicechoice;
        }
        return self::get_site_default();
    }

    /**
     * Add the checkbox to login forms on the current page when needed.
     *
     * @return void
     */
    public static function add_checkbox_js(): void {
        global $PAGE;
        if (during_initial_install() || !is_enabled_auth('relogin') || !self::is_user_choice_enabled()) {
            return;
        }
        if (AJAX_SCRIPT || (CLI_SCRIPT && !PHPUNIT_TEST) || WS_SERVER || (isloggedin() && !isguestuser())) {
            return;
        }
        $PAGE->requires->js_call_amd('auth_relogin/remember', 'init', [[
            'label'      => get_string('rememberme', 'auth_relogin'),
            'checked'    => self::is_checked_by_default(),
            'field'      => self::FIELD,
            'fieldshown' => self::FIELD_SHOWN,
        ]]);
    }

    /**
     * Definition of the user preference for core_user::get_property_definition() and web services.
     *
     * @return array
     */
    public static function get_preference_definition(): array {
        return [
            self::PREFERENCE => [
                'type' => PARAM_INT,
                'null' => NULL_ALLOWED,
                'default' => null,
                'choices' => [0, 1],
                'permissioncallback' => function ($user, $preferencename) {
                    global $USER;
                    return $user->id == $USER->id && !isguestuser($user);
                },
            ],
        ];
    }
}
