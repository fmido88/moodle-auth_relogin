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

namespace auth_relogin\privacy;

use auth_relogin\remember;
use core_privacy\local\metadata\collection;
use core_privacy\local\request\transform;
use core_privacy\local\request\writer;

/**
 * Privacy Subsystem for auth_relogin: the "Keep me logged in" user preference.
 *
 * @package    auth_relogin
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\user_preference_provider {
    /**
     * Describe the stored data.
     *
     * @param collection $collection
     * @return collection
     */
    public static function get_metadata(collection $collection): collection {
        $collection->add_user_preference(
            remember::PREFERENCE,
            'privacy:metadata:preference:' . remember::PREFERENCE
        );
        return $collection;
    }

    /**
     * Export the user preference.
     *
     * @param int $userid
     * @return void
     */
    public static function export_user_preferences(int $userid) {
        $preference = remember::get_user_preference($userid);
        if ($preference !== null) {
            writer::export_user_preference(
                'auth_relogin',
                remember::PREFERENCE,
                transform::yesno($preference),
                get_string('rememberme', 'auth_relogin')
            );
        }
    }
}
