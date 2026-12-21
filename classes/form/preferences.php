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

namespace auth_relogin\form;

defined('MOODLE_INTERNAL') || die();

require_once($CFG->libdir . '/formslib.php');

use auth_relogin\remember;

/**
 * "Keep me logged in" preference form.
 *
 * @package    auth_relogin
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class preferences extends \moodleform {
    /**
     * Form definition.
     *
     * @return void
     */
    protected function definition() {
        $mform = $this->_form;

        $default = get_string(remember::get_site_default() ? 'yes' : 'no');
        $options = [
            -1 => get_string('remembersitedefault', 'auth_relogin', $default),
            1  => get_string('yes'),
            0  => get_string('no'),
        ];
        $mform->addElement('select', 'remember', get_string('rememberme', 'auth_relogin'), $options);
        $mform->addHelpButton('remember', 'rememberme', 'auth_relogin');
        $mform->setType('remember', PARAM_INT);

        $this->add_action_buttons();
    }
}
