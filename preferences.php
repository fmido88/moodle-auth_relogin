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
 * "Keep me logged in" user preference page.
 *
 * @package    auth_relogin
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require_once(__DIR__ . '/../../config.php');

use auth_relogin\remember;

require_login(null, false);
if (isguestuser()) {
    throw new \moodle_exception('noguest');
}
$canchoose = is_enabled_auth('relogin') && remember::is_user_choice_enabled();

$url = new moodle_url('/auth/relogin/preferences.php');
$preferencesurl = new moodle_url('/user/preferences.php');
$context = context_user::instance($USER->id);

$PAGE->set_context($context);
$PAGE->set_url($url);
$PAGE->set_pagelayout('admin');
$PAGE->set_title(get_string('rememberme', 'auth_relogin'));
$PAGE->set_heading(fullname($USER));
$PAGE->navbar->add(get_string('preferences'), $preferencesurl);
$PAGE->navbar->add(get_string('rememberme', 'auth_relogin'), $url);

if (!$canchoose) {
    echo $OUTPUT->header();
    echo $OUTPUT->heading(get_string('rememberme', 'auth_relogin'));
    echo $OUTPUT->notification(get_string('userchoicedisabled', 'auth_relogin'), \core\output\notification::NOTIFY_INFO);
    echo $OUTPUT->continue_button($preferencesurl);
    echo $OUTPUT->footer();
    exit;
}

$form = new \auth_relogin\form\preferences($url);
$current = remember::get_user_preference($USER->id);
$form->set_data(['remember' => $current === null ? -1 : (int)$current]);

if ($form->is_cancelled()) {
    redirect($preferencesurl);
} else if ($data = $form->get_data()) {
    $value = (int)$data->remember;
    remember::set_user_preference($USER->id, $value === -1 ? null : (bool)$value);
    redirect($preferencesurl, get_string('changessaved'), null, \core\output\notification::NOTIFY_SUCCESS);
}

echo $OUTPUT->header();
echo $OUTPUT->heading(get_string('rememberme', 'auth_relogin'));
$form->display();
echo $OUTPUT->footer();
