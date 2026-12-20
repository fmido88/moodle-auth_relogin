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

// NOTE: no MOODLE_INTERNAL test here, this file may be required by behat before including config.php.

require_once(__DIR__ . '/../../../../lib/behat/behat_base.php');

use Behat\Mink\Exception\ExpectationException;

/**
 * Behat steps for the auth_relogin plugin.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class behat_auth_relogin extends behat_base {

    /**
     * Delete the Moodle session cookie from the browser, as if the browser was closed.
     *
     * @Given /^I delete the Moodle session cookie$/
     */
    public function i_delete_the_moodle_session_cookie() {
        $this->getSession()->setCookie(\auth_relogin\cookie::get_session_cookie_name(), null);
    }

    /**
     * Delete the permanent relogin cookie from the browser.
     *
     * @Given /^I delete the relogin cookie$/
     */
    public function i_delete_the_relogin_cookie() {
        $this->getSession()->setCookie(\auth_relogin\cookie::get_name(), null);
    }

    /**
     * Check that the browser holds, or does not hold, the relogin cookie.
     *
     * @Then /^the relogin cookie should (not )?be set$/
     * @param string $not Not empty if the cookie must not be there.
     * @throws ExpectationException
     */
    public function the_relogin_cookie_should_be_set($not = '') {
        $name = \auth_relogin\cookie::get_name();
        $value = $this->getSession()->getCookie($name);
        $isset = ($value !== null && $value !== '');

        if (trim((string) $not) === '' && !$isset) {
            throw new ExpectationException("The cookie '{$name}' is not set but it should be.", $this->getSession());
        }
        if (trim((string) $not) !== '' && $isset) {
            throw new ExpectationException("The cookie '{$name}' is set but it should not be.", $this->getSession());
        }
    }

    /**
     * Suspend a user directly in the database, without touching the browser session.
     *
     * @Given /^the user "(?P<username_string>(?:[^"]|\\")*)" is suspended in the database$/
     * @param string $username
     * @throws ExpectationException
     */
    public function the_user_is_suspended_in_the_database($username) {
        global $DB;

        if (!$DB->record_exists('user', ['username' => $username])) {
            throw new ExpectationException("The user '{$username}' does not exist.", $this->getSession());
        }
        $DB->set_field('user', 'suspended', 1, ['username' => $username]);
    }
}
