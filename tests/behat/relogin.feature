@auth @auth_relogin
Feature: Log users in again from the relogin cookie
  In order to stay logged in after the browser dropped the session cookie
  As a user
  I need to be logged in again automatically while my session is still valid

  Background:
    Given the following "users" exist:
      | username | password | firstname | lastname |
      | student1 | student1 | Student   | One      |
    And the following config values are set as admin:
      | auth       | relogin |
      | forcelogin | 1       |
    And the following config values are set as admin:
      | loginpage | 1 | auth_relogin |
      | anypage   | 1 | auth_relogin |

  Scenario: A user is logged in again when the Moodle session cookie is gone
    Given I log in as "student1"
    And the relogin cookie should be set
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "You are logged in as Student One" in the "page-footer" "region"

  Scenario: A user who logged out is not logged in again
    Given I log in as "student1"
    And I log out
    And the relogin cookie should not be set
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "Log in" in the "region-main" "region"
    And I should not see "You are logged in as Student One"

  Scenario: Nobody is logged in again when the plugin is not enabled
    Given the following config values are set as admin:
      | auth | email |
    And I log in as "student1"
    And the relogin cookie should not be set
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "Log in" in the "region-main" "region"
    And I should not see "You are logged in as Student One"

  Scenario: A user suspended after logging in is not logged in again
    Given I log in as "student1"
    And the relogin cookie should be set
    And the user "student1" is suspended in the database
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "Log in" in the "region-main" "region"
    And I should not see "You are logged in as Student One"

  Scenario: A user is not logged in again when the site default is not to keep users logged in
    Given the following config values are set as admin:
      | rememberdefault | 0 | auth_relogin |
    And I log in as "student1"
    And the relogin cookie should not be set
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "Log in" in the "region-main" "region"
    And I should not see "You are logged in as Student One"

  Scenario: A user who chose not to be kept logged in is not logged in again
    Given I log in as "student1"
    And I visit "/auth/relogin/preferences.php"
    When I set the field "Keep me logged in" to "No"
    And I press "Save changes"
    And I log out
    And I log in as "student1"
    Then the relogin cookie should not be set
    And I delete the Moodle session cookie
    And I am on site homepage
    And I should see "Log in" in the "region-main" "region"
    And I should not see "You are logged in as Student One"

  Scenario: A user who chose to be kept logged in is logged in again even if the site default is no
    Given the following config values are set as admin:
      | rememberdefault | 0 | auth_relogin |
    And I log in as "student1"
    And I visit "/auth/relogin/preferences.php"
    And I set the field "Keep me logged in" to "Yes"
    And I press "Save changes"
    And I log out
    And I log in as "student1"
    And the relogin cookie should be set
    When I delete the Moodle session cookie
    And I am on site homepage
    Then I should see "You are logged in as Student One" in the "page-footer" "region"

  Scenario: Users cannot choose when the setting is off
    Given the following config values are set as admin:
      | userchoice | 0 | auth_relogin |
    And I log in as "student1"
    When I visit "/auth/relogin/preferences.php"
    Then I should see "Users cannot choose whether they are kept logged in on this site."

  @javascript
  Scenario: The login form has a checkbox that is ticked by default and keeps the user logged in
    Given I am on site homepage
    Then the field "Keep me logged in" matches value "1"
    And I set the field "Username" to "student1"
    And I set the field "Password" to "student1"
    And I press "Log in"
    And I should see "You are logged in as Student One" in the "page-footer" "region"
    And the relogin cookie should be set

  @javascript
  Scenario: Unticking the checkbox on the login form means the user is not logged in again
    Given I am on site homepage
    And I set the field "Keep me logged in" to "0"
    And I set the field "Username" to "student1"
    And I set the field "Password" to "student1"
    When I press "Log in"
    Then I should see "You are logged in as Student One" in the "page-footer" "region"
    And the relogin cookie should not be set
    And I delete the Moodle session cookie
    And I am on site homepage
    And I should not see "You are logged in as Student One"
