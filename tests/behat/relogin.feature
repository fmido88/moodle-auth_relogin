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
