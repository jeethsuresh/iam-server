@browser @account_administration
Feature: Administrator registration policy and user accounts
  Scenario: Administrator changes the key and enables immediate activation
    Given the server administrator and an active managed account exist
    When I sign in through the browser as "admin" with password "adminpass"
    And I enable automatic approval with key "browser-rotated-key" in settings
    And I sign out from settings
    And I sign up in the browser as "autoapproved" with full name "Auto Approved" and key "browser-rotated-key"
    Then account "autoapproved" should be active

  Scenario: Administrator must suspend an account before deleting it
    Given the server administrator and an active managed account exist
    When I sign in through the browser as "admin" with password "adminpass"
    And I open user accounts from the sidebar
    Then the managed account cannot yet be deleted
    When I suspend the managed account
    Then the managed account is suspended and can be deleted
    When I cancel deleting the managed account
    Then account "browsermanaged" should still exist
    When I confirm deleting the managed account
    Then the managed account is removed
