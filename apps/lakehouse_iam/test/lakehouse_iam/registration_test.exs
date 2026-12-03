defmodule LakehouseIam.RegistrationTest do
  use LakehouseIam.DataCase, async: false
  alias LakehouseIam.{Registration, Schema.RegistrationSettings}

  test "requires the exact key and rejects missing or malformed values" do
    assert :ok = Registration.authorize("test-invitation-key")

    for key <- [nil, "", "wrong", "TEST-INVITATION-KEY", "test-invitation-key ", 1, []] do
      assert {:error, "A valid registration key is required."} = Registration.authorize(key)
    end
  end

  test "an unconfigured key closes public registration" do
    for key <- [nil, ""] do
      Repo.update_all(RegistrationSettings, set: [registration_key: key])
      assert {:error, _} = Registration.authorize("test-invitation-key")
      assert {:error, _} = Registration.authorize("")
    end
  end
end
