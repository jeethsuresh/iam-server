defmodule LakehouseWeb.Bdd.AdminUsersSteps do
  use Cucumber.StepDefinition
  import ExUnit.Assertions
  import Wallaby.Browser
  alias Wallaby.Query
  alias LakehouseIam.Accounts

  step "the server administrator and an active managed account exist", _context do
    LakehouseIam.Bootstrap.run()
    {:ok, _} = Accounts.register_user("browsermanaged", "password123", approve: true)
    :ok
  end

  step "I enable automatic approval with key {string} in settings", %{args: [key]} = context do
    session =
      context.session
      |> visit("/settings")
      |> fill_in(Query.text_field("Registration key"), with: key)
      |> set_value(Query.checkbox("Auto-approve anyone with the registration key"), :selected)
      |> click(Query.button("Save registration settings"))

    assert_has(session, Query.css(".flash--info", text: "Registration settings saved."))
    {:ok, Map.put(context, :session, session)}
  end

  step "I sign out from settings", context do
    session =
      context.session
      |> click(Query.css(".settings-section form[action='/web/logout'] button[type='submit']"))

    {:ok, Map.put(context, :session, session)}
  end

  step "account {string} should be active", %{args: [username]} do
    assert {:ok, %{active: true}} = Accounts.fetch_user(username)
    :ok
  end

  step "I open user accounts from the sidebar", context do
    session = context.session |> click(Query.link("User accounts"))
    assert_has(session, Query.css("h1", text: "User accounts"))
    {:ok, Map.put(context, :session, session)}
  end

  step "the managed account cannot yet be deleted", context do
    assert_has(
      context.session,
      Query.css(~s([data-username="browsermanaged"] button[disabled]), text: "Delete")
    )

    :ok
  end

  step "I suspend the managed account", context do
    find(context.session, Query.css(~s([data-username="browsermanaged"])), fn row ->
      click(row, Query.button("Suspend"))
    end)

    assert_has(context.session, Query.css(".flash--info", text: "Account suspended."))
    :ok
  end

  step "the managed account is suspended and can be deleted", context do
    assert_has(
      context.session,
      Query.css(~s([data-username="browsermanaged"] .user-account__status), text: "Suspended")
    )

    assert_has(
      context.session,
      Query.css(~s|[data-username="browsermanaged"] button:not([disabled])|, text: "Delete")
    )

    :ok
  end

  step "I cancel deleting the managed account", context do
    dismiss_confirm(context.session, fn session ->
      find(session, Query.css(~s([data-username="browsermanaged"])), fn row ->
        click(row, Query.button("Delete"))
      end)
    end)

    :ok
  end

  step "account {string} should still exist", %{args: [username]} do
    assert {:ok, _} = Accounts.fetch_user(username)
    :ok
  end

  step "I confirm deleting the managed account", context do
    accept_confirm(context.session, fn session ->
      find(session, Query.css(~s([data-username="browsermanaged"])), fn row ->
        click(row, Query.button("Delete"))
      end)
    end)

    :ok
  end

  step "the managed account is removed", context do
    assert_has(context.session, Query.css(".flash--info", text: "Account deleted."))
    assert :error = Accounts.fetch_user("browsermanaged")
    :ok
  end
end
