defmodule LakehouseWeb.AdminUsersTest do
  use LakehouseWeb.ConnCase
  import Ecto.Query
  alias LakehouseIam.{Accounts, IAM, Registration, Repo}
  alias LakehouseIam.Auth.{Sessions, Token}
  alias LakehouseIam.Apps.{Grants, Tokens}
  alias LakehouseMatrix.ClientLogin

  setup do
    LakehouseIam.Fixtures.ensure_rbac!()
    LakehouseIam.Bootstrap.run()
    {:ok, user} = Accounts.register_user("manageduser", "password123", approve: true)
    {:ok, admin} = Accounts.fetch_user("admin")
    %{user: user, admin: admin}
  end

  defp browser(user) do
    {:ok, bundle} = Sessions.issue(user.username, :browser)
    build_conn() |> init_test_session(user_jwt: bundle.token)
  end

  defp set_admin(conn, target, enabled) do
    post(conn, "/web/admin/users/admin-role", %{username: target, admin: to_string(enabled)})
  end

  test "only the superadmin can promote or demote admins from User accounts", c do
    {:ok, other} = Accounts.register_user("otheradmin", "password123", approve: true)
    member_session = browser(c.user)
    superadmin_session = browser(c.admin)

    html = superadmin_session |> get("/admin/users") |> html_response(200)
    assert html =~ "Superadmin"
    assert html =~ "Promote to admin"
    assert member_session |> set_admin(c.user.username, true) |> redirected_to() == "/"

    assert superadmin_session |> set_admin(c.user.username, true) |> redirected_to() ==
             "/admin/users"

    html = member_session |> get("/admin/users") |> html_response(200)
    assert html =~ "Superadmin"
    refute html =~ "/web/admin/users/admin-role"

    conn = member_session |> set_admin(other.username, true)
    assert Phoenix.Flash.get(conn.assigns.flash, :error) == "Not allowed."
    refute Accounts.admin?(other.username)

    assert superadmin_session |> set_admin(other.username, true) |> redirected_to() ==
             "/admin/users"

    conn = member_session |> set_admin(other.username, false)
    assert Phoenix.Flash.get(conn.assigns.flash, :error) == "Not allowed."
    assert Accounts.admin?(other.username)
    assert superadmin_session |> get("/admin/users") |> html_response(200) =~ "Demote to user"

    assert superadmin_session |> set_admin(c.user.username, false) |> redirected_to() ==
             "/admin/users"

    assert member_session |> get("/admin/users") |> redirected_to() == "/"
    assert member_session |> get("/settings") |> html_response(200)
  end

  test "only administrators can view users or change registration policy", c do
    assert browser(c.admin) |> get("/admin/users") |> html_response(200) =~ "manageduser"
    assert browser(c.user) |> get("/admin/users") |> redirected_to() == "/"

    assert browser(c.user)
           |> post("/web/admin/users/suspend", %{username: "admin"})
           |> redirected_to() == "/"

    assert browser(c.user)
           |> post("/web/admin/registration", %{registration_key: "hijack", auto_approve: "true"})
           |> redirected_to() == "/"

    assert Registration.settings().registration_key == "test-invitation-key"
    refute Registration.settings().auto_approve
    page = browser(c.user) |> get("/settings") |> html_response(200)
    refute page =~ "test-invitation-key"
    refute page =~ ~s(href="/admin/users")
  end

  test "admin key rotation and auto-approval affect browser and API registrations", c do
    assert browser(c.admin)
           |> post("/web/admin/registration", %{
             registration_key: "new-invitation-key",
             auto_approve: "true"
           })
           |> redirected_to() == "/settings"

    assert {:error, _} = Registration.authorize("test-invitation-key")

    for {username, path} <- [{"jsonapproved", "/register"}, {"webapproved", "/web/register"}] do
      conn =
        post(build_conn(), path, %{
          username: username,
          password: "password123",
          full_name: "New User",
          registration_key: "new-invitation-key"
        })

      if path == "/register",
        do: assert(json_response(conn, 200)["message"] =~ "active"),
        else: assert(redirected_to(conn) == "/")

      assert {:ok, %{active: true}} = Accounts.fetch_user(username)

      assert IAM.roles_for(Repo.get_by!(LakehouseIam.Schema.Principal, username: username).id) !=
               []
    end

    assert browser(c.admin)
           |> post("/web/admin/registration", %{registration_key: "new-invitation-key"})
           |> redirected_to() == "/settings"

    refute Registration.settings().auto_approve

    assert {:ok, %{active: false}} =
             LakehouseWeb.IamAuth.register(
               "pendingagain",
               "password123",
               "new-invitation-key",
               "Pending Again"
             )
  end

  test "invalid keys do not overwrite saved settings", c do
    assert browser(c.admin)
           |> post("/web/admin/registration", %{registration_key: "", auto_approve: "true"})
           |> redirected_to() == "/settings"

    assert Registration.settings().registration_key == "test-invitation-key"
    refute Registration.settings().auto_approve
  end

  test "delete is disabled until suspension and direct posts cannot bypass the rule", c do
    html = browser(c.admin) |> get("/admin/users") |> html_response(200)

    [delete] =
      Floki.parse_document!(html)
      |> Floki.find(
        ~s([data-username="manageduser"] form[action="/web/admin/users/delete"] button)
      )

    assert Floki.attribute(delete, "disabled") != []
    conn = browser(c.admin) |> post("/web/admin/users/delete", %{username: c.user.username})
    assert redirected_to(conn) == "/admin/users"
    assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Suspend"
    assert Accounts.user_exists?(c.user.username)
  end

  test "suspension revokes existing sessions and cannot be bypassed by approval", c do
    {:ok, bundle} = Sessions.issue(c.user.username, :api)
    {:ok, grant} = Grants.upsert(c.user.id, "https://app.example", ["profile.name"], :all, [])
    {:ok, app} = Tokens.issue(grant)
    {:ok, matrix} = ClientLogin.open(c.user, %{"refresh_token" => true})
    assert {:ok, _} = Token.verify(bundle.token)

    assert browser(c.admin)
           |> post("/web/admin/users/suspend", %{username: c.user.username})
           |> redirected_to() == "/admin/users"

    assert {:ok, %{active: false, suspended: true}} = Accounts.fetch_user(c.user.username)
    assert :error = Token.verify(bundle.token)
    assert {:error, _} = Sessions.rotate(bundle.refresh_token, :api)
    assert {:error, _} = Tokens.verify_access(app.access_token)
    assert {:error, _} = Tokens.refresh(app.refresh_token)
    assert :error = ClientLogin.authenticate(matrix["access_token"])
    assert {:error, _} = ClientLogin.refresh(matrix["refresh_token"])

    assert :error =
             LakehouseWeb.UserSocket.connect(
               %{"token" => Token.issue(c.user.username)},
               %Phoenix.Socket{},
               %{}
             )

    assert {:error, _, _} = LakehouseWeb.IamAuth.standard_login(c.user.username, "password123")
    assert {:error, :not_found} = Accounts.approve_user("admin", c.user.username)
    refute Enum.any?(Accounts.list_pending_users(), &(&1.id == c.user.id))
    html = browser(c.admin) |> get("/admin/users") |> html_response(200)

    [delete] =
      Floki.parse_document!(html)
      |> Floki.find(
        ~s([data-username="manageduser"] form[action="/web/admin/users/delete"] button)
      )

    assert Floki.attribute(delete, "disabled") == []

    assert browser(c.admin)
           |> post("/web/admin/users/delete", %{username: c.user.username})
           |> redirected_to() == "/admin/users"

    refute Accounts.user_exists?(c.user.username)

    refute Repo.exists?(
             from s in LakehouseIam.Schema.Session, where: s.principal_id == ^c.user.id
           )
  end

  test "administrators cannot suspend themselves or the bootstrap administrator", c do
    assert {:ok, _} = IAM.assign_role(c.user.id, "admin")
    assert {:error, :protected_account} = Accounts.suspend_user(c.user.username, c.user.username)
    assert {:error, :protected_account} = Accounts.suspend_user(c.user.username, "admin")
    assert {:ok, %{active: true}} = Accounts.fetch_user("admin")
  end
end
