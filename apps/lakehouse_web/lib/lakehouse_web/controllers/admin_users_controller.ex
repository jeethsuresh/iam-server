defmodule LakehouseWeb.AdminUsersController do
  use LakehouseWeb, :controller
  alias LakehouseIam.Accounts

  plug :put_layout, html: {LakehouseWeb.Layouts, :users}

  def index(conn, _params) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> render(:index,
      username: conn.assigns.username,
      superadmin: Accounts.superadmin?(conn.assigns.username),
      users: Accounts.list_users_with_admin_roles()
    )
  end

  def admin_role(conn, %{"username" => target, "admin" => admin})
      when is_binary(target) and admin in ["true", "false"] do
    message =
      if admin == "true", do: "Account promoted to admin.", else: "Account demoted to user."

    result(conn, Accounts.set_admin_role(conn.assigns.username, target, admin == "true"), message)
  end

  def admin_role(conn, _params), do: result(conn, {:error, :invalid_role}, nil)

  def suspend(conn, %{"username" => target}) do
    result(conn, Accounts.suspend_user(conn.assigns.username, target), "Account suspended.")
  end

  def delete(conn, %{"username" => target}) do
    result(
      conn,
      LakehouseMatrix.AccountDeletion.delete(conn.assigns.username, target),
      "Account deleted."
    )
  end

  defp result(conn, {:ok, _}, message),
    do: conn |> put_flash(:info, message) |> redirect(to: ~p"/admin/users")

  defp result(conn, {:error, reason}, _) do
    message =
      case reason do
        :not_suspended ->
          "Suspend this account before deleting it."

        :protected_account ->
          "This action is unavailable for your own account or the configured administrator."

        :inactive_account ->
          "Only active accounts can be promoted to admin."

        :invalid_role ->
          "Choose whether this account should be an admin."

        :not_found ->
          "Account not found."

        :forbidden ->
          "Not allowed."

        :storage_unavailable ->
          "Could not remove uploaded files. The account is still suspended; retry deletion."

        _ ->
          "Could not update this account."
      end

    conn |> put_flash(:error, message) |> redirect(to: ~p"/admin/users")
  end
end
