defmodule LakehouseWeb.AdminUsersController do
  use LakehouseWeb, :controller
  alias LakehouseIam.Accounts

  plug :put_layout, html: {LakehouseWeb.Layouts, :users}

  def index(conn, _params) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> render(:index, username: conn.assigns.username, users: Accounts.list_users())
  end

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
          "You cannot suspend or delete yourself or the bootstrap administrator."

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
