defmodule LakehouseWeb.SettingsController do
  use LakehouseWeb, :controller

  plug :put_layout, html: {LakehouseWeb.Layouts, :settings}

  alias LakehouseIam.Accounts
  alias LakehouseIam.Apps.{Grants, Tokens}

  def index(conn, _params) do
    flash = Map.get(conn.assigns, :flash)

    pending =
      if Map.get(conn.assigns, :current_user_is_admin, false),
        do: Accounts.list_pending_users(),
        else: []

    connected_apps = Grants.list_for_principal(conn.assigns.principal_id)

    conn
    |> put_resp_header("cache-control", "no-store")
    |> render(:index,
      username: conn.assigns.username,
      profile: LakehouseIam.Repo.get!(LakehouseIam.Schema.Principal, conn.assigns.principal_id),
      current_user_is_admin: Map.get(conn.assigns, :current_user_is_admin, false),
      pending_users: pending,
      registration_settings:
        if(Map.get(conn.assigns, :current_user_is_admin, false),
          do: LakehouseIam.Registration.settings()
        ),
      connected_apps: connected_apps,
      flash_info: flash && Phoenix.Flash.get(flash, :info),
      flash_error: flash && Phoenix.Flash.get(flash, :error)
    )
  end

  def update_registration(conn, params) do
    attrs = %{
      "registration_key" => params["registration_key"],
      "auto_approve" => params["auto_approve"] == "true"
    }

    case LakehouseIam.Registration.update(conn.assigns.username, attrs) do
      {:ok, _} ->
        conn |> put_flash(:info, "Registration settings saved.") |> redirect(to: ~p"/settings")

      {:error, :forbidden} ->
        conn |> send_resp(:forbidden, "Forbidden")

      {:error, _} ->
        conn
        |> put_flash(:error, "Enter a registration key of 1 to 1024 characters.")
        |> redirect(to: ~p"/settings")
    end
  end

  def update_profile(conn, params) do
    case LakehouseIam.Profiles.update(conn.assigns.principal_id, params) do
      {:ok, _} ->
        conn |> put_flash(:info, "Profile updated.") |> redirect(to: ~p"/settings")

      {:error, _} ->
        conn
        |> put_flash(
          :error,
          "Use a full name of up to 120 characters and a PNG, JPEG or WebP picture up to 256 KB."
        )
        |> redirect(to: ~p"/settings")
    end
  end

  def revoke_app(conn, %{"origin" => origin}) do
    case Tokens.revoke_app(conn.assigns.principal_id, origin) do
      :ok ->
        conn
        |> put_flash(:info, "Revoked access for #{origin}.")
        |> redirect(to: ~p"/settings")

      {:error, :not_found} ->
        conn
        |> put_flash(:error, "App not found.")
        |> redirect(to: ~p"/settings")
    end
  end

  def redirect_legacy(conn, _params) do
    redirect(conn, to: ~p"/settings")
  end
end
