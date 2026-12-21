defmodule LakehouseWeb.SettingsHTML do
  use LakehouseWeb, :html

  @release_date Date.utc_today() |> Date.to_iso8601()

  def release_date, do: @release_date
  def app_version, do: Application.spec(:lakehouse_web, :vsn) |> to_string()

  embed_templates "settings_html/*"
end
