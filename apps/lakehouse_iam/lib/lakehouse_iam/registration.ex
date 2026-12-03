defmodule LakehouseIam.Registration do
  @moduledoc "Database-backed invitation and automatic approval policy."
  alias LakehouseIam.{Accounts, Repo}
  alias LakehouseIam.Schema.RegistrationSettings

  def settings, do: Repo.get!(RegistrationSettings, 1)

  def update(actor, attrs) do
    if Accounts.admin?(actor) do
      settings() |> RegistrationSettings.changeset(attrs) |> Repo.update(log: false)
    else
      {:error, :forbidden}
    end
  end

  # Read the key and approval flag together so a signup always uses one policy.
  def policy(provided) do
    settings = settings()
    expected = settings.registration_key

    if is_binary(expected) and expected != "" and is_binary(provided) and
         :crypto.hash_equals(:crypto.hash(:sha256, expected), :crypto.hash(:sha256, provided)) do
      {:ok, settings.auto_approve}
    else
      {:error, "A valid registration key is required."}
    end
  end

  @spec authorize(term()) :: :ok | {:error, String.t()}
  def authorize(provided) do
    case policy(provided) do
      {:ok, _} -> :ok
      error -> error
    end
  end
end
