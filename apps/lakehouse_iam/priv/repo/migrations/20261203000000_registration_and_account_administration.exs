defmodule LakehouseIam.Repo.Migrations.RegistrationAndAccountAdministration do
  use Ecto.Migration

  def up do
    create table(:registration_settings, primary_key: false) do
      add(:id, :integer, primary_key: true)
      add(:registration_key, :text)
      add(:auto_approve, :boolean, null: false, default: false)
      timestamps(type: :utc_datetime_usec)
    end

    create(constraint(:registration_settings, :singleton_settings, check: "id = 1"))

    # Prevent a new account from inheriting an old Matrix identity or legacy JWT.
    # Keep only a one-way fingerprint, never the deleted account's profile.
    create table(:retired_usernames, primary_key: false) do
      add(:fingerprint, :binary, primary_key: true)
    end

    alter table(:principals) do
      add(:suspended, :boolean, null: false, default: false)
    end

    create(
      constraint(:principals, :suspended_accounts_inactive, check: "NOT suspended OR NOT active")
    )

    flush()

    # One-time import only. Once migrated, database settings are authoritative,
    # including when the old environment variable changes or disappears.
    Ecto.Adapters.SQL.query!(
      repo(),
      """
      INSERT INTO registration_settings (id, registration_key, auto_approve, inserted_at, updated_at)
      VALUES (1, $1, false, now(), now())
      """,
      [System.get_env("IAM_REGISTRATION_KEY")],
      log: false
    )
  end

  def down do
    drop(constraint(:principals, :suspended_accounts_inactive))
    alter(table(:principals), do: remove(:suspended))
    drop(table(:registration_settings))
    drop(table(:retired_usernames))
  end
end
