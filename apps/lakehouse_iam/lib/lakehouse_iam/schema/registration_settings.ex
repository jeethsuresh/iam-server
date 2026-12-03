defmodule LakehouseIam.Schema.RegistrationSettings do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :integer, autogenerate: false}
  schema "registration_settings" do
    field :registration_key, :string, redact: true
    field :auto_approve, :boolean, default: false
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(settings, attrs) do
    settings
    |> cast(attrs, [:registration_key, :auto_approve], empty_values: [])
    |> validate_required([:registration_key, :auto_approve])
    |> validate_length(:registration_key, min: 1, max: 1024)
  end
end
