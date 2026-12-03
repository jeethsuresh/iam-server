defmodule LakehouseIam.Schema.Principal do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "principals" do
    field :type, Ecto.Enum, values: [:user, :service, :bot, :agent]
    field :username, :string
    field :full_name, :string
    field :picture_key, Ecto.UUID
    field :active, :boolean, default: false
    field :suspended, :boolean, default: false
    field :matrix_locked, :boolean, default: false
    field :matrix_suspended, :boolean, default: false
    field :matrix_deactivated, :boolean, default: false
    field :meta, :map, default: %{}

    has_many :credentials, LakehouseIam.Schema.Credential

    timestamps(type: :utc_datetime_usec)
  end

  def registration_changeset(principal, attrs) do
    principal
    |> cast(attrs, [:type, :username, :active, :meta, :full_name])
    |> update_change(:full_name, fn value ->
      if is_binary(value), do: String.trim(value), else: value
    end)
    |> validate_length(:full_name, max: 120)
    |> validate_change(:full_name, fn :full_name, value ->
      if is_binary(value) and byte_size(value) > 1024, do: [full_name: "is too long"], else: []
    end)
    |> validate_required([:type])
    |> validate_user_fields()
    |> unique_constraint(:username, name: :principals_username_index, message: "already taken")
  end

  defp validate_user_fields(changeset) do
    case get_field(changeset, :type) do
      :user ->
        changeset
        |> validate_required([:username, :full_name])
        |> validate_length(:username, max: 20)

      _ ->
        changeset
    end
  end
end
