defmodule LakehouseIam.Schema.FeedbackReport do
  use Ecto.Schema

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  schema "feedback_reports" do
    belongs_to :reporter, LakehouseIam.Schema.Principal
    belongs_to :reviewer, LakehouseIam.Schema.Principal
    field :origin, :string
    field :app_name, :string
    field :maintainer, :string
    field :description, :string
    field :status, Ecto.Enum, values: [:pending, :approved, :rejected], default: :pending
    field :review_note, :string
    field :reviewed_at, :utc_datetime_usec
    field :room_id, :binary_id
    field :event_id, :string
    field :attachment_event_id, :string
    timestamps(type: :utc_datetime_usec)
  end
end
