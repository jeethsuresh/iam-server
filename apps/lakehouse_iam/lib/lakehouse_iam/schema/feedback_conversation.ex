defmodule LakehouseIam.Schema.FeedbackConversation do
  use Ecto.Schema

  @primary_key false
  schema "feedback_conversations" do
    field :origin, :string, primary_key: true
    field :maintainer, :string, primary_key: true
    field :room_id, :binary_id
    field :retry_at, :utc_datetime_usec
  end
end
