defmodule LakehouseIam.Schema.FeedbackAttachment do
  use Ecto.Schema

  @primary_key {:report_id, :binary_id, autogenerate: false}
  schema "feedback_attachments" do
    field :kind, :string
    field :filename, :string
    field :content_type, :string
    field :byte_size, :integer
    field :body, :binary
  end
end
