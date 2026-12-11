defmodule LakehouseWeb.FeedbackHTML do
  use LakehouseWeb, :html

  def status_label(:pending), do: "Pending review"
  def status_label(:approved), do: "Approved"
  def status_label(:rejected), do: "Declined"

  def size_label(bytes) when rem(bytes, 1_048_576) == 0, do: "#{div(bytes, 1_048_576)} MiB"
  def size_label(bytes) when rem(bytes, 1_024) == 0, do: "#{div(bytes, 1_024)} KiB"
  def size_label(bytes), do: "#{bytes} bytes"

  def timestamp(date), do: Calendar.strftime(date, "%b %-d, %Y at %H:%M UTC")

  embed_templates "feedback_html/*"
end
