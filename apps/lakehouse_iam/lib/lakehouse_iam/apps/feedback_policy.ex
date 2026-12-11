defmodule LakehouseIam.Apps.FeedbackPolicy do
  @moduledoc "Feedback destinations and attachment limits supplied with app consent."
  import Ecto.Query

  alias LakehouseIam.{Identifier, Repo}
  alias LakehouseIam.Schema.FeedbackConversation

  @max_attachment_bytes 32 * 1024 * 1024
  @kinds ~w(image video file)

  def max_attachment_bytes, do: @max_attachment_bytes

  # An existing integration can keep using its migrated policy until it sends one.
  def for_registration(nil, origin) do
    case legacy(origin) do
      nil -> {:error, "feedback.maintainer is required for app registration"}
      policy -> {:ok, policy}
    end
  end

  def for_registration(%{"maintainer" => maintainer} = attrs, _origin) do
    with true <- valid_maintainer?(maintainer),
         {:ok, limits} <- validate_limits(Map.get(attrs, "attachments", %{})) do
      {:ok, %{"maintainer" => maintainer, "attachments" => limits}}
    else
      false -> {:error, "feedback.maintainer must be a Matrix ID such as @maintainer:example.org"}
      {:error, _} = error -> error
    end
  end

  def for_registration(_, _), do: {:error, "feedback.maintainer is required for app registration"}

  def for_grant(%{feedback_policy: nil, app_origin: origin}), do: legacy(origin)
  def for_grant(grant), do: grant.feedback_policy

  def legacy(origin) do
    Repo.one(from a in "feedback_legacy_apps", where: a.origin == ^origin, select: a.policy)
  end

  def enqueue!(origin, %{"maintainer" => maintainer}) do
    Repo.insert!(%FeedbackConversation{origin: origin, maintainer: maintainer},
      on_conflict: :nothing,
      conflict_target: [:origin, :maintainer]
    )

    :ok
  end

  def enqueue!(_, nil), do: :ok

  defp valid_maintainer?(user) when is_binary(user) and byte_size(user) <= 255 do
    case String.split(user, ":", parts: 2) do
      ["@" <> localpart, domain] ->
        Regex.match?(~r/\A[a-z0-9._=+\/-]+\z/, localpart) and Identifier.valid_domain?(domain)

      _ ->
        false
    end
  end

  defp valid_maintainer?(_), do: false

  defp validate_limits(limits) when is_map(limits) do
    Enum.reduce_while(limits, {:ok, %{}}, fn {kind, value}, {:ok, acc} ->
      with true <- kind in @kinds,
           {bytes, ""} <- parse_limit(value),
           true <- bytes in 1..@max_attachment_bytes do
        {:cont, {:ok, Map.put(acc, kind, bytes)}}
      else
        _ -> {:halt, invalid_limits()}
      end
    end)
  end

  defp validate_limits(_), do: invalid_limits()
  defp parse_limit(value) when is_integer(value), do: {value, ""}

  defp parse_limit(value) when is_binary(value) and byte_size(value) <= 8,
    do: Integer.parse(value)

  defp parse_limit(_), do: :error

  defp invalid_limits do
    {:error,
     "feedback.attachments must map image, video or file to a byte limit from 1 to #{@max_attachment_bytes}"}
  end
end
