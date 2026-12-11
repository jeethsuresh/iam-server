defmodule LakehouseMatrix.FeedbackConversations do
  @moduledoc "Provision private Matrix conversations for app feedback."
  import Ecto.Query

  alias LakehouseIam.{Accounts, Repo}
  alias LakehouseIam.Apps.FeedbackPolicy
  alias LakehouseIam.Schema.FeedbackConversation
  alias LakehouseMatrix.{ClientRooms, ClientStore, Identity, Matrix, Memberships, State}
  alias LakehouseMatrix.Protocol.{Event, Policy}

  def ensure!(origin, maintainer, app_name) do
    FeedbackPolicy.enqueue!(origin, %{"maintainer" => maintainer})

    conversation = Repo.get_by!(FeedbackConversation, origin: origin, maintainer: maintainer)
    admin = administrator!()
    admin_mxid = Identity.user_id(admin.username)

    room_id =
      if conversation.room_id do
        refresh_invitation!(conversation.room_id, admin, admin_mxid, maintainer)
        conversation.room_id
      else
        create!(conversation, admin, admin_mxid, maintainer, app_name)
      end

    {room_id, admin.id}
  end

  def provision_pending do
    now = DateTime.utc_now()

    Repo.all(
      from c in FeedbackConversation,
        where: is_nil(c.room_id) and (is_nil(c.retry_at) or c.retry_at <= ^now),
        order_by: [asc_nulls_first: c.retry_at, asc: c.origin],
        limit: 20,
        left_join: s in LakehouseIam.Schema.Service,
        on: s.origin == c.origin,
        select: {c.origin, c.maintainer, coalesce(s.name, c.origin)}
    )
    |> Enum.each(fn {origin, maintainer, name} ->
      result =
        Policy.transaction(fn ->
          ClientStore.lock!()
          ensure!(origin, maintainer, name)
        end)

      if match?({:error, _}, result) do
        Repo.update_all(
          from(c in FeedbackConversation,
            where: c.origin == ^origin and c.maintainer == ^maintainer and is_nil(c.room_id)
          ),
          set: [retry_at: DateTime.add(now, 300, :second)]
        )
      end
    end)
  end

  defp refresh_invitation!(_room, _admin, user, user), do: :ok

  defp refresh_invitation!(room, admin, _admin_mxid, maintainer) do
    membership =
      case Identity.parse_user_id(maintainer) do
        {:ok, username} ->
          with {:ok, principal} <- Accounts.fetch_user(username),
               true <- Accounts.active?(principal) do
            Memberships.membership(room, principal.id)
          else
            _ -> Repo.rollback(:maintainer_unavailable)
          end

        :error ->
          get_in(State.get(room, "m.room.member", maintainer) || %{}, ["content", "membership"])
      end

    unless membership in ["join", "invite"] do
      case Matrix.invite(admin.id, Identity.room_id(room), maintainer) do
        {:ok, _} -> :ok
        {:error, reason} -> Repo.rollback(reason)
      end
    end
  end

  defp administrator! do
    username =
      :lakehouse_iam |> Application.fetch_env!(:admin_username) |> Accounts.normalize_username()

    with {:ok, principal} <- Accounts.fetch_user(username),
         true <- Accounts.active?(principal) do
      principal
    else
      _ -> Repo.rollback(:administrator_unavailable)
    end
  end

  defp create!(conversation, admin, admin_mxid, maintainer, app_name) do
    local? = match?({:ok, _}, Identity.parse_user_id(maintainer))

    unless local? or
             (Application.get_env(:lakehouse_matrix, :federation_enabled, false) and
                match?({:ok, _}, Event.user_domain(maintainer))) do
      Repo.rollback(:maintainer_unavailable)
    end

    invites = if maintainer == admin_mxid, do: [], else: [maintainer]

    params = %{
      "name" => "Feedback for " <> String.slice(app_name, 0, 120),
      "topic" => conversation.origin,
      "preset" => "private_chat",
      "visibility" => "private",
      "invite" => invites,
      "creation_content" => %{"m.federate" => not local?},
      "power_level_content_override" => %{"invite" => 100},
      "initial_state" => [
        %{"type" => "m.room.guest_access", "content" => %{"guest_access" => "forbidden"}}
      ]
    }

    case ClientRooms.create(admin.id, params) do
      {:ok, %{"room_id" => room}} ->
        {:ok, id} = Identity.parse_room_id(room)

        with {:ok, username} <- Identity.parse_user_id(maintainer),
             {:ok, peer} <- Accounts.fetch_user(username),
             true <- peer.id != admin.id do
          ClientStore.link_direct(admin.id, peer.id, room)
        end

        conversation |> Ecto.Changeset.change(room_id: id, retry_at: nil) |> Repo.update!()
        id

      {:error, reason} ->
        Repo.rollback(reason)
    end
  end
end
