defmodule LakehouseMatrix.AccountDeletion do
  @moduledoc "Permanent administrator deletion of suspended Gravitas accounts."
  import Ecto.Query
  alias LakehouseIam.{Accounts, ParticipantSets, Repo}
  alias LakehouseMatrix.{ClientStore, DeactivationWorker, Erasure, Identity}
  alias LakehouseMatrix.Schema.{MediaObject, Pdu, RoomMembership}

  def delete(actor, username) when is_binary(actor) and is_binary(username) do
    Repo.transaction(
      fn ->
        # Match Matrix writers' lock order before taking the account row lock.
        ClientStore.lock!()
        account = Accounts.administrative_target!(actor, username)
        unless account.suspended, do: Repo.rollback(:not_suspended)
        user = Identity.user_id(account.username)

        account = account |> Ecto.Changeset.change(matrix_deactivated: true) |> Repo.update!()

        rooms =
          Repo.all(
            from m in RoomMembership,
              where:
                m.principal_id == ^account.id and
                  fragment("?->>'membership'", m.membership_state) in ["join", "invite", "knock"],
              select: m.room_id
          )

        for room <- rooms do
          case DeactivationWorker.leave(account, room) do
            {:ok, _} -> :ok
            _ -> Repo.rollback(:room_departure_failed)
          end
        end

        # Ordinary Matrix erasure archives originals for prior room members.
        # Administrative deletion also prunes canonical payloads and drops those
        # archives with the account. Only signed authorization structure remains.
        Erasure.erase!(account.id)

        for pdu <- Repo.all(from p in Pdu, where: fragment("?->>'sender'", p.pdu) == ^user) do
          version = LakehouseMatrix.Protocol.Graph.room(pdu.local_room_id).version
          pruned = LakehouseMatrix.Protocol.Event.redact(pdu.pdu, version)
          Repo.update_all(from(p in Pdu, where: p.event_id == ^pdu.event_id), set: [pdu: pruned])
        end

        Repo.query!(
          """
          UPDATE room_state s SET content = e.content || jsonb_build_object('_event_id', e.event_id)
          FROM room_events e WHERE e.sender = $1 AND s.room_id = e.room_id
            AND s.content->>'_event_id' = e.event_id
          """,
          [user]
        )

        Repo.delete_all(
          from e in LakehouseIam.Schema.FederatedEntry,
            where: fragment("?->>'username'", e.data) == ^account.username
        )

        Repo.delete_all(from e in "matrix_to_device", where: e.sender == ^user)
        Repo.delete_all(from e in "matrix_key_signatures", where: e.target_user == ^user)

        Repo.delete_all(
          from e in "webrtc_peers", where: e.principal_id == type(^account.id, :binary_id)
        )

        Repo.query!(
          "UPDATE matrix_account_data SET content = content - $1 WHERE type = 'm.direct' AND content ? $1",
          [user]
        )

        for table <- ~w(matrix_ephemeral_events matrix_device_changes matrix_remote_receipts) do
          Repo.delete_all(from e in table, where: e.user_id == ^user)
        end

        # Preserve queued signed leaves and authorization events. Scrub their
        # payloads instead of deleting the deliveries peers need to leave rooms.
        for item <-
              Repo.all(
                from e in "matrix_federation_outbox",
                  where:
                    fragment(
                      "jsonb_path_exists(?, '$.** \\? (@.sender == $sender)', jsonb_build_object('sender', ?::text))",
                      e.payload,
                      ^user
                    ),
                  select: %{id: e.id, event_id: e.event_id, payload: e.payload}
              ) do
          record = item.event_id && Repo.get(Pdu, item.event_id)
          room = record && LakehouseMatrix.Protocol.Graph.room(record.local_room_id)
          payload = prune_payload(item.payload, user, (room && room.version) || "11")

          Repo.update_all(from(e in "matrix_federation_outbox", where: e.id == ^item.id),
            set: [payload: payload]
          )
        end

        Repo.delete_all(
          from e in "matrix_federation_inbox", where: fragment("?->>'sender'", e.pdu) == ^user
        )

        remove_participant_sets!(account.id)

        media = Repo.all(from m in MediaObject, where: m.uploader_id == ^account.id)
        # Delete metadata explicitly: this FK would otherwise just nilify ownership.
        Repo.delete_all(from m in MediaObject, where: m.uploader_id == ^account.id)

        Repo.insert_all(
          "retired_usernames",
          [%{fingerprint: Accounts.username_fingerprint(account.username)}],
          on_conflict: :nothing
        )

        Repo.delete!(account)

        # A failed store removal rolls back the account deletion. Retrying is safe
        # even if earlier files in this batch were already removed.
        store =
          Application.get_env(:lakehouse_matrix, :media_store, LakehouseMatrix.Media.Store.Local)

        for object <- media do
          case store.delete(object.id, []) do
            :ok -> :ok
            {:error, :not_found} -> :ok
            _ -> Repo.rollback(:storage_unavailable)
          end
        end

        :deleted
      end,
      timeout: 120_000
    )
  end

  defp prune_payload(%{"sender" => sender, "type" => _} = event, sender, version),
    do: LakehouseMatrix.Protocol.Event.redact(event, version)

  defp prune_payload(value, sender, version) when is_map(value),
    do: Map.new(value, fn {key, child} -> {key, prune_payload(child, sender, version)} end)

  defp prune_payload(value, sender, version) when is_list(value),
    do: Enum.map(value, &prune_payload(&1, sender, version))

  defp prune_payload(value, _, _), do: value

  defp remove_participant_sets!(id) do
    # The registry is derived data; remove historical sets containing this
    # account and rebuild the affected current groups without its singleton.
    Repo.query!("SELECT pg_advisory_xact_lock(718492671)")
    member = ParticipantSets.principal(id)
    sets = from s in "participant_sets", where: ^member in s.members, select: s.id

    groups =
      Repo.all(
        from g in "group_subgroups",
          where: g.subgroup_id in subquery(sets),
          select: type(g.group_id, :binary_id)
      )

    Repo.delete_all(from g in "group_subgroup_revisions", where: g.subgroup_id in subquery(sets))

    Repo.update_all(from(g in "group_subgroups", where: g.subgroup_id in subquery(sets)),
      set: [subgroup_id: nil]
    )

    Repo.delete_all(from s in "participant_sets", where: ^member in s.members)

    Repo.query!("""
    INSERT INTO participant_set_edges (parent_id, child_id)
    SELECT p.id, c.id FROM participant_sets p JOIN participant_sets c
      ON p.cardinality > c.cardinality AND p.members @> c.members
    WHERE NOT EXISTS (SELECT 1 FROM participant_sets middle
      WHERE p.cardinality > middle.cardinality AND middle.cardinality > c.cardinality
        AND p.members @> middle.members AND middle.members @> c.members)
    ON CONFLICT DO NOTHING
    """)

    for group <- groups, do: LakehouseMatrix.Subgroups.sync!(group)
  end
end
