defmodule LakehouseMatrix.AccountDeletionTest do
  use LakehouseMatrix.DataCase, async: false
  alias LakehouseIam.{Accounts, Repo}
  alias LakehouseIam.Schema.{Credential, Principal}
  alias LakehouseMatrix.{AccountDeletion, ClientRooms, Fixtures, Identity, Matrix, Media}
  alias LakehouseMatrix.Protocol.{Event, Graph}
  alias LakehouseMatrix.Schema.{MediaObject, RoomEvent}

  defmodule FailingStore do
    def delete(_, _), do: {:error, :storage_unavailable}
  end

  setup do
    old =
      Map.new(
        [:native_event_graph, :signing_key, :signing_key_id],
        &{&1, Application.get_env(:lakehouse_matrix, &1)}
      )

    Application.put_env(:lakehouse_matrix, :native_event_graph, true)

    Application.put_env(
      :lakehouse_matrix,
      :signing_key,
      Base.encode64(<<0::256>>, padding: false)
    )

    Application.put_env(:lakehouse_matrix, :signing_key_id, "ed25519:test")

    on_exit(fn ->
      for {key, value} <- old do
        if is_nil(value),
          do: Application.delete_env(:lakehouse_matrix, key),
          else: Application.put_env(:lakehouse_matrix, key, value)
      end
    end)

    LakehouseIam.Bootstrap.run()
    %{author: Fixtures.user_fixture("deletedauthor"), other: Fixtures.user_fixture("survivor")}
  end

  test "permanent deletion removes account data, uploads and original messages while preserving shared rooms",
       c do
    {:ok, %{"room_id" => ref}} = ClientRooms.create(c.author.id, %{"preset" => "public_chat"})
    {:ok, _} = Matrix.join_room(c.other.id, ref)
    {:ok, room} = Identity.parse_room_id(ref)

    {:ok, event} =
      Graph.send(room, Identity.user_id(c.author.username), "m.room.message", %{
        "msgtype" => "m.text",
        "body" => "Remove this private text"
      })

    {:ok, upload} = Media.upload(c.author.id, "private attachment", filename: "private.txt")
    assert {:ok, _} = Accounts.suspend_user("admin", c.author.username)
    assert {:ok, :deleted} = AccountDeletion.delete("admin", c.author.username)
    refute Repo.get(Principal, c.author.id)

    assert {:error, "username already taken"} =
             Accounts.register_user(c.author.username, "different-password", approve: true)

    refute Repo.exists?(from x in Credential, where: x.principal_id == ^c.author.id)
    refute Repo.get(MediaObject, upload.media_id)
    assert {:error, :not_found} = LakehouseMatrix.Media.Store.Local.get(upload.media_id)
    assert Repo.get_by!(RoomEvent, event_id: event["event_id"]).content == %{}
    pdu = Graph.event(event["event_id"]).pdu
    assert pdu["content"] == %{}
    assert Event.id(pdu, "12") == event["event_id"]

    refute Repo.exists?(
             from a in "matrix_erased_events",
               where: a.principal_id == type(^c.author.id, :binary_id)
           )

    refute Repo.exists?(
             from s in "participant_sets", where: ^("principal:" <> c.author.id) in s.members
           )

    assert {:ok, _} =
             Graph.send(room, Identity.user_id(c.other.username), "m.room.message", %{
               "msgtype" => "m.text",
               "body" => "Room still works"
             })
  end

  test "a failed upload-store cleanup leaves the suspended account available for retry", c do
    {:ok, upload} = Media.upload(c.author.id, "private attachment", filename: "private.txt")
    {:ok, _} = Accounts.suspend_user("admin", c.author.username)
    previous = Application.get_env(:lakehouse_matrix, :media_store)
    Application.put_env(:lakehouse_matrix, :media_store, FailingStore)
    on_exit(fn -> Application.put_env(:lakehouse_matrix, :media_store, previous) end)

    assert {:error, :storage_unavailable} = AccountDeletion.delete("admin", c.author.username)
    assert %{suspended: true} = Repo.get!(Principal, c.author.id)
    assert Repo.get(MediaObject, upload.media_id)
    assert Repo.exists?(from x in Credential, where: x.principal_id == ^c.author.id)
    Application.put_env(:lakehouse_matrix, :media_store, previous)
    assert {:ok, :deleted} = AccountDeletion.delete("admin", c.author.username)
  end
end
