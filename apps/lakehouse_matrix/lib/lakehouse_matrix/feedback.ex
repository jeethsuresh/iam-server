defmodule LakehouseMatrix.Feedback do
  @moduledoc "Account-scoped feedback intake, moderation, and Matrix delivery."
  import Ecto.Query

  alias LakehouseIam.{Accounts, Repo}
  alias LakehouseIam.Apps.FeedbackPolicy
  alias LakehouseIam.Schema.{AppGrant, FeedbackAttachment, FeedbackReport, Service}
  alias LakehouseMatrix.{ClientRooms, ClientStore, FeedbackConversations, Identity, Media}
  alias LakehouseMatrix.Protocol.Policy

  @page_size 25
  @max_description 8_000
  @event_key "cool.gravitas.feedback.v1"

  def max_description, do: @max_description

  def connected_apps(principal) do
    Repo.all(
      from g in AppGrant,
        where: g.principal_id == ^principal,
        left_join: s in Service,
        on: s.origin == g.app_origin,
        order_by: [asc: coalesce(s.name, g.app_origin)],
        select: {g, s.name}
    )
    |> Enum.flat_map(fn {grant, name} ->
      case FeedbackPolicy.for_grant(grant) do
        nil -> []
        policy -> [%{origin: grant.app_origin, name: name || grant.app_origin, policy: policy}]
      end
    end)
  end

  def reports(principal, page) do
    from(r in FeedbackReport, where: r.reporter_id == ^principal)
    |> list(page)
  end

  def review_queue(actor, status, page) do
    with :ok <- authorize(actor) do
      {:ok, list(from(r in FeedbackReport, where: r.status == ^status), page)}
    end
  end

  def review_detail(actor, id) do
    with :ok <- authorize(actor),
         {:ok, id} <- Ecto.UUID.cast(id),
         %FeedbackReport{} = report <- Repo.get(FeedbackReport, id) do
      {:ok, {Repo.preload(report, [:reporter, :reviewer]), attachment_info(id)}}
    else
      {:error, :forbidden} = error -> error
      _ -> {:error, :not_found}
    end
  end

  def submit(principal, origin, description, kind, upload)
      when is_binary(origin) and is_binary(description) do
    description = String.trim(description)

    with :ok <- validate_description(description) do
      Repo.transaction(fn ->
        grant =
          Repo.one(
            from g in AppGrant,
              where: g.principal_id == ^principal and g.app_origin == ^origin,
              lock: "FOR SHARE"
          ) || Repo.rollback(:app_not_connected)

        policy = FeedbackPolicy.for_grant(grant) || Repo.rollback(:app_not_connected)
        attachment = unwrap!(read_upload(kind, upload, policy["attachments"]))

        name =
          Repo.one(from s in Service, where: s.origin == ^origin, select: s.name) || origin

        report =
          Repo.insert!(%FeedbackReport{
            reporter_id: principal,
            origin: origin,
            app_name: name,
            maintainer: policy["maintainer"],
            description: description
          })

        if attachment do
          Repo.insert!(struct!(FeedbackAttachment, Map.put(attachment, :report_id, report.id)))
        end

        report
      end)
    end
  end

  def submit(_, _, _, _, _), do: {:error, :invalid_description}

  def moderate(actor, id, action, note) when action in [:note, :approve, :reject] do
    with :ok <- authorize(actor),
         {:ok, id} <- Ecto.UUID.cast(id),
         {:ok, note} <- validate_note(note) do
      Policy.transaction(fn ->
        ClientStore.lock!()

        report =
          Repo.one(from r in FeedbackReport, where: r.id == ^id, lock: "FOR UPDATE") ||
            Repo.rollback(:not_found)

        case {action, report.status} do
          {:approve, :approved} -> report
          {:reject, :rejected} -> report
          {_, status} when status != :pending -> Repo.rollback(:already_reviewed)
          {:note, :pending} -> update!(report, review_note: note)
          {:reject, :pending} -> finish(report, actor, note, status: :rejected)
          {:approve, :pending} -> deliver!(report, actor, note)
        end
      end)
    else
      :error -> {:error, :not_found}
      error -> error
    end
  end

  def attachment(actor, id) do
    with {:ok, id} <- Ecto.UUID.cast(id),
         %FeedbackReport{} = report <- Repo.get(FeedbackReport, id),
         true <- report.reporter_id == actor.id or authorize(actor) == :ok do
      asset(id)
    else
      _ -> {:error, :not_found}
    end
  end

  # Matrix serves approved attachments only to a reader of the original event.
  def matrix_attachment(id, {:principal, principal}) when is_binary(principal) do
    with %FeedbackReport{} = report <- approved_attachment_report(id),
         {:ok, event} <- ClientRooms.event(principal, report.room_id, report.attachment_event_id),
         true <- readable_asset?(event, id) do
      asset(id)
    else
      _ -> {:error, :not_found}
    end
  end

  def matrix_attachment(id, {:server, server}) when is_binary(server) do
    alias LakehouseMatrix.Federation.RoomAccess
    alias LakehouseMatrix.Protocol.{Event, Graph}

    with %FeedbackReport{} = report <- approved_attachment_report(id),
         {:ok, ^server} <- Event.user_domain(report.maintainer),
         metadata when not is_nil(metadata) <- Graph.room(report.room_id),
         true <- RoomAccess.allowed?(metadata, server),
         true <- RoomAccess.visible_event?(metadata, server, report.attachment_event_id),
         %{pdu: event, redacted_by: nil} <- Graph.event(report.attachment_event_id),
         true <- readable_asset?(event, id) do
      asset(id)
    else
      _ -> {:error, :not_found}
    end
  end

  def matrix_attachment(_, _), do: {:error, :not_found}

  defp approved_attachment_report(id) do
    with {:ok, id} <- Ecto.UUID.cast(id) do
      Repo.one(
        from r in FeedbackReport,
          where: r.id == ^id and r.status == :approved,
          where: not is_nil(r.room_id) and not is_nil(r.attachment_event_id)
      )
    end
  end

  defp readable_asset?(event, id), do: get_in(event, ["content", "url"]) == Media.content_uri(id)

  defp asset(id) do
    case Repo.get(FeedbackAttachment, id) do
      nil -> {:error, :not_found}
      attachment -> {:ok, Map.take(attachment, [:body, :filename, :content_type])}
    end
  end

  defp attachment_info(id) do
    Repo.one(
      from a in FeedbackAttachment,
        where: a.report_id == ^id,
        select: map(a, [:filename, :kind, :byte_size, :content_type])
    )
  end

  defp deliver!(report, actor, note) do
    {room, admin} =
      FeedbackConversations.ensure!(report.origin, report.maintainer, report.app_name)

    ref = Identity.room_id(room)
    metadata = %{"report_id" => report.id, "app_origin" => report.origin, "version" => 1}
    attachment = attachment_info(report.id)

    event =
      send!(admin, ref, report.id, %{
        "msgtype" => "m.text",
        "body" => "Bug report for #{report.app_name}\n\n#{report.description}",
        @event_key => metadata
      })

    attachment_event =
      if attachment do
        send!(admin, ref, report.id <> "-attachment", %{
          "msgtype" => "m." <> attachment.kind,
          "body" => attachment.filename,
          "filename" => attachment.filename,
          "url" => Media.content_uri(report.id),
          "info" => %{"size" => attachment.byte_size, "mimetype" => attachment.content_type},
          @event_key => metadata
        })
      end

    finish(report, actor, note,
      status: :approved,
      room_id: room,
      event_id: event,
      attachment_event_id: attachment_event
    )
  end

  defp send!(admin, room, txn, content) do
    %{"event_id" => id} =
      unwrap!(ClientRooms.send(admin, "gravitas-feedback", room, "m.room.message", txn, content))

    id
  end

  defp finish(report, actor, note, attrs) do
    attrs = attrs ++ [reviewer_id: actor.id, review_note: note, reviewed_at: DateTime.utc_now()]
    update!(report, attrs)
  end

  defp update!(report, attrs), do: report |> Ecto.Changeset.change(attrs) |> Repo.update!()

  defp authorize(actor) do
    if Accounts.active?(actor) and Accounts.admin?(actor.username),
      do: :ok,
      else: {:error, :forbidden}
  end

  defp list(query, page) do
    results =
      query
      |> order_by([r], desc: r.inserted_at, desc: r.id)
      |> limit(^(@page_size + 1))
      |> offset(^((page - 1) * @page_size))
      |> Repo.all()

    {Enum.take(results, @page_size), length(results) > @page_size}
  end

  defp validate_description(description) do
    if String.valid?(description) and byte_size(description) in 1..@max_description,
      do: :ok,
      else: {:error, :invalid_description}
  end

  defp validate_note(note) when is_binary(note) and byte_size(note) <= @max_description,
    do: {:ok, String.trim(note)}

  defp validate_note(nil), do: {:ok, nil}
  defp validate_note(_), do: {:error, :invalid_note}

  defp read_upload(kind, nil, _) when kind in [nil, ""], do: {:ok, nil}
  defp read_upload(_kind, nil, _limits), do: {:error, :missing_attachment}

  defp read_upload(kind, %{path: path, filename: filename}, limits) do
    with size_limit when is_integer(size_limit) <- limits[kind],
         {:ok, %{size: size}} <- File.stat(path),
         true <- size in 1..size_limit,
         {:ok, body} <- File.read(path),
         true <- byte_size(body) == size,
         {:ok, mime} <- attachment_type(kind, body),
         true <- String.valid?(filename) do
      clean =
        filename
        |> String.replace(~r/[\x00-\x1F\x7F"\\\/]/u, "_")
        |> String.trim()
        |> String.slice(0, 160)

      {:ok,
       %{
         filename: if(clean == "", do: "attachment", else: clean),
         kind: kind,
         content_type: mime,
         byte_size: size,
         body: body
       }}
    else
      nil -> {:error, :unsupported_attachment}
      {:error, :attachment_type} = error -> error
      false -> {:error, :attachment_size}
      _ -> {:error, :invalid_attachment}
    end
  end

  defp read_upload(_, _, _), do: {:error, :invalid_attachment}

  defp attachment_type(kind, body) do
    case LakehouseMatrix.FeedbackAttachmentType.detect(kind, body) do
      mime when is_binary(mime) -> {:ok, mime}
      _ -> {:error, :attachment_type}
    end
  end

  defp unwrap!({:ok, value}), do: value
  defp unwrap!({:error, reason}), do: Repo.rollback(reason)
end
