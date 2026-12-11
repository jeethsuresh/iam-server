defmodule LakehouseWeb.FeedbackController do
  use LakehouseWeb, :controller

  alias LakehouseMatrix.Feedback
  alias LakehouseMatrix.Federation.Media

  plug :put_layout, html: {LakehouseWeb.Layouts, :dashboard}
  plug :private_response

  def index(conn, params), do: render_index(conn, params)

  def submit(conn, params) do
    upload =
      case params["attachment_file"] do
        %Plug.Upload{} = file -> Map.take(file, [:path, :filename])
        value when value in [nil, ""] -> nil
        _ -> :invalid
      end

    kind = params["attachment_kind"]

    case Feedback.submit(
           conn.assigns.principal_id,
           params["app"],
           params["report_description"],
           kind,
           upload
         ) do
      {:ok, _} ->
        conn
        |> put_flash(:info, "Report submitted for administrator review.")
        |> redirect(to: ~p"/feedback")

      {:error, reason} ->
        conn
        |> put_status(:unprocessable_entity)
        |> put_flash(:error, error_message(reason))
        |> render_index(params)
    end
  end

  defp render_index(conn, params) do
    apps = Feedback.connected_apps(conn.assigns.principal_id)
    selected = Enum.find(apps, &(&1.origin == params["app"])) || List.first(apps)
    page = page(params)
    {reports, more?} = Feedback.reports(conn.assigns.principal_id, page)
    description = params["report_description"]

    render(conn, :index,
      active_page: :feedback,
      apps: apps,
      selected: selected,
      description:
        if(is_binary(description), do: String.slice(description, 0, Feedback.max_description())),
      reports: reports,
      page: page,
      more?: more?
    )
  end

  def review(conn, params) do
    status =
      case params["status"] do
        "approved" -> :approved
        "rejected" -> :rejected
        _ -> :pending
      end

    page = page(params)

    case Feedback.review_queue(conn.assigns.current_principal, status, page) do
      {:ok, {reports, more?}} ->
        render(conn, :review,
          active_page: :feedback_review,
          reports: reports,
          status: status,
          page: page,
          more?: more?
        )

      {:error, :forbidden} ->
        send_resp(conn, :forbidden, "Forbidden")
    end
  end

  def detail(conn, %{"id" => id}) do
    case Feedback.review_detail(conn.assigns.current_principal, id) do
      {:ok, {report, attachment}} ->
        render(conn, :detail,
          active_page: :feedback_review,
          report: report,
          attachment: attachment
        )

      {:error, _} ->
        send_resp(conn, :not_found, "Report not found")
    end
  end

  def moderate(conn, %{"id" => id} = params) do
    action =
      case params["decision"] do
        "approve" -> :approve
        "reject" -> :reject
        "note" -> :note
        _ -> nil
      end

    if action do
      case Feedback.moderate(conn.assigns.current_principal, id, action, params["review_note"]) do
        {:ok, _} ->
          conn
          |> put_flash(:info, success_message(action))
          |> redirect(to: ~p"/admin/feedback/#{id}")

        {:error, reason} ->
          conn
          |> put_flash(:error, error_message(reason))
          |> redirect(to: ~p"/admin/feedback/#{id}")
      end
    else
      send_resp(conn, :bad_request, "Invalid review decision")
    end
  end

  def attachment(conn, %{"id" => id}) do
    case Feedback.attachment(conn.assigns.current_principal, id) do
      {:ok, asset} ->
        conn
        |> put_resp_content_type("application/octet-stream")
        |> put_resp_header(
          "content-disposition",
          Media.disposition("application/octet-stream", asset.filename)
        )
        |> put_resp_header("x-content-type-options", "nosniff")
        |> send_resp(200, asset.body)

      {:error, _} ->
        send_resp(conn, :not_found, "Attachment not found")
    end
  end

  defp private_response(conn, _), do: put_resp_header(conn, "cache-control", "no-store")

  defp page(%{"page" => raw}) when is_binary(raw) and byte_size(raw) <= 5 do
    case Integer.parse(raw) do
      {number, ""} when number > 0 -> number
      _ -> 1
    end
  end

  defp page(_), do: 1

  defp success_message(:approve), do: "Report delivered to the maintainer’s Matrix conversation."
  defp success_message(:reject), do: "Report declined."
  defp success_message(:note), do: "Review note saved."

  defp error_message(:app_not_connected), do: "Choose an app connected to your account."
  defp error_message(:invalid_description), do: "Enter a description of up to 8,000 bytes."
  defp error_message(:invalid_note), do: "Use a review note of up to 8,000 bytes."
  defp error_message(:missing_attachment), do: "Choose a file for the selected attachment type."
  defp error_message(:unsupported_attachment), do: "Select an attachment type this app accepts."

  defp error_message(:attachment_type),
    do: "Choose a file that matches the selected attachment type."

  defp error_message(:attachment_size), do: "Choose a nonempty file within the app’s size limit."
  defp error_message(:invalid_attachment), do: "The attachment could not be read."
  defp error_message(:already_reviewed), do: "This report has already been reviewed."
  defp error_message(:not_found), do: "Report not found."

  defp error_message(_),
    do: "Gravitas couldn’t send this report to Matrix. The report is still pending."
end
