defmodule LakehouseWeb.Test.Api.OAuthClient do
  @moduledoc false
  import Plug.Conn
  import Phoenix.ConnTest

  @endpoint LakehouseWeb.Endpoint

  def browser_login(username, password),
    do: post(build_conn(), "/web/login", %{username: username, password: password})

  def browser_logout(conn), do: conn |> recycle() |> post("/web/logout")
  def browser_start(conn, params), do: conn |> recycle() |> get("/oauth/start", with_feedback(params))

  def session_check(raw),
    do: build_conn() |> put_req_header("authorization", "Bearer " <> raw) |> get("/oauth/session")

  def broker_authorize(raw, params),
    do:
      build_conn()
      |> put_req_header("authorization", "Bearer " <> raw)
      |> post("/oauth/broker/authorize", params)

  def backend_register(attrs) do
    build_conn()
    |> put_req_header("content-type", "application/json")
    |> post("/backend/register", with_feedback(attrs))
  end

  def feedback_policy, do: %{"maintainer" => "@admin:localhost", "attachments" => %{}}

  defp with_feedback(params) do
    if Enum.any?(Map.keys(params), &is_atom/1),
      do: Map.put_new(params, :feedback_maintainer, "@admin:localhost"),
      else: Map.put_new(params, "feedbackMaintainer", "@admin:localhost")
  end

  def token(params) do
    build_conn()
    |> put_req_header("content-type", "application/x-www-form-urlencoded")
    |> post("/oauth/token", params)
  end

  def me(access_token) do
    build_conn()
    |> put_req_header("authorization", "Bearer #{access_token}")
    |> get("/app/v1/me")
  end

  def chats(access_token) do
    build_conn()
    |> put_req_header("authorization", "Bearer #{access_token}")
    |> get("/app/v1/chats")
  end

  def list_events(access_token, room_id) do
    build_conn()
    |> put_req_header("authorization", "Bearer #{access_token}")
    |> get("/app/v1/chats/#{room_id}/events")
  end

  def create_event(access_token, room_id, body) do
    build_conn()
    |> put_req_header("authorization", "Bearer #{access_token}")
    |> put_req_header("content-type", "application/json")
    |> post("/app/v1/chats/#{room_id}/events", %{"body" => body})
  end
end
