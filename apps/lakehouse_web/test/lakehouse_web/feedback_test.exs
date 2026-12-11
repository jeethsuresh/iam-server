defmodule LakehouseWeb.FeedbackTest do
  use LakehouseWeb.ConnCase

  import Ecto.Query

  alias LakehouseIam.{Accounts, Federated, IAM, Repo}
  alias LakehouseIam.Apps.{Grants, Pkce, Tokens}
  alias LakehouseIam.Schema.{FeedbackConversation, FeedbackReport}

  alias LakehouseMatrix.{
    ClientRooms,
    Feedback,
    FeedbackConversations,
    Identity,
    Matrix,
    Media,
    Memberships
  }

  alias LakehouseMatrix.Schema.RoomEvent
  alias LakehouseWeb.MatrixFixtures

  @origin "http://127.0.0.1:4102"
  @png <<137, "PNG", 13, 10, 26, 10, "test image bytes">>

  setup tags do
    opts = [
      {:lakehouse_iam, :relaxed_callback_urls, true},
      {:lakehouse_matrix, :native_event_graph, tags[:native] == true},
      {:lakehouse_matrix, :signing_key, Base.encode64(<<0::256>>, padding: false)},
      {:lakehouse_matrix, :signing_key_id, "ed25519:feedback_test"}
    ]

    for {app, key, new} <- opts do
      existing = Application.get_env(app, key)
      Application.put_env(app, key, new)

      on_exit(fn ->
        if is_nil(existing),
          do: Application.delete_env(app, key),
          else: Application.put_env(app, key, existing)
      end)
    end

    MatrixFixtures.ensure_rbac!()
    {:ok, admin} = Accounts.fetch_user("admin")
    {:ok, _} = IAM.assign_role(admin.id, "member")
    maintainer = MatrixFixtures.user_fixture("maintainer")
    reporter = MatrixFixtures.user_fixture("reporter")
    outsider = MatrixFixtures.user_fixture("outsider")

    %{
      admin: admin,
      maintainer: maintainer,
      reporter: reporter,
      outsider: outsider,
      policy: %{
        "maintainer" => Identity.user_id(maintainer.username),
        "attachments" => %{"image" => 64, "video" => 32, "file" => 6}
      }
    }
  end

  test "requires a valid policy for new apps and preserves a migrated app’s policy", c do
    params = registration_params()
    conn = post(build_conn(), "/backend/register", params)
    assert json_response(conn, 400) =~ "maintainer is required"

    for policy <- [
          %{"maintainer" => "maintainer"},
          put_in(c.policy, ["attachments", "image"], 0),
          put_in(c.policy, ["attachments", "video"], Media.max_bytes() + 1),
          put_in(c.policy, ["attachments", "audio"], 32)
        ] do
      assert post(build_conn(), "/backend/register", Map.put(params, "feedback", policy)).status ==
               400
    end

    register = post(build_conn(), "/backend/register", Map.put(params, "feedback", c.policy))
    sid = json_response(register, 200)["sessionID"]
    assert Federated.fetch(sid).feedback_policy == c.policy
    refute Repo.exists?(FeedbackConversation)

    Repo.insert_all("feedback_legacy_apps", [%{origin: @origin, policy: c.policy}])

    sid =
      post(build_conn(), "/backend/register", params)
      |> json_response(200)
      |> Map.fetch!("sessionID")

    assert Federated.fetch(sid).feedback_policy == c.policy

    {:ok, _} = Grants.upsert(c.reporter.id, @origin, ["profile.name"], :selected)
    assert browser(c.reporter) |> get("/feedback") |> html_response(200) =~ c.policy["maintainer"]
  end

  test "changed registration needs consent and leaves other accounts’ destinations intact", c do
    first_id = consent(c.reporter, c.policy)
    assert browser(c.reporter) |> get("/feedback") |> html_response(200) =~ "64 bytes"

    updated = put_in(c.policy, ["maintainer"], Identity.user_id(c.outsider.username))

    params =
      registration_params()
      |> Map.put("feedbackMaintainer", updated["maintainer"])
      |> Map.put("feedbackImageMaxBytes", "45")
      |> Map.put("prompt", "none")

    assert browser(c.reporter) |> get("/oauth/start", params) |> redirected_to() =~
             "consent_required"

    assert Grants.get(c.reporter.id, @origin).id == first_id
    assert Grants.get(c.reporter.id, @origin).feedback_policy == c.policy

    consent(c.outsider, updated)
    assert Grants.get(c.outsider.id, @origin).feedback_policy == updated
    assert Grants.get(c.reporter.id, @origin).feedback_policy == c.policy
  end

  @tag :native
  test "moderation keeps reports private and sends Matrix text and media once", c do
    consent(c.reporter, c.policy)
    FeedbackConversations.provision_pending()
    conversation = Repo.one!(FeedbackConversation)
    assert is_binary(conversation.room_id)
    assert Memberships.joined?(conversation.room_id, c.admin.id)
    assert Memberships.invited?(conversation.room_id, c.maintainer.id)
    assert {:ok, _} = Matrix.join_room(c.maintainer.id, Identity.room_id(conversation.room_id))

    upload =
      test_upload("screen.png", @png)

    assert post(browser(c.outsider), "/feedback", %{
             "app" => @origin,
             "report_description" => "Not connected"
           }).status == 422

    assert post(browser(c.reporter), "/feedback", %{
             "app" => @origin,
             "report_description" => "App shows a blank screen",
             "attachment_kind" => "image",
             "attachment_file" => upload
           })
           |> redirected_to() == "/feedback"

    report = Repo.one!(FeedbackReport)
    assert messages(conversation.room_id) == []
    assert browser(c.reporter) |> get("/feedback") |> html_response(200) =~ "Pending review"
    refute browser(c.maintainer) |> get("/feedback") |> html_response(200) =~ report.description
    assert browser(c.reporter) |> get("/admin/feedback") |> redirected_to() == "/"

    assert browser(c.reporter)
           |> post("/admin/feedback/#{report.id}", %{"decision" => "approve"})
           |> redirected_to() == "/"

    assert browser(c.outsider) |> get("/feedback/#{report.id}/attachment") |> response(404)
    assert browser(c.admin) |> get("/feedback/#{report.id}/attachment") |> response(200) == @png

    assert Media.download(c.maintainer.id, Identity.homeserver_domain(), report.id) ==
             {:error, :not_found}

    detail = browser(c.admin) |> get("/admin/feedback/#{report.id}") |> html_response(200)
    assert detail =~ "App shows a blank screen"
    assert detail =~ "screen.png"
    assert detail =~ "reporter"
    assert detail =~ "Approve and send"

    assert browser(c.admin)
           |> post("/admin/feedback/#{report.id}", %{
             "decision" => "note",
             "review_note" => "Reproduced in a clean session"
           })
           |> redirected_to() == "/admin/feedback/#{report.id}"

    assert Repo.reload!(report).review_note == "Reproduced in a clean session"
    assert messages(conversation.room_id) == []

    for _ <- 1..2 do
      assert browser(c.admin)
             |> post("/admin/feedback/#{report.id}", %{
               "decision" => "approve",
               "review_note" => "Reproduced in a clean session"
             })
             |> redirected_to() == "/admin/feedback/#{report.id}"

      assert Repo.reload!(report).status == :approved
    end

    assert [text, attachment] = messages(conversation.room_id)
    assert text.content["body"] =~ report.description
    refute text.content["body"] =~ "Reproduced"
    refute text.content["body"] =~ "reporter"
    assert text.sender == Identity.user_id(c.admin.username)
    assert text.content["cool.gravitas.feedback.v1"]["report_id"] == report.id
    assert attachment.content["msgtype"] == "m.image"
    assert attachment.content["url"] == Media.content_uri(report.id)

    assert {:ok, _} =
             ClientRooms.event(c.maintainer.id, conversation.room_id, attachment.event_id)

    assert {:ok, %{body: @png}} =
             Media.download(c.maintainer.id, Identity.homeserver_domain(), report.id)

    assert Media.download(c.outsider.id, Identity.homeserver_domain(), report.id) ==
             {:error, :not_found}

    assert Media.federation_download(report.id) == {:error, :not_found}
    assert Repo.aggregate(FeedbackConversation, :count) == 1
  end

  test "enforces per-kind upload size and type, revocation, and rejection", c do
    consent(c.reporter, c.policy)

    for {kind, upload} <- [
          {"file", test_upload("large.txt", "1234567")},
          {"image", test_upload("fake.png", "<script>")},
          {"video", test_upload("wrong.mp4", @png)},
          {"audio", test_upload("voice.txt", "voice")}
        ] do
      assert post(browser(c.reporter), "/feedback", %{
               "app" => @origin,
               "report_description" => "Valid description",
               "attachment_kind" => kind,
               "attachment_file" => upload
             }).status == 422
    end

    refute Repo.exists?(FeedbackReport)

    assert post(browser(c.reporter), "/feedback", %{
             "app" => @origin,
             "report_description" => "Flow closes",
             "attachment_kind" => "file",
             "attachment_file" => test_upload("trace.txt", "trace")
           }).status == 302

    report = Repo.one!(FeedbackReport)

    assert post(browser(c.admin), "/admin/feedback/#{report.id}", %{"decision" => "reject"}).status ==
             302

    assert Repo.reload!(report).status == :rejected

    assert post(browser(c.admin), "/admin/feedback/#{report.id}", %{"decision" => "approve"}).status ==
             302

    assert Repo.reload!(report).status == :rejected

    assert :ok = Tokens.revoke_app(c.reporter.id, @origin)

    assert post(browser(c.reporter), "/feedback", %{
             "app" => @origin,
             "report_description" => "Cannot report after disconnecting"
           }).status == 422

    assert browser(c.reporter) |> get("/feedback") |> html_response(200) =~ "Declined"
  end

  @tag :native
  test "a delivery failure keeps the report pending and can be retried", c do
    policy = %{"maintainer" => "@later:localhost", "attachments" => %{}}
    consent(c.reporter, policy)

    assert post(browser(c.reporter), "/feedback", %{
             "app" => @origin,
             "report_description" => "A description-only report"
           }).status == 302

    report = Repo.one!(FeedbackReport)
    path = "/admin/feedback/#{report.id}"
    assert post(browser(c.admin), path, %{"decision" => "approve"}).status == 302
    assert Repo.reload!(report).status == :pending
    assert is_nil(Repo.one!(FeedbackConversation).room_id)

    later = MatrixFixtures.user_fixture("later")
    assert {:ok, _} = Feedback.moderate(c.admin, report.id, :approve, nil)
    assert %{status: :approved, room_id: room} = Repo.reload!(report)
    assert Memberships.invited?(room, later.id)
    assert [%{content: %{"msgtype" => "m.text"}}] = messages(room)
  end

  defp registration_params do
    %{
      "callerURL" => @origin,
      "redirectURL" => @origin <> "/callback",
      "codeChallenge" => Pkce.challenge(Pkce.generate_verifier()),
      "state" => "feedback-registration"
    }
  end

  defp consent(user, policy) do
    conn =
      post(build_conn(), "/backend/register", Map.put(registration_params(), "feedback", policy))

    sid = json_response(conn, 200)["sessionID"]
    conn = get(browser(user), "/oauth/authorize", %{"sessionID" => sid})
    assert redirected_to(conn) == "/oauth/consent?sessionID=#{sid}"

    assert post(browser(user), "/oauth/consent", %{"sessionID" => sid}) |> redirected_to() =~
             "code="

    Grants.get(user.id, @origin).id
  end

  defp browser(user),
    do: init_test_session(build_conn(), user_jwt: MatrixFixtures.browser_token(user.username))

  defp test_upload(filename, body) do
    {:ok, path} = Plug.Upload.random_file("feedback")
    File.write!(path, body)
    %Plug.Upload{path: path, filename: filename, content_type: "application/octet-stream"}
  end

  defp messages(room) do
    Repo.all(
      from e in RoomEvent,
        where: e.room_id == ^room and e.type == "m.room.message",
        order_by: e.stream_id
    )
  end
end
