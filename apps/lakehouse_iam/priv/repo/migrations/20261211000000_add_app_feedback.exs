defmodule LakehouseIam.Repo.Migrations.AddAppFeedback do
  use Ecto.Migration

  def change do
    alter table(:app_grants) do
      add(:feedback_policy, :map)
    end

    create table(:feedback_legacy_apps, primary_key: false) do
      add(:origin, :text, primary_key: true)
      add(:policy, :map, null: false)
    end

    create table(:feedback_conversations, primary_key: false) do
      add(:origin, :text, primary_key: true)
      add(:maintainer, :text, primary_key: true)
      add(:room_id, references(:rooms, type: :binary_id, on_delete: :nilify_all))
      add(:retry_at, :utc_datetime_usec)
    end

    create(index(:feedback_conversations, [:retry_at], where: "room_id IS NULL"))

    create table(:feedback_reports) do
      add(:reporter_id, references(:principals, type: :binary_id, on_delete: :delete_all),
        null: false
      )

      add(:reviewer_id, references(:principals, type: :binary_id, on_delete: :nilify_all))
      add(:origin, :text, null: false)
      add(:app_name, :text, null: false)
      add(:maintainer, :text, null: false)
      add(:description, :text, null: false)
      add(:status, :string, null: false, default: "pending")
      add(:review_note, :text)
      add(:reviewed_at, :utc_datetime_usec)
      add(:room_id, references(:rooms, type: :binary_id, on_delete: :nilify_all))
      add(:event_id, :text)
      add(:attachment_event_id, :text)
      timestamps(type: :utc_datetime_usec)
    end

    create(index(:feedback_reports, [:reporter_id, :inserted_at]))
    create(index(:feedback_reports, [:status, :inserted_at]))

    create(
      constraint(:feedback_reports, :valid_feedback_status,
        check: "status IN ('pending', 'approved', 'rejected')"
      )
    )

    create table(:feedback_attachments, primary_key: false) do
      add(
        :report_id,
        references(:feedback_reports, type: :binary_id, on_delete: :delete_all),
        primary_key: true
      )

      add(:filename, :text, null: false)
      add(:kind, :string, null: false)
      add(:content_type, :text, null: false)
      add(:byte_size, :integer, null: false)
      add(:body, :binary, null: false)
    end

    execute(&backfill/0, fn -> :ok end)
  end

  defp backfill do
    domain = LakehouseIam.Identifier.domain()

    maintainer =
      if domain == "gravitas.cool" do
        "@jeeth:gravitas.cool"
      else
        admin =
          LakehouseIam.Accounts.normalize_username(
            Application.fetch_env!(:lakehouse_iam, :admin_username)
          )

        LakehouseIam.Identifier.format(
          admin,
          Application.get_env(:lakehouse_matrix, :homeserver_domain, domain)
        )
      end

    first_party =
      if domain == "gravitas.cool" do
        ~w(https://apps.gravitas.cool https://chat.gravitas.cool https://games.gravitas.cool
           https://haven.gravitas.cool https://maps.gravitas.cool https://news.gravitas.cool
           https://spacetime.gravitas.cool https://work.gravitas.cool)
      else
        []
      end

    repo().query!(
      """
      INSERT INTO feedback_legacy_apps (origin, policy)
      SELECT origin, jsonb_build_object(
        'maintainer', $1::text,
        'attachments', '{"image":33554432,"video":33554432,"file":33554432}'::jsonb
      )
      FROM (
        SELECT origin FROM services
        UNION SELECT app_origin FROM app_grants
        UNION SELECT unnest($2::text[])
      ) AS existing
      """,
      [maintainer, first_party]
    )

    repo().query!(
      """
      INSERT INTO feedback_conversations (origin, maintainer)
      SELECT origin, policy->>'maintainer' FROM feedback_legacy_apps
      """,
      []
    )
  end
end
