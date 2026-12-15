defmodule LakehouseIam.Repo.Migrations.MatrixSessionLastSeen do
  use Ecto.Migration

  def change do
    # Existing sessions have unknown activity until their next authenticated request.
    alter table(:matrix_sessions) do
      add(:last_seen_ts, :bigint)
    end
  end
end
