ExUnit.start()
Ecto.Adapters.SQL.Sandbox.mode(LakehouseIam.Repo, :manual)
{:ok, _} = Application.ensure_all_started(:lakehouse_iam)

Ecto.Adapters.SQL.Sandbox.unboxed_run(LakehouseIam.Repo, fn ->
  LakehouseIam.Repo.update_all(LakehouseIam.Schema.RegistrationSettings,
    set: [registration_key: "test-invitation-key", auto_approve: false]
  )
end)
