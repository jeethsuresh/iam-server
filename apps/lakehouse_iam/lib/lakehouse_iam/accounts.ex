defmodule LakehouseIam.Accounts do
  @moduledoc """
  User-facing identity operations aligned with iam-server username rules.
  """
  import Ecto.Query

  alias LakehouseIam.{Identifier, Repo}
  alias LakehouseIam.Schema.{Credential, Grant, Principal, Role}

  @max_username 20
  @max_password 1024

  @spec normalize_username(String.t()) :: String.t()
  def normalize_username(username) when is_binary(username) do
    case Identifier.local_username(String.trim(username)) do
      {:ok, local} -> local
      {:error, _} -> username |> String.trim() |> String.downcase()
    end
  end

  @spec validate_signup_username(String.t()) :: :ok | {:error, String.t()}
  def validate_signup_username(username) do
    trimmed = normalize_username(username)

    cond do
      trimmed == "" ->
        {:error, "username is required"}

      String.length(trimmed) > @max_username ->
        {:error, "username must be at most 20 characters"}

      not Regex.match?(~r/^[a-zA-Z0-9]+$/, trimmed) ->
        {:error, "username must contain only letters and numbers"}

      true ->
        :ok
    end
  end

  @spec validate_login_form(String.t(), String.t()) :: :ok | {:error, String.t()}
  def validate_login_form(username, password) do
    if String.trim(username) == "" or String.trim(password) == "" do
      {:error, "username and password are required"}
    else
      with {:ok, _local} <- Identifier.local_username(String.trim(username)) do
        if String.length(password) > @max_password do
          {:error, "username or password too long"}
        else
          :ok
        end
      end
    end
  end

  @spec register_user(String.t(), String.t(), keyword()) ::
          {:ok, Principal.t()} | {:error, Ecto.Changeset.t() | String.t()}
  def register_user(username, password, opts \\ [])
      when is_binary(username) and is_binary(password) do
    approve = Keyword.get(opts, :approve, false)
    canonical = normalize_username(username)

    with :ok <- validate_signup_username(username),
         :ok <- validate_login_form(canonical, password) do
      if user_exists?(canonical) or retired_username?(canonical) do
        {:error, "username already taken"}
      else
        active = approve or admin_username?(canonical)

        principal_cs =
          %Principal{}
          |> Principal.registration_changeset(%{
            type: :user,
            username: canonical,
            active: active,
            full_name: Keyword.get(opts, :full_name, canonical)
          })

        hash = Argon2.hash_pwd_salt(password)

        cred_cs = fn pid ->
          %Credential{}
          |> Credential.changeset(%{
            kind: :password,
            secret_hash: hash,
            principal_id: pid
          })
        end

        Ecto.Multi.new()
        |> Ecto.Multi.insert(:principal, principal_cs)
        |> Ecto.Multi.run(:singleton, fn _, %{principal: p} ->
          {:ok,
           LakehouseIam.ParticipantSets.register!([LakehouseIam.ParticipantSets.principal(p.id)])}
        end)
        |> Ecto.Multi.insert(:credential, fn %{principal: p} -> cred_cs.(p.id) end)
        |> Repo.transaction()
        |> case do
          {:ok, %{principal: p}} ->
            if active, do: _ = LakehouseIam.IAM.assign_role(p.id, "member")
            {:ok, p}

          {:error, _step, cs, _} ->
            {:error, cs}
        end
      end
    end
  end

  defp admin_username?(canonical) do
    admin = Application.fetch_env!(:lakehouse_iam, :admin_username) |> normalize_username()
    canonical == admin
  end

  @doc """
  True for the active environment-backed administrator.
  """
  @spec superadmin?(String.t()) :: boolean()
  def superadmin?(username) when is_binary(username) do
    canonical = normalize_username(username)

    admin_username?(canonical) and bootstrap_admin_password_set?() and
      Repo.exists?(from p in active_users(), where: p.username == ^canonical)
  end

  @doc """
  True for the active bootstrap admin or an active user with a global `admin` grant.
  """
  @spec admin?(String.t()) :: boolean()
  def admin?(username) when is_binary(username) do
    canonical = normalize_username(username)
    user = from p in active_users(), where: p.username == ^canonical

    if admin_username?(canonical) do
      Repo.exists?(user)
    else
      Repo.exists?(
        from p in user, join: g in subquery(global_admin_grants()), on: g.principal_id == p.id
      )
    end
  end

  defp active_users do
    from p in Principal,
      where: p.type == :user and p.active and not p.suspended and not p.matrix_deactivated
  end

  defp global_admin_grants do
    from g in Grant,
      join: r in Role,
      on: g.role_id == r.id,
      where: r.name == "admin" and is_nil(g.resource_id),
      select: %{principal_id: g.principal_id}
  end

  @doc """
  Users with `active: false` awaiting admin approval.
  """
  @spec list_pending_users() :: [Principal.t()]
  def list_pending_users do
    Repo.all(
      from p in Principal,
        where:
          p.type == :user and p.active == false and p.matrix_deactivated == false and
            not p.suspended,
        order_by: [asc: p.inserted_at]
    )
  end

  @doc """
  Activates a user account. Only an administrator may call this successfully.
  """
  @spec approve_user(String.t(), String.t()) ::
          {:ok, Principal.t()} | {:error, :forbidden | :not_found}
  def approve_user(actor_username, target_username)
      when is_binary(actor_username) and is_binary(target_username) do
    actor = normalize_username(actor_username)
    target = normalize_username(target_username)

    if admin?(actor) do
      case fetch_user(target) do
        {:ok, %Principal{matrix_deactivated: true}} ->
          {:error, :not_found}

        {:ok, %Principal{suspended: true}} ->
          {:error, :not_found}

        :error ->
          {:error, :not_found}

        {:ok, %Principal{active: true, id: id} = p} ->
          _ = LakehouseIam.IAM.assign_role(id, "member")
          {:ok, p}

        {:ok, %Principal{id: id}} ->
          case set_active(id, true) do
            {:ok, p} ->
              _ = LakehouseIam.IAM.assign_role(id, "member")
              {:ok, p}

            {:error, _} ->
              {:error, :not_found}
          end
      end
    else
      {:error, :forbidden}
    end
  end

  @doc """
  Change password for the signed-in user. Bootstrap admin cannot use this when
  `IAM_ADMIN_PASSWORD` is set (matches iam-server: restart with new env instead).
  """
  @spec change_own_password(String.t(), String.t(), String.t(), String.t()) ::
          :ok | {:error, term()}
  def change_own_password(username, current_password, new_password, new_password_confirm)
      when is_binary(username) do
    canonical = normalize_username(username)
    current_password = current_password || ""
    new_password = new_password || ""
    new_password_confirm = new_password_confirm || ""

    with :ok <-
           validate_password_change_form(current_password, new_password, new_password_confirm) do
      if admin_username?(canonical) and bootstrap_admin_password_set?() do
        {:error, :forbidden,
         "The admin password is set with IAM_ADMIN_PASSWORD when the server starts. Restart with a new value to change it."}
      else
        case fetch_user(canonical) do
          :error ->
            {:error, :not_found, "Account not found"}

          {:ok, principal} ->
            if password_valid?(canonical, current_password) do
              case set_password(principal.id, new_password) do
                :ok -> :ok
                {:error, _} -> {:error, :internal_server_error, "Could not update password"}
              end
            else
              {:error, :unauthorized, "Current password is incorrect."}
            end
        end
      end
    end
  end

  defp bootstrap_admin_password_set? do
    Application.fetch_env!(:lakehouse_iam, :admin_password) |> String.trim() != ""
  end

  defp validate_password_change_form(current, new, confirm) do
    cond do
      String.trim(current) == "" or String.trim(new) == "" ->
        {:error, :bad_request, "current and new password are required"}

      new != confirm ->
        {:error, :bad_request, "new passwords do not match"}

      String.length(new) > @max_password ->
        {:error, :bad_request, "new password too long"}

      true ->
        :ok
    end
  end

  @spec user_exists?(String.t()) :: boolean()
  def user_exists?(canonical_username) do
    Repo.exists?(
      from p in Principal, where: p.username == ^canonical_username and p.type == :user
    )
  end

  def username_fingerprint(username), do: :crypto.hash(:sha256, normalize_username(username))

  defp retired_username?(username) do
    digest = username_fingerprint(username)
    Repo.exists?(from r in "retired_usernames", where: r.fingerprint == ^digest)
  end

  @spec fetch_user(String.t()) :: {:ok, Principal.t()} | :error
  def fetch_user(canonical_username) do
    case Repo.one(
           from p in Principal, where: p.username == ^canonical_username and p.type == :user
         ) do
      nil -> :error
      p -> {:ok, p}
    end
  end

  @spec active?(Principal.t()) :: boolean()
  def active?(%Principal{active: a, suspended: suspended, matrix_deactivated: deactivated}),
    do: a and not suspended and not deactivated

  def list_users_with_admin_roles do
    bootstrap_role = if bootstrap_admin_password_set?(), do: :superadmin, else: :admin

    Repo.all(
      from p in Principal,
        left_join: g in subquery(global_admin_grants()),
        on: g.principal_id == p.id,
        where: p.type == :user,
        order_by: [asc: p.username],
        select: {p, not is_nil(g.principal_id)}
    )
    |> Enum.map(fn {user, has_admin_grant} ->
      role =
        cond do
          admin_username?(user.username) -> bootstrap_role
          has_admin_grant -> :admin
          true -> :user
        end

      {user, role}
    end)
  end

  @doc """
  Grants or revokes global administrator access. Only the superadmin may change it.
  Promotion requires an active account. Revocation also works for inactive accounts.
  """
  def set_admin_role(actor, target, enabled)
      when is_binary(actor) and is_binary(target) and is_boolean(enabled) do
    Repo.transaction(fn ->
      unless superadmin?(actor), do: Repo.rollback(:forbidden)
      account = lock_administrative_target!(actor, target)

      if enabled do
        unless active?(account), do: Repo.rollback(:inactive_account)

        case LakehouseIam.IAM.assign_role(account.id, "admin") do
          {:ok, _grant} -> :ok
          {:error, reason} -> Repo.rollback(reason)
        end
      else
        # Revoking an already absent global grant is a successful retry.
        _ = LakehouseIam.IAM.revoke_role(account.id, "admin")
      end

      account
    end)
  end

  def protected_user?(actor, target),
    do: normalize_username(actor) == target.username or admin_username?(target.username)

  # Call inside an administrative transaction, before any target side effects.
  def administrative_target!(actor, target) do
    unless admin?(actor), do: Repo.rollback(:forbidden)
    lock_administrative_target!(actor, target)
  end

  defp lock_administrative_target!(actor, target) do
    account =
      Repo.one(
        from p in Principal,
          where: p.type == :user and p.username == ^normalize_username(target),
          lock: "FOR UPDATE"
      )

    if is_nil(account), do: Repo.rollback(:not_found)
    if protected_user?(actor, account), do: Repo.rollback(:protected_account)
    account
  end

  def suspend_user(actor, target) when is_binary(actor) and is_binary(target) do
    Repo.transaction(fn ->
      account = administrative_target!(actor, target)
      account = account |> Ecto.Changeset.change(active: false, suspended: true) |> Repo.update!()
      LakehouseIam.Auth.Sessions.revoke_for_principal(account.id)

      grants =
        from g in LakehouseIam.Schema.AppGrant, where: g.principal_id == ^account.id, select: g.id

      Repo.update_all(
        from(t in LakehouseIam.Schema.AppToken, where: t.grant_id in subquery(grants)),
        set: [revoked_at: DateTime.utc_now()]
      )

      Repo.delete_all(
        from s in "matrix_sessions", where: s.principal_id == type(^account.id, :binary_id)
      )

      Repo.delete_all(
        from s in "matrix_login_tokens", where: s.principal_id == type(^account.id, :binary_id)
      )

      account
    end)
  end

  @spec password_valid?(String.t(), String.t()) :: boolean()
  def password_valid?(canonical_username, password) do
    admin_user = Application.fetch_env!(:lakehouse_iam, :admin_username) |> normalize_username()
    admin_pass = Application.fetch_env!(:lakehouse_iam, :admin_password) |> String.trim()

    deactivated =
      Repo.exists?(
        from p in Principal,
          where: p.username == ^canonical_username and p.matrix_deactivated == true
      )

    cond do
      deactivated ->
        false

      canonical_username == admin_user and admin_pass != "" ->
        secure_compare(password, admin_pass)

      true ->
        case fetch_password_credential(canonical_username) do
          nil -> false
          %Credential{secret_hash: hash} -> Argon2.verify_pass(password, hash)
        end
    end
  end

  defp fetch_password_credential(canonical_username) do
    Repo.one(
      from c in Credential,
        join: p in Principal,
        on: c.principal_id == p.id,
        where: p.username == ^canonical_username and p.type == :user and c.kind == :password,
        select: c
    )
  end

  defp secure_compare(a, b) when is_binary(a) and is_binary(b) do
    if byte_size(a) != byte_size(b) do
      false
    else
      Enum.zip_reduce(:binary.bin_to_list(a), :binary.bin_to_list(b), 0, fn x, y, acc ->
        Bitwise.bxor(x, y) |> Bitwise.bor(acc)
      end) == 0
    end
  end

  @spec set_password(Ecto.UUID.t(), String.t()) :: :ok | {:error, term()}
  def set_password(principal_id, password) when is_binary(password) do
    hash = Argon2.hash_pwd_salt(password)

    Repo.transaction(fn ->
      principal =
        Repo.one(from p in Principal, where: p.id == ^principal_id, lock: "FOR NO KEY UPDATE")

      if is_nil(principal) or principal.matrix_deactivated, do: Repo.rollback(:deactivated)

      result =
        case Repo.one(
               from c in Credential,
                 where: c.principal_id == ^principal_id and c.kind == :password
             ) do
          nil ->
            %Credential{}
            |> Credential.changeset(%{
              kind: :password,
              secret_hash: hash,
              principal_id: principal_id
            })
            |> Repo.insert()

          cred ->
            cred
            |> Credential.changeset(%{secret_hash: hash})
            |> Repo.update()
        end

      case result do
        {:ok, _} -> LakehouseIam.Auth.Sessions.revoke_for_principal(principal_id)
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
    |> case do
      {:ok, :ok} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @spec set_active(Ecto.UUID.t(), boolean()) ::
          {:ok, Principal.t()} | {:error, Ecto.Changeset.t()}
  def set_active(principal_id, active) do
    case Repo.get(Principal, principal_id) do
      nil ->
        {:error, %Ecto.Changeset{}}

      %Principal{} ->
        Repo.transaction(fn ->
          p =
            Repo.one!(
              from p in Principal, where: p.id == ^principal_id, lock: "FOR NO KEY UPDATE"
            )

          if active and (p.matrix_deactivated or p.suspended), do: Repo.rollback(:deactivated)
          result = p |> Ecto.Changeset.change(active: active) |> Repo.update()

          case result do
            {:ok, principal} ->
              if not active, do: LakehouseIam.Auth.Sessions.revoke_for_principal(principal_id)
              principal

            {:error, cs} ->
              Repo.rollback(cs)
          end
        end)
    end
  end
end
