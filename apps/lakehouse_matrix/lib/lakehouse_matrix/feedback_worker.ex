defmodule LakehouseMatrix.FeedbackWorker do
  @moduledoc false
  use GenServer

  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def init(nil) do
    Process.send_after(self(), :provision, 5_000)
    {:ok, nil}
  end

  @impl true
  def handle_info(:provision, nil) do
    LakehouseMatrix.FeedbackConversations.provision_pending()
    Process.send_after(self(), :provision, 10_000)
    {:noreply, nil}
  end
end
