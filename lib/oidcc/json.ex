# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
# SPDX-License-Identifier: Apache-2.0

defmodule Oidcc.Json do
  @moduledoc false

  # `:json.decode/1` turns JSON `null` into the atom `:null`. The Erlang API
  # keeps that, and the Elixir bindings hand `nil` to their callers instead.
  @spec null_to_nil(term()) :: term()
  def null_to_nil(:null), do: nil

  def null_to_nil(map) when is_map(map),
    do: Map.new(map, fn {key, value} -> {key, null_to_nil(value)} end)

  def null_to_nil(list) when is_list(list), do: Enum.map(list, &null_to_nil/1)
  def null_to_nil(other), do: other
end
