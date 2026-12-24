# frozen_string_literal: true

require_relative "agentshield_defense/version"
require_relative "agentshield_defense/standalone"
require_relative "agentshield_defense/client"

module AgentShieldDefense
  class << self
    def scan(text)
      default_client.scan(text)
    end

    def scan_and_redact(text, mask_style: "token")
      default_client.scan_and_redact(text, mask_style: mask_style)
    end

    def rehydrate(text)
      default_client.rehydrate(text)
    end

    def inspect_command(command)
      default_client.inspect_command(command)
    end

    private

    def default_client
      @default_client ||= Client.new(spawn_sidecar: false)
    end
  end
end
