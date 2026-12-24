# frozen_string_literal: true

require_relative "lib/agentshield_defense/version"

Gem::Specification.new do |spec|
  spec.name = "agentshield-defense"
  spec.version = AgentShieldDefense::VERSION
  spec.authors = ["RitualDev Lab"]
  spec.email = ["security@ritualdev.in"]

  spec.summary = "Zero-leak secret redactor, surrogate vault & AI command sandbox SDK for Ruby."
  spec.description = <<~DESC.strip
    Official Ruby SDK for AgentShield (@ritualdev-lab/agentshield). Scans prompts, tool
    outputs, and logs for leaked API keys, tokens, and private keys; masks secrets with
    deterministic surrogate tokens and in-memory rehydration; inspects shell commands before
    execution; and bridges cleanly to the AgentShield JSON-RPC sidecar with pure-Ruby fallback.
  DESC
  spec.homepage = "https://ritualdev.in/agentshield/"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/RitualDev-Lab/AgentShield"
  spec.metadata["changelog_uri"] = "https://github.com/RitualDev-Lab/AgentShield/blob/main/CHANGELOG.md"
  spec.metadata["documentation_uri"] = "https://github.com/RitualDev-Lab/AgentShield/tree/main/sdks/ruby"

  spec.files = Dir.glob("{lib}/**/*.rb") + %w[README.md LICENSE]
  spec.require_paths = ["lib"]
end
