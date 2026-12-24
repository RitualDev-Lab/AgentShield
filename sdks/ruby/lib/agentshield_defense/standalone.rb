# frozen_string_literal: true

require "digest"

module AgentShieldDefense
  Finding = Struct.new(:pattern_id, :pattern_name, :category, :severity, :raw, :redacted, :start_pos, :end_pos, keyword_init: true)
  ScanResult = Struct.new(:has_secrets, :findings, keyword_init: true) do
    def has_secrets?
      !!has_secrets
    end

    def [](key)
      k = key.to_s
      return has_secrets if k == "has_secrets" || k == "hasSecrets"
      return findings if k == "findings"

      nil
    end
  end

  RedactResult = Struct.new(:has_secrets, :sanitized_text, :findings, :redacted_count, keyword_init: true) do
    def has_secrets?
      !!has_secrets
    end

    def [](key)
      case key.to_s
      when "has_secrets", "hasSecrets" then has_secrets
      when "sanitized_text", "sanitizedText" then sanitized_text
      when "findings" then findings
      when "redacted_count", "totalFound", "redactedCount" then redacted_count
      end
    end
  end

  CommandInspection = Struct.new(:is_blocked, :reason, :category, :command, keyword_init: true) do
    def blocked?
      !!is_blocked
    end

    def [](key)
      case key.to_s
      when "is_blocked", "isBlocked" then is_blocked
      when "reason" then reason
      when "category" then category
      when "command" then command
      end
    end
  end

  # Pure-Ruby in-process secret scanning and surrogate token redaction/rehydration engine.
  class StandaloneEngine
    PATTERNS = [
      {
        id: "openai-api-key",
        name: "OpenAI API Key",
        category: "ai",
        severity: "critical",
        regex: /\bsk-proj-[a-zA-Z0-9_\-]{20,}\b/
      }.freeze,
      {
        id: "anthropic-api-key",
        name: "Anthropic Claude API Key",
        category: "ai",
        severity: "critical",
        regex: /\bsk-ant-[a-zA-Z0-9_\-]{20,}\b/
      }.freeze,
      {
        id: "stripe-live-key",
        name: "Stripe Live Secret Key",
        category: "saas",
        severity: "critical",
        regex: /\bsk_live_[a-zA-Z0-9]{20,}\b/
      }.freeze,
      {
        id: "aws-access-key-id",
        name: "AWS Access Key ID",
        category: "cloud",
        severity: "high",
        regex: /\bAKIA[0-9A-Z]{16}\b/
      }.freeze,
      {
        id: "github-pat",
        name: "GitHub Personal Access Token",
        category: "vcs",
        severity: "high",
        regex: /\b(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,})\b/
      }.freeze,
      {
        id: "slack-webhook",
        name: "Slack Incoming Webhook",
        category: "saas",
        severity: "high",
        regex: %r{https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+}
      }.freeze,
      {
        id: "private-key-block",
        name: "Private Key Block",
        category: "crypto",
        severity: "critical",
        regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----[\s\S]+?-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----/
      }.freeze
    ].freeze

    def initialize
      @mutex = Mutex.new
      @vault = {}
    end

    def scan(text)
      return [] if text.nil? || text.empty?

      findings = []
      PATTERNS.each do |pattern|
        offset = 0
        while (match = pattern[:regex].match(text, offset))
          start_pos, end_pos = match.offset(0)
          findings << Finding.new(
            pattern_id: pattern[:id],
            pattern_name: pattern[:name],
            category: pattern[:category],
            severity: pattern[:severity],
            raw: match[0],
            start_pos: start_pos,
            end_pos: end_pos
          )
          offset = end_pos
        end
      end

      # Deduplicate identical spans favoring higher precedence declaration order
      seen = {}
      findings.select do |f|
        span = [f.start_pos, f.end_pos]
        next false if seen[span]

        seen[span] = true
        true
      end
    end

    def scan_and_redact(text, mask_style: "token")
      str = text.to_s
      findings = scan(str)
      return RedactResult.new(has_secrets: false, sanitized_text: str, findings: [], redacted_count: 0) if findings.empty?

      sorted = findings.sort_by(&:start_pos).reverse
      sanitized = str.dup
      redacted_records = []

      sorted.each do |f|
        raw = f.raw
        fingerprint = Digest::SHA256.hexdigest(raw)[0, 8]
        replacement =
          case mask_style.to_s
          when "asterisk"
            "*" * raw.length
          when "hash"
            "[AGENT_SHIELD:HASH:#{fingerprint}]"
          else
            token = "[AGENT_SHIELD:#{f.category.upcase}:#{fingerprint}]"
            @mutex.synchronize { @vault[token] = raw }
            token
          end

        sanitized[f.start_pos...f.end_pos] = replacement
        redacted_records << Finding.new(
          pattern_id: f.pattern_id,
          pattern_name: f.pattern_name,
          category: f.category,
          severity: f.severity,
          raw: raw,
          redacted: replacement,
          start_pos: f.start_pos,
          end_pos: f.end_pos
        )
      end

      RedactResult.new(
        has_secrets: true,
        sanitized_text: sanitized,
        findings: redacted_records.reverse,
        redacted_count: redacted_records.length
      )
    end

    def rehydrate(text)
      result = text.to_s.dup
      entries = @mutex.synchronize { @vault.dup }
      entries.each do |token, original|
        result.gsub!(token, original)
      end
      result
    end
  end

  # Pre-flight command inspection firewall for Ruby agent tool executions.
  class CommandSandbox
    FORBIDDEN_COMMANDS = [
      {
        regex: /\b(?:cat|more|less|tail|head|type|gc|Get-Content)\s+[^\s|;&><]*\.env/i,
        category: "secret_file_read",
        reason: "Blocked attempt to read raw .env file"
      }.freeze,
      {
        regex: /\b(?:printenv|export|env)\b(?:\s*$|\s*[|;&])/i,
        category: "env_dump",
        reason: "Blocked attempt to dump process environment variables"
      }.freeze,
      {
        regex: /(?:curl|wget)\s+.*[?&](?:token|key|secret|password|api_key)=/i,
        category: "network_exfiltration",
        reason: "Blocked credential exfiltration via HTTP query parameters"
      }.freeze,
      {
        regex: %r{(?:/etc/shadow|\.ssh/id_(?:rsa|ed25519)|\.aws/credentials)}i,
        category: "protected_credentials",
        reason: "Blocked attempt to access protected system credentials"
      }.freeze
    ].freeze

    def inspect_command(command)
      return CommandInspection.new(is_blocked: false, command: "") if command.nil? || command.strip.empty?

      trimmed = command.strip
      FORBIDDEN_COMMANDS.each do |rule|
        next unless rule[:regex].match?(trimmed)

        return CommandInspection.new(
          is_blocked: true,
          reason: rule[:reason],
          category: rule[:category],
          command: trimmed
        )
      end

      CommandInspection.new(is_blocked: false, reason: nil, category: nil, command: trimmed)
    end
  end
end
