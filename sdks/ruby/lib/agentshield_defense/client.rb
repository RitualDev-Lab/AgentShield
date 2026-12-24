# frozen_string_literal: true

require "json"
require "open3"
require_relative "standalone"

module AgentShieldDefense
  # JSON-RPC 2.0 client communicating with the AgentShield sidecar daemon
  # (`npx @ritualdev-lab/agentshield sidecar`), with pure-Ruby standalone fallback.
  class Client
    attr_reader :sidecar_command, :use_fallback

    def initialize(sidecar_command: nil, use_fallback: true, spawn_sidecar: true)
      @sidecar_command = sidecar_command
      @use_fallback = use_fallback
      @stdin = nil
      @stdout = nil
      @wait_thr = nil
      @req_id = 0
      @rpc_mutex = Mutex.new
      @fallback_engine = use_fallback ? StandaloneEngine.new : nil
      @fallback_sandbox = use_fallback ? CommandSandbox.new : nil

      start_sidecar if spawn_sidecar && (!sidecar_command.nil? || cli_available?)
    end

    def sidecar_active?
      !@wait_thr.nil? && @wait_thr.alive?
    end

    def scan(text)
      res = call_rpc("shield.scan", { text: text.to_s })
      return res if res.is_a?(ScanResult)

      findings = Array(res["findings"]).map do |f|
        Finding.new(
          pattern_id: f["patternId"],
          pattern_name: f["patternName"],
          category: f["category"],
          severity: f["severity"],
          raw: f["raw"],
          redacted: f["redacted"]
        )
      end
      ScanResult.new(has_secrets: !!res["hasSecrets"], findings: findings)
    end

    def scan_and_redact(text, mask_style: "token")
      res = call_rpc("shield.scanAndRedact", { text: text.to_s, maskStyle: mask_style.to_s })
      return res if res.is_a?(RedactResult)

      findings = Array(res["findings"]).map do |f|
        Finding.new(
          pattern_id: f["patternId"],
          pattern_name: f["patternName"],
          category: f["category"],
          severity: f["severity"],
          raw: f["raw"],
          redacted: f["redacted"]
        )
      end
      count = res["totalFound"] || res["redactedCount"] || findings.length
      RedactResult.new(
        has_secrets: !!res["hasSecrets"],
        sanitized_text: res["sanitizedText"].to_s,
        findings: findings,
        redacted_count: count.to_i
      )
    end

    def rehydrate(text)
      res = call_rpc("shield.rehydrate", { text: text.to_s })
      return res[:rehydratedText] || res[:rehydrated_text] || res["rehydratedText"] || text.to_s if res.is_a?(Hash)

      res.to_s
    end

    def inspect_command(command)
      res = call_rpc("shield.inspectCommand", { command: command.to_s })
      return res if res.is_a?(CommandInspection)

      CommandInspection.new(
        is_blocked: !!res["isBlocked"],
        reason: res["reason"],
        category: res["category"],
        command: command.to_s.strip
      )
    end

    def close
      @stdin&.close unless @stdin&.closed?
      @stdout&.close unless @stdout&.closed?
      if @wait_thr&.alive?
        Process.kill("TERM", @wait_thr.pid)
        @wait_thr.join(1)
      end
    rescue StandardError
      nil
    ensure
      @stdin = nil
      @stdout = nil
      @wait_thr = nil
    end

    private

    def cli_available?
      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |dir|
        File.executable?(File.join(dir, "agentshield")) ||
          File.executable?(File.join(dir, "agentshield.cmd"))
      end
    end

    def resolved_command
      if @sidecar_command
        return @sidecar_command.is_a?(Array) ? @sidecar_command : [@sidecar_command, "sidecar"]
      end

      ["agentshield", "sidecar"]
    end

    def start_sidecar
      cmd = resolved_command
      stdin, stdout, _stderr, wait_thr = Open3.popen3(*cmd)
      @stdin = stdin
      @stdout = stdout
      @wait_thr = wait_thr
    rescue StandardError
      @stdin = nil
      @stdout = nil
      @wait_thr = nil
    end

    def call_rpc(method, params)
      unless sidecar_active?
        raise "AgentShield sidecar is not running and use_fallback=false" unless @use_fallback

        return call_fallback(method, params)
      end

      line = @rpc_mutex.synchronize do
        @req_id += 1
        req = { jsonrpc: "2.0", id: @req_id, method: method, params: params }
        @stdin.puts(JSON.generate(req))
        @stdin.flush
        @stdout.gets
      end

      raise "AgentShield sidecar closed unexpectedly" if line.nil? || line.empty?

      parsed = JSON.parse(line)
      if parsed["error"]
        err = parsed["error"]
        raise "AgentShield RPC error (#{err['code']}): #{err['message']}"
      end
      parsed["result"]
    rescue StandardError
      return call_fallback(method, params) if @use_fallback

      raise
    end

    def call_fallback(method, params)
      case method
      when "shield.scan"
        findings = @fallback_engine.scan(params[:text])
        ScanResult.new(has_secrets: !findings.empty?, findings: findings)
      when "shield.scanAndRedact"
        @fallback_engine.scan_and_redact(params[:text], mask_style: params[:maskStyle] || "token")
      when "shield.rehydrate"
        { rehydratedText: @fallback_engine.rehydrate(params[:text]) }
      when "shield.inspectCommand"
        @fallback_sandbox.inspect_command(params[:command])
      else
        raise NotImplementedError, "Method '#{method}' is not supported in fallback mode"
      end
    end
  end
end
