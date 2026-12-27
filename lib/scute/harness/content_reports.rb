# frozen_string_literal: true

require "time"

module Scute
  class Harness
    # What a Run does with content detections: scanning the model's own
    # text, and telling Scute what the content guard found (counts per kind,
    # never the text).
    module ContentReports
      # The tool name a detection in the model's own output is reported under.
      MODEL_OUTPUT = "model"
      # Detections go to Scute in batches of this many, this long after the first one queued.
      FINDINGS_BATCH = 50
      FINDINGS_DELAY = 0.25
      FINDINGS_KEPT = 500

      # text: the cleaned text. findings: [{ kind:, match:, sub: }] (match
      # stays in your process). kinds: { "secret:jwt" => 1, "email" => 2 }.
      Scanned = Data.define(:text, :findings, :kinds)

      # Check text the model wrote before it leaves your app: credentials and
      # the PII kinds of the harness's content guard come back replaced
      # ("[secret removed]"), with what was found. Pass options (those of
      # Scute::Guards.content) to scan with other settings than the guard's.
      # Without a content guard, credentials only.
      #
      #   reply = run.scan(answer).text
      def scan(text, **options)
        guard = content_guard(options)
        scanned = guard.scan(text.to_s, :output)
        report_finding(tool: MODEL_OUTPUT, where: "output", action: "redacted", kinds: scanned.kinds) if scanned.findings.any? && guard.reports?
        Scanned.new(text: scanned.value, findings: scanned.findings, kinds: scanned.kinds)
      end

      # @api private: a detection to tell Scute about. Queued and sent a
      # moment later in one request, off the tool call's path; only when the
      # harness has credentials (the secret key or a task token).
      def report_finding(tool:, where:, action:, kinds:)
        return if kinds.empty? || !reports_findings?

        @lock.synchronize do
          queue = (@findings ||= [])
          queue << { tool: tool.to_s, where: where.to_s, action: action.to_s, kinds: kinds, at: Time.now.utc.iso8601(3) }
          queue.shift(queue.size - FINDINGS_KEPT) if queue.size > FINDINGS_KEPT
          @findings_timer ||= findings_timer
        end
        nil
      end

      # Send the content detections still queued for Scute now. They go out
      # on their own shortly after the first one queued; call this before a
      # short-lived process exits. Never raises: a report that fails is dropped.
      def flush_findings
        sending = @lock.synchronize do
          @findings_timer = nil
          @findings_sending ||= Mutex.new
        end
        sending.synchronize do
          loop do
            batch = next_findings
            break if batch.empty?

            send_findings(batch)
          end
        end
        nil
      rescue StandardError
        nil
      end

      private

      # Detections still queued go out before the run closes, while the task token works.
      def close!(verb)
        flush_findings
        super
      end

      def findings_timer
        thread = Thread.new do
          sleep FINDINGS_DELAY
          flush_findings
        end
        thread.report_on_exception = false
        thread
      end

      def content_guard(options)
        return Guards.content(**options) unless options.empty?

        harness.guards.find { |g| g.is_a?(Guards::Content) } || (@own_content ||= Guards.content)
      end

      # Never without credentials: reporting doesn't start a task it can't, or make a call that can't be signed.
      def reports_findings?
        return false if @findings_off || harness.findings_unsupported

        harness.client.secret? || !@given_token.to_s.empty?
      end

      def next_findings
        @lock.synchronize do
          queue = (@findings ||= [])
          next queue.shift(FINDINGS_BATCH) if reports_findings?

          queue.clear
          []
        end
      end

      def send_findings(batch)
        token # starts the task when there isn't one yet, so the report can name it
        task = @given_token ? @whoami&.fetch("task", nil) : state["task_id"]
        agent_call(:post, "/agent/findings", body: { findings: batch.map { |f| f.merge(task: task) } })
      rescue APIError => e
        # 404: an API without this endpoint. Other refusals: this run can't report; stop trying.
        if e.status == 404
          harness.findings_unsupported = true
        elsif e.status&.between?(400, 499) && ![408, 429].include?(e.status)
          @findings_off = true
        end
      rescue Error
        nil # dropped: couldn't reach Scute, or nothing to sign the call with
      end
    end

    # Prepended, so closing a run sends its queued detections first.
    Run.prepend(ContentReports)
  end
end
