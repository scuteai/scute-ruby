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
      # What the API takes in one finding: this many kinds, names and a tool name of this length.
      KINDS_MAX = 20
      NAME_MAX = 40
      TOOL_MAX = 200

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
      # moment later in one request, off the tool call's path. Reporting
      # never starts a task: without a live task token the detection waits
      # in the queue (the oldest are dropped past FINDINGS_KEPT) and goes
      # out once the run has one.
      def report_finding(tool:, where:, action:, kinds:)
        return unless reports_findings?

        counted = ContentReports.report_kinds(kinds)
        return if counted.empty?

        @lock.synchronize do
          queue = (@findings ||= [])
          queue << { tool: ContentReports.report_tool(tool), where: where.to_s, action: action.to_s, kinds: counted,
                     at: Time.now.utc.iso8601(3) }
          queue.shift(queue.size - FINDINGS_KEPT) if queue.size > FINDINGS_KEPT
        end
        schedule_findings
        nil
      end

      # Send the content detections still queued for Scute now. They go out
      # on their own shortly after the first one queued; call this before a
      # short-lived process exits. Never raises: a report that fails is
      # dropped. Without a task token (the run hasn't started its task yet)
      # nothing is sent and the queue is kept.
      def flush_findings
        sending = @lock.synchronize do
          @findings_timer = nil
          @findings_sending ||= Mutex.new
        end
        sending.synchronize do
          loop do
            bearer, batch = next_findings
            break if batch.empty?

            send_findings(bearer, batch)
          end
        end
        nil
      rescue StandardError
        nil
      end

      # Kind counts as the API accepts them, whatever a provider called its
      # kinds: lowercase names of letters, digits, "_", "." and "-" (anything
      # else becomes "_"), starting with a letter or digit, at most 40
      # characters, with one optional ":subkind" of the same form; whole
      # counts above 0; at most 20 kinds, the first 19 as they are and the
      # rest counted together as "other". A name with nothing usable in it
      # is "other" too. The API refuses a whole batch over one name it
      # doesn't accept, so every report goes through this.
      def self.report_kinds(kinds)
        out = {}
        kinds.each do |raw, n|
          count = whole(n)
          next unless count.positive?

          family, sub = raw.to_s.split(":", 2)
          family = report_name(family)
          family = "other" if family.empty?
          sub = report_name(sub)
          name = sub.empty? ? family : "#{family}:#{sub}"
          out[name] = out.fetch(name, 0) + count
        end
        return out if out.size <= KINDS_MAX

        kept = out.first(KINDS_MAX - 1).to_h
        kept["other"] = kept.fetch("other", 0) + out.drop(KINDS_MAX - 1).sum { |_, count| count }
        kept
      end

      # A tool name as the API takes it: trimmed, at most 200 characters, never empty.
      def self.report_tool(tool)
        name = tool.to_s.scrub("_").strip[0, TOOL_MAX]
        name.empty? ? "unknown" : name
      end

      # @api private: one half of a kind name, [a-z0-9][a-z0-9_.-]{0,39}; empty when nothing usable is left.
      def self.report_name(raw)
        raw.to_s.scrub("_").gsub(/[^A-Za-z0-9_.-]/, "_").downcase(:ascii).sub(/\A[_.-]+/, "")[0, NAME_MAX]
      end

      # @api private
      def self.whole(count)
        Float(count).floor
      rescue ArgumentError, TypeError, FloatDomainError
        0
      end

      private

      # Detections still queued go out before the run closes, while the task token works.
      def close!(verb)
        flush_findings
        super
      end

      # Detections that waited for a task token can go out once the run has started its task.
      def mint!
        minted = super
        schedule_findings
        minted
      end

      def schedule_findings
        @lock.synchronize do
          next if @findings_timer || @findings.nil? || @findings.empty?

          @findings_timer = findings_timer
        end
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

      # Never without credentials: with neither the secret key nor a task token there is nothing to wait for.
      def reports_findings?
        return false if @findings_off || harness.findings_unsupported

        harness.client.secret? || !@given_token.to_s.empty?
      end

      # The task token this run already holds, if it's live. Never starts a task.
      def held_token
        s = state
        return nil if s["closed"]
        return @given_token unless @given_token.to_s.empty?

        s["token"] if s["token"] && !expiring?(s)
      end

      # [token, batch]: nothing while the run holds no task token (the queue waits).
      def next_findings
        @lock.synchronize do
          queue = (@findings ||= [])
          unless reports_findings?
            queue.clear
            next [nil, []]
          end
          bearer = held_token
          next [nil, []] unless bearer

          [bearer, queue.shift(FINDINGS_BATCH)]
        end
      end

      # The findings POST and nothing else: no task is started and whoami is not asked.
      def send_findings(bearer, batch)
        task = state["task_id"] || @whoami&.fetch("task", nil)
        harness.client.http.request(:post, harness.client.auth_path("/agent/findings"), bearer: bearer,
                                                                                        body: { findings: batch.map { |f| f.merge(task: task) } },
                                                                                        idempotent: false)
      rescue APIError => e
        # 404: an API without this endpoint. 401, 403: this run's token can't report.
        # Anything else (a refused batch, a throttle) costs that batch only.
        if e.status == 404
          harness.findings_unsupported = true
        elsif [401, 403].include?(e.status)
          @findings_off = true
        end
      rescue StandardError
        nil # dropped: couldn't reach Scute
      end
    end

    # Prepended, so closing a run sends its queued detections first.
    Run.prepend(ContentReports)
  end
end
