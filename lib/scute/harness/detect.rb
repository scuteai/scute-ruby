# frozen_string_literal: true

module Scute
  class Harness
    # Pattern detectors for the content guard: credentials and personal data
    # in a piece of text, as spans. The TypeScript and Python SDKs carry the
    # same rules; the shared vectors in spec/fixtures/content-vectors.json
    # keep the three aligned.
    #
    # Every pattern starts only where a token starts (the lookbehinds) or at
    # a literal, and has bounded repeats without nested quantifiers, so
    # matching stays linear on hostile input.
    module Detect
      PII_KINDS = %i[ssn card email phone iban ip dob].freeze

      # One detection: kind is :secret or a PII kind, sub names the detector,
      # start and stop are character offsets (stop is exclusive).
      Span = Struct.new(:kind, :sub, :start, :stop, :rank)

      # re: the pattern. group: the finding is capture group 1, which always
      # ends the match. fit: keeps the match (true), drops it (false), or
      # returns the leading part of it to keep.
      Rule = Struct.new(:sub, :re, :group, :fit)

      PLACEHOLDER = /
        \A(?:\$\{?[A-Za-z_][A-Za-z0-9_]{0,63}\}?|<[^<>]{1,64}>|\{\{?[^{}]{1,64}\}\}?|\[[^\[\]]{1,64}\]|%[sd]|x{3,}|\*{3,}|\.{3,}
          |pass(?:word|wd|w0rd)?|pwd|secret|token|redacted|placeholder|null|none|nil|true|false|undefined
          |(?:your|my|change|example|test|dummy|sample|fake)[A-Za-z0-9_-]{0,40})\z
      /xi

      # Country code and total length, from the IBAN registry.
      IBAN_LENGTHS = "AD24AE23AL28AT20AZ28BA20BE16BG22BH22BR29BY28CH21CR22CY28CZ24DE22DK18DO28EE20EG29ES24FI18FO18FR27GB22GE22GI23GL18GR27" \
                     "GT28HR21HU28IE22IL23IQ23IS26IT27JO30KW30KZ20LB28LC32LI21LT20LU20LV21MC27MD24ME22MK19MR27MT31MU30NL18NO15PK24PL28PS29" \
                     "PT25QA29RO24RS22SA24SC31SE24SI19SK24SM27ST25SV28TL23TN24TR26UA29VA22VG24XK20"
      IBAN_LENGTH = IBAN_LENGTHS.scan(/([A-Z]{2})([0-9]{2})/).to_h { |country, length| [country, length.to_i] }.freeze

      module_function

      def luhn?(digits)
        sum = digits.reverse.chars.each_with_index.sum do |c, i|
          d = c.to_i
          d *= 2 if i.odd?
          d > 9 ? d - 9 : d
        end
        (sum % 10).zero?
      end

      def card?(match)
        digits = match.gsub(/\D/, "")
        digits.length.between?(13, 19) && luhn?(digits)
      end

      # Shannon entropy, in bits per character.
      def entropy(value)
        n = value.length.to_f
        value.each_char.tally.each_value.sum { |c| -(c / n) * Math.log2(c / n) }
      end

      def placeholder?(value) = value.match?(PLACEHOLDER)

      # A value after a label ("password=", "Bearer ") that reads as a
      # credential, not a word, an identifier or a path: a digit and a letter,
      # then either three character classes or a long single-case token, and
      # enough entropy.
      def looks_secret?(value)
        return false if value.length < 8 || placeholder?(value) || value.start_with?("/", "~")

        digits = value.count("0-9")
        lower = value.count("a-z")
        upper = value.count("A-Z")
        symbols = value.count("^A-Za-z0-9_\\-")
        return false if digits.zero? || (lower + upper).zero?

        classes = [digits, lower, upper, symbols].count(&:positive?)
        if classes < 3
          token = value.length >= 16 && digits >= 4 && lower + upper >= 4 && digits + lower + upper == value.length
          return false unless token
        end
        entropy(value) >= 3.0
      end

      def mixed?(value) = value.match?(/[0-9]/) && value.match?(/[A-Za-z]/)

      # ISO 13616: the right length for the country, and mod 97 of the rearranged number is 1.
      def iban_valid?(compact)
        return false unless compact.length == IBAN_LENGTH[compact[0, 2]]

        rem = 0
        "#{compact[4..]}#{compact[0, 4]}".each_char do |ch|
          code = ch.ord
          n = code >= 65 ? code - 55 : code - 48
          rem = n > 9 ? ((rem * 100) + n) % 97 : ((rem * 10) + n) % 97
        end
        rem == 1
      end

      # The leading part of a candidate that is a valid IBAN (the pattern can run into the next word).
      def iban_fit(match)
        candidate = match
        loop do
          return candidate if iban_valid?(candidate.delete(" "))

          cut = candidate.rindex(" ")
          return false if cut.nil? || cut < 15

          candidate = candidate[0, cut]
        end
      end

      # A full or "::"-compressed IPv6 address; hex-only words like "ab::cd" need a digit or a third colon.
      def ipv6?(match)
        groups = match.split(":", -1)
        colons = groups.length - 1
        return false if colons < 2 || colons > 7 || groups.any? { |g| g.length > 4 }
        return false if match.index("::") != match.rindex("::") || match.include?(":::")
        return colons == 7 && groups.none?(&:empty?) unless match.include?("::")

        !lone_colon_at_an_end?(match) && (colons >= 3 || match.match?(/[0-9]/))
      end

      def lone_colon_at_an_end?(match)
        (match.start_with?(":") && !match.start_with?("::")) || (match.end_with?(":") && !match.end_with?("::"))
      end

      B = "(?<![A-Za-z0-9_-])"
      IGNORE_CASE = Regexp::IGNORECASE

      def self.rule(sub, source, group: false, fit: nil, flags: 0) = Rule.new(sub, Regexp.new(source, flags), group, fit)

      ASSIGNMENT = "(?:passwd|password|passphrase|secret|api[_-]?key|(?:access|refresh|auth|bearer|session|id|api)[_-]?token" \
                   "|(?<![A-Za-z0-9_-])token|access[_-]?key|private[_-]?key|secret[_-]?key)" \
                   "[\"']?[ \\t]{0,3}(?::|=>?)[ \\t]{0,3}[\"']?([A-Za-z0-9_+/=!@#%^*~-]{8,256})(?![^ \\t\\r\\n\"',;&)}\\]])"

      # Credentials, most specific first: where two start together the earlier rule keeps the span.
      SECRET_RULES = [
        rule("jwt", "(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{10,4096}\\.eyJ[A-Za-z0-9_-]{10,8192}\\.[A-Za-z0-9_-]{10,4096}"),
        rule("anthropic_api_key", "#{B}sk-ant-[A-Za-z0-9_-]{20,256}"),
        rule("openai_api_key", "#{B}sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}"),
        # A digit somewhere: hyphenated names ("sk-button-primary-large-rounded") are not keys.
        rule("sk_api_key", "#{B}sk-[A-Za-z0-9_-]{20,256}", fit: ->(v) { v.match?(/[0-9]/) }),
        rule("stripe_key", "#{B}[sr]k_live_[A-Za-z0-9]{16,256}"),
        rule("stripe_webhook_secret", "#{B}whsec_[A-Za-z0-9]{24,256}"),
        rule("aws_secret_key", "(?:AKIA|ASIA)[0-9A-Z]{16}[^A-Za-z0-9/+]{1,40}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])", group: true),
        rule("aws_secret_key", "secret[_-]?access[_-]?key[\"']?[ \\t]{0,3}(?::|=>?)[ \\t]{0,3}[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
             group: true, flags: IGNORE_CASE),
        rule("aws_access_key", "#{B}(?:AKIA|ASIA)[0-9A-Z]{16}"),
        rule("github_token", "#{B}(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"),
        rule("gitlab_token", "#{B}glpat-[A-Za-z0-9_-]{20,64}"),
        rule("slack_token", "#{B}xox[abprs]-[A-Za-z0-9-]{10,255}"),
        rule("slack_webhook", "https://hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{20,200}"),
        rule("scute_key", "#{B}(?:sct|scak)_[A-Za-z0-9_-]{16,256}"),
        rule("google_api_key", "#{B}AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
        rule("google_oauth_secret", "#{B}GOCSPX-[A-Za-z0-9_-]{24,64}"),
        rule("azure_access_key", "(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{43,128}={0,2})", group: true),
        rule("azure_sas", "(?<![A-Za-z0-9])sv=[0-9]{4}-[0-9]{2}-[0-9]{2}[A-Za-z0-9%&=:.+/_-]{0,400}?&sig=([A-Za-z0-9%+/_-]{43,100}={0,2})",
             group: true),
        rule("azure_sas", "[?&;]sig=([A-Za-z0-9%+/_-]{43,100}={0,2})(?=&[A-Za-z0-9%&=:.+/_-]{0,400}?sv=[0-9]{4}-[0-9]{2}-[0-9]{2})",
             group: true),
        rule("npm_token", "#{B}npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", fit: method(:mixed?)),
        rule("pypi_token", "#{B}pypi-Ag[A-Za-z0-9_-]{60,512}"),
        rule("sendgrid_key", "#{B}SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
        rule("twilio_key", "#{B}SK[0-9a-f]{32}(?![A-Za-z0-9])"),
        rule("url_credentials",
             "(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}://[^ \\t\\r\\n:@/?#]{0,128}:([^ \\t\\r\\n@/?#]{1,256})(?=@[A-Za-z0-9\\[])",
             group: true, fit: ->(v) { !placeholder?(v) }),
        rule("authorization", "#{B}(?:bearer|basic)[ \\t]{1,3}([A-Za-z0-9._~+/-]{16,4096}={0,2})(?![A-Za-z0-9._~+/=-])",
             group: true, fit: method(:looks_secret?), flags: IGNORE_CASE),
        rule("assignment", ASSIGNMENT, group: true, fit: method(:looks_secret?), flags: IGNORE_CASE)
      ].freeze

      MONTH = "(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}"
      DATE = "(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}[/.-][0-9]{1,2}[/.-](?:[0-9]{4}|[0-9]{2})" \
             "|[0-9]{1,2} #{MONTH} [0-9]{4}|#{MONTH} [0-9]{1,2},? [0-9]{4})".freeze
      OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"

      PII_RULES = {
        ssn: [Rule.new(nil, /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/, false, nil)],
        card: [Rule.new(nil, /(?<![\d-])\d(?:[ -]?\d){12,18}(?!\d)/, false, method(:card?))],
        email: [Rule.new(nil, /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}(?![A-Za-z0-9-])/,
                         false, nil)],
        phone: [Rule.new(nil, /(?<![\d+])(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)/, false, nil)],
        iban: [rule(nil, "(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}(?![A-Za-z0-9])", fit: method(:iban_fit))],
        ip: [
          rule(nil, "(?<![A-Za-z0-9.])#{OCTET}(?:\\.#{OCTET}){3}(?![0-9])(?!\\.[0-9])"),
          rule(nil, "(?<![A-Za-z0-9:.])[0-9A-Fa-f:]{2,39}(?![A-Za-z0-9:.])", fit: method(:ipv6?))
        ],
        # Only a date that follows a birth label: a bare date is not a date of birth.
        dob: [
          rule(nil, "(?<![A-Za-z])(?:date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|dob|born(?: on)?)" \
                    "[\"']?[ \\t]{0,3}[:=]?[ \\t]{0,3}[\"']?(#{DATE})(?![0-9])", group: true, flags: IGNORE_CASE)
        ]
      }.freeze

      PEM_HEADER = /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----/
      PEM_FOOTER = /-----END [A-Z ]{0,40}PRIVATE KEY-----/
      # The longest key body redacted as one block; past this only the header line is.
      PEM_MAX = 16_384

      def each_match(text, pattern) = text.to_enum(:scan, pattern).map { Regexp.last_match }

      # Private key blocks, header through footer. Footers are found once,
      # left to right, so a text full of headers stays linear. A header with
      # no footer in reach is reported alone (and as open_from).
      def pem_blocks(text)
        spans = []
        open_from = -1
        return [spans, open_from] unless text.include?("-----BEGIN ")

        footers = each_match(text, PEM_FOOTER)
        at = 0
        last = 0
        each_match(text, PEM_HEADER).each do |header|
          start = header.begin(0)
          body = header.end(0)
          next if start < last

          at += 1 while at < footers.length && footers[at].begin(0) < body
          footer = footers[at]
          sub = pem_sub(text, start)
          if footer && footer.begin(0) - body <= PEM_MAX
            last = footer.end(0)
          else
            open_from = start if footer.nil? && open_from.negative?
            last = body
          end
          spans << Span.new(:secret, sub, start, last, 0)
        end
        [spans, open_from]
      end

      def pem_sub(text, start)
        before = text[[start - 32, 0].max...start].delete(" \t\\")
        before.end_with?('"private_key":"') ? "gcp_service_account_key" : "private_key"
      end

      def matches(text, rule, kind, rank, out)
        each_match(text, rule.re).each do |m|
          value = rule.group ? m[1] : m[0]
          # A group always ends its match, so its start follows from the end.
          start = m.end(0) - value.length
          if rule.fit
            fitted = rule.fit.call(value)
            next unless fitted

            value = fitted if fitted.is_a?(String)
          end
          next if value.empty?

          out << Span.new(kind, rule.sub, start, start + value.length, rank)
        end
      end

      # Left to right; where two start together the lower rank wins, and anything overlapping a kept span is dropped.
      def sweep(found)
        kept = []
        stop = 0
        found.sort_by { |s| [s.start, s.rank] }.each do |span|
          next if span.start < stop

          kept << span
          stop = span.stop
        end
        kept
      end

      def secret_spans(text)
        found, open_from = pem_blocks(text)
        SECRET_RULES.each_with_index { |rule, i| matches(text, rule, :secret, i + 1, found) }
        [sweep(found), open_from]
      end

      # Everything the configured detectors find in a text, left to right and
      # without overlaps: [spans, open_from]. Credentials win over personal
      # data; among credentials the more specific rule wins, among PII kinds
      # the one asked for first. open_from is where a key block starts that
      # has no footer yet (-1: none).
      def detect(text, secrets: true, pii: [])
        return [[], -1] if text.empty?

        credentials, open_from = secrets ? secret_spans(text) : [[], -1]
        personal = []
        pii.each_with_index { |kind, i| PII_RULES.fetch(kind).each { |rule| matches(text, rule, kind, i, personal) } }

        spans = credentials.dup
        s = 0
        sweep(personal).each do |span|
          s += 1 while s < credentials.length && credentials[s].stop <= span.start
          next if s < credentials.length && credentials[s].start < span.stop

          spans << span
        end
        [spans.sort_by(&:start), open_from]
      end

      # "[secret removed]", or "[secret:aws_access_key removed]" when detailed.
      def placeholder(kind, sub, detailed) = "[#{detailed && sub ? "#{kind}:#{sub}" : kind} removed]"

      # The text with each span replaced by its placeholder. Spans are sorted and don't overlap.
      def redact(text, spans, detailed: false)
        return text if spans.empty?

        out = +""
        at = 0
        spans.each do |span|
          out << text[at...span.start] << placeholder(span.kind, span.sub, detailed)
          at = span.stop
        end
        out << text[at..]
      end

      # The key a finding is counted under: "ssn", "secret:aws_access_key".
      def kind_key(kind, sub) = sub ? "#{kind}:#{sub}" : kind.to_s
    end
  end
end
