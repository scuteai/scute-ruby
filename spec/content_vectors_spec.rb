# frozen_string_literal: true

require "json"

# The vectors every SDK runs: spec/fixtures/content-vectors.json is a copy of
# js/packages/harness/src/__tests__/fixtures/content-vectors.json. A vector
# that changes there has to change here.
RSpec.describe "content vectors" do
  # The fixture keeps made-up credentials apart with {-} so secret scanners leave the file alone.
  plain = ->(value) { JSON.parse(JSON.generate(value).gsub("{-}", "")) }
  vectors = JSON.parse(File.read(File.join(__dir__, "fixtures", "content-vectors.json"), encoding: "UTF-8"))["vectors"].map do |v|
    v.merge("input" => plain.call(v["input"]), "expect" => plain.call(v["expect"]))
  end

  names = { "secretsInArgs" => :secrets_in_args }

  def options_for(raw, names)
    raw.to_h do |key, value|
      value = value.map(&:to_sym) if value.is_a?(Array)
      value = value.to_sym if value.is_a?(String)
      [names.fetch(key, key.to_sym), value]
    end
  end

  def stringified(value) = JSON.parse(JSON.generate(value))

  # Kind counts as they're sent to POST /agent/findings: the API refuses a whole batch over one name it doesn't accept.
  describe "report kinds" do
    JSON.parse(File.read(File.join(__dir__, "fixtures", "content-vectors.json"), encoding: "UTF-8"))["reportKinds"].each do |c|
      it c["name"] do
        out = Scute::Harness::ContentReports.report_kinds(c["input"])
        expect(out.to_a).to eq(c["expect"].to_a) # same names, counts and order
        expect(out.size).to be <= 20
        expect(out.keys).to all(match(/\A[a-z0-9][a-z0-9_.-]{0,39}(?::[a-z0-9][a-z0-9_.-]{0,39})?\z/))
      end
    end
  end

  it "has vectors" do
    expect(vectors.size).to be > 60
  end

  vectors.each do |v|
    it v["name"] do
      guard = Scute::Guards.content(**options_for(v["options"], names), report: false)
      expected = v["expect"]
      output = expected.key?("output") ? expected["output"] : v["input"]
      where = v["where"].to_sym

      scanned = guard.scan(v["input"], where)
      expect(scanned.kinds).to eq(expected["kinds"])
      expect(stringified(scanned.value)).to eq(output)

      run = harness(FakeScute.new, guards: [guard]).run(acts_for: "user1")
      case where
      when :result
        expect(stringified(run.after("read_record", {}, v["input"]))).to eq(output)
      when :output
        out = run.scan(v["input"])
        expect(out.text).to eq(output)
        expect(out.kinds).to eq(expected["kinds"])
      else
        verdict = run.check("send_note", v["input"])
        expect(verdict.kind.to_s).to eq(expected["decision"])
        expect(verdict.decision.reason).to eq(expected["reason"]) if expected["reason"]
        expect(stringified(verdict.args)).to eq(output) if verdict.kind == :transform
        expect(stringified(verdict.args)).to eq(v["input"]) if verdict.kind == :proceed
      end
    end
  end
end
