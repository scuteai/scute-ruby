# Changelog

## Unreleased

- Harness: `Scute::Guards.content` detects more credentials, each with its own sub-kind: Scute keys (`scak_` too), AWS temporary key ids (`ASIA`) and secret access keys next to a key id or their label, Google API keys and OAuth client secrets, GCP service-account keys, Azure storage keys and SAS signatures, Slack webhook URLs, Stripe webhook secrets, npm, PyPI, GitLab, SendGrid, Twilio and Anthropic/OpenAI keys, fine-grained GitHub tokens, passwords inside URLs (`scheme://user:pass@host`), `Authorization: Bearer/Basic` values and labelled assignments (`password=`, `api_key:`) that read as a credential. A private key block is redacted from header to footer, not only its header line. New opt-in `pii:` kinds: `:iban` (country length and mod 97), `:ip` (IPv4 and IPv6) and `:dob` (a date after a birth label). An unknown `pii:` kind raises `ArgumentError`.
- Harness: content guard options `args:` (`:allow` by default, `:redact`, `:block`) for the `pii:` kinds in tool arguments, `secrets_in_args:` (`:block` by default, `:redact`) for credentials in arguments, and `placeholders: :detailed` for `[secret:aws_access_key removed]`. Redacted arguments reach the tool through the `transform` decision (reason `args_redacted`); blocked personal data is a deny with reason `pii_in_args`.
- Harness: the content guard reads a string value with its key as a label (`{ password: "..." }`), scans and redacts hash keys, and looks behind invisible characters (zero-width and bidi marks) for instructions and hidden findings. Redaction replaces a finding where it was found; a credential wins over personal data inside it (a phone-like run of digits in a key no longer splits the key).
- Harness: `run.scan(text)` cleans text the model wrote with the harness's content guard (credentials only without one; options of `Scute::Guards.content` override) and returns `text`, `findings` and `kinds`. `guard.scan(value, where)` does the same for any value.
- Harness: content detections are reported to Scute as counts per kind (`POST /v1/auth/:app_id/agent/findings`, task token), never the matched text: queued, sent in one request about 0.25 s later from a background thread, in batches of 50. On when the harness has the secret key or the run a task token; `report: false` turns it off. `run.flush_findings` sends what is queued now; `complete!` and `revoke!` do it first.
- Harness: reporting never starts a task and makes no call other than the findings request. Detections wait for the run's task token (at most 500, the oldest dropped) and go out once the run has started its task. A batch that fails is dropped and reporting goes on; only a 401 or 403 (this run) or a 404 (an API without the endpoint) stops it.
- Harness: reported kind names are made into what the API accepts, whatever a provider calls its kinds: lowercase letters, digits, `_`, `.` and `-` (anything else becomes `_`), starting with a letter or digit, 40 characters at most, one optional `:subkind`, and at most 20 kinds per detection with the rest counted as `other`. The tool name is cut to 200 characters.
- Harness: a hyphenated name starting with `sk-` and holding no digit (`sk-button-primary-large-rounded`) is no longer read as a key.

- `scute_authorize!` raises `Scute::Unauthenticated` and `scute_can?` returns false when nobody is signed in, before any call to Scute (a check never runs without a user id). With `Scute::Authorization` and `Scute::Authentication` included in either order, `scute_user_id` is nil when signed out.
- Harness: `run.snapshot` no longer shows the task token, and masks challenge tokens and a pending verification's token as `"***"`. `inspect` on `Scute::Client`, `Scute::Harness` and runs never shows the secret key or a token.
- Harness: `guards.args` applies `min`/`max` to numbers passed as strings (`"900"`), and guides "has to be a number" when the string isn't one.
- Harness: a person's confirmation (`run.confirm`) is spent only when the call runs, not when another guard stops it.
- Harness: `revoke!` and `complete!` on a run with a task token from your backend (`run(token:)`) end the run's session with that token.
- `Scute::ClientIP.parse` refuses IPv6 zone ids (`fe80::1%eth0`). Documented that Rack trusts private-network peers as proxies.
- `scute.tokens.verify` reports an `alg: none` token as `:algorithm` (it was `:malformed` because the empty signature was dropped).

## 0.3.0

- The end user's IP address: `Scute::Client.new(client_ip:)` and `client.with_client_ip(ip)` send it as `X-Scute-Client-IP` on calls made with the secret key, so Scute checks the sign-ins your server starts or completes against the workspace's IP rules (without it they are not checked). `Scute::ClientIP.with(ip) { }` sets it for any client in the block. `Scute::ClientIP::Middleware` (Rack) and the controller concerns (`scute_client_ip`) fill it from the request with `request.remote_ip` in Rails or `Rack::Request#ip`, never reading `X-Forwarded-For` themselves. Only one IPv4 or IPv6 address is sent: a value you pass that isn't one raises `ArgumentError`, one read from a request is skipped.
- Harness: a run closes for good when Scute pauses its agent for going over its budget (`budget_exceeded`), and never starts a new task for it. `run.request_plan(calls, reason:)` files several calls for one review and `run.plan_status` shows it; after approval each step runs once with exactly its arguments. `run.preview(tool, args)` is a dry run that uses nothing up. `run.report_tools(definitions)` reports a hash of each tool definition so Scute notices drift, and `Scute::Guards.decoy(tools)` refuses a decoy tool, reports it and closes the run. Same behavior as @scute/harness.
- `users.previous_accounts(id)` lists a user's earlier, deleted accounts (someone deleted who signs in again gets a fresh account), and `users.merge(id, from:)` merges one into the live account: roles, passkeys, MFA methods and data move over, history stays on the old account.
- `users.find_by_identifier` searches the app's users with the secret key and keeps only an exact match: the email in any case, or the phone number as digits. It returns nil when nobody by that identifier uses the app, never creates a user, makes no call for a blank identifier, and looks at up to 10 pages of 100.
- `sessions.list` and `sessions.revoke` are documented as working with the secret key alone.
- Properties: `run.property(name)` reads one of the app's secrets inside a tool with the task token; `run.sign(name, claims:)` / `sign(name, data:)` signs with one of the app's key pairs (the private key never leaves Scute).

## 0.2.0

- Authentication: `scute.tokens.verify` checks your users' access tokens locally (RS256 with the app's JWKS, cached, re-read on key rotation at most once a minute, expiry with 30s leeway, the token must be this app's, user sessions only). `remote: true` also asks Scute that the session is live.
- `Scute::Authentication` for controllers: `scute_authenticate!`, `scute_session`, `scute_user_id`, `scute_signed_in?`; reads X-Authorization, a bearer header or the browser SDK's cookie. With `Scute::Authorization`, checks run as the signed-in user and carry the impersonation context.
- `scute.users`: list, get, find by identifier, create, invite, update, activate, deactivate, delete; impersonate, impersonations, stop_impersonating.
- `scute.sessions`: current_user, refresh, sign_out (with the user's tokens); list and revoke (secret key).

## 0.1.0

- `Scute::Client`: authorization checks (single and batch), permissions, authorized users, data filters, step-up challenges, the signed policy snapshot, access requests, and agent management (register, suspend, tasks, delegation assertions).
- `Scute::Authorization`: `scute_authorize!` and `scute_can?` for controllers.
- Hardening (same as @scute/harness): approvals bound to the exact call, proofs spent last, arguments as `context.args`, per-person run state, revoked tasks close the run, budgets reserved under a lock, linear-time content patterns that scan serialized objects and redact when flagging, token-boundary grounding over nested arguments.
- Human steps with the task token (verify, submit a code, push status, reviewer approvals) and `say` lines; human tools for the model (`run.human_tools`, `run.ruby_llm_human_tools`).
- `Scute::Harness`: guards around the agents you build (permissions, verify_person, approval, requester_only, grounding, args, budget, content, define), runs with task tokens, verification and approvals, memory and Rails.cache stores, and a RubyLLM adapter.
