# Contributing content

This file holds the rules. [PARSER_GUIDE.md](PARSER_GUIDE.md) explains how to design, write and test a parser that meets
them.

## Prepare a change

1. Keep existing Log Type keys stable; they are referenced by installed configurations and events.
2. Make focused parser or metadata changes.
3. Add regression cases for changed behavior and important failure modes.
4. Use synthetic or sanitized logs that follow the test data rules below. Do not include real
   credentials, tokens, personal data, or confidential host/customer identifiers.
5. Record provenance for externally derived code or samples and retain applicable notices.

Use lowercase letters, digits, and underscores for Log Type keys and case filenames. Each case
contains a nonempty `raw_sample` and may contain dot-separated expected field assertions:

```yaml
raw_sample: 'Jun 14 15:16:01 host sshd[123]: Failed password for root from 192.0.2.10 port 51000 ssh2'
expected:
  class_uid: 3002
  type_uid: 300201
  status_id: 2
  user.name: root
  src_endpoint.ip: 192.0.2.10
  metadata.profiles: []
```

A case for an event the parser ignores names the exact reason instead of expected fields. Two more fields are optional:
`description` says what the case checks, and IRONCYDE shows it with the case; `ingested_at` is when the sample counts
as received, as a time with an offset.

```yaml
description: Cron runs a command.
raw_sample: 'Mar  1 10:00:00 web1 CRON[4242]: (root) CMD (/usr/bin/true)'
ingested_at: 2026-03-01T10:00:03Z
expected_ignored: cron job
```

Assertions cover meaningful stable values, not generated execution timestamps. A parser receives
the original raw text in `.message`, including when that text is JSON; decode it explicitly.

## Quality rules for this repository

IRONCYDE itself accepts simple parsers: a custom Log Type may map a handful of fields, cover one event
shape and carry a single case, and it installs and runs as long as its output is valid. The rules in
this section are stricter on purpose. They apply to the official content in this repository only.
CI enforces what IRONCYDE's strict content check covers (see [Validate](#validate)); reviewers check the
rest.

**Every branch has a case.**

- Each class a parser can emit, and each branch that shapes the event differently (an activity, an
  outcome, a fallback for a missing field, a placeholder for a required attribute), has at least one
  regression case.
- Each reason a parser ignores events for has at least one case with `expected_ignored`.
- Every other case asserts `class_uid`, `type_uid` and `metadata.profiles`, and beyond that the values the
  branch is there to produce. Assert absence with `null` where a branch must leave a field out.
- Write each class a parser emits as a literal (`class_uid = 4001`), so the strict check can find a class
  without a case.
- Failures cannot be asserted: a case fails when the parser aborts its sample for any reason but `ignored:`. Say in the
  parser's header what it rejects and why.
- Write what a case checks into its `description`, not into a comment: an installation keeps only the field.

**Every rejection has a reason.**

- `abort "ignored: <what it is>"` is for events the parser recognizes and that have no security value.
- Any other reason (`abort "no event name"`) means that the parser does not know the event or cannot read it. It is a
  gap to close, so never use it for known noise, and never hide an unknown event behind `ignored:`.
- Do not use a bare `no_match`, and keep values that differ in every event out of the reason. See
  [Decide what happens to each event](PARSER_GUIDE.md#decide-what-happens-to-each-event).

**The time is the event's own.**

- A parser never judges a time by the clock or the ingestion time, since events may be replayed or historical.
- A time that is present but unreadable is rejected. Only an event without any time gets `%ironcyde.ingested_at`.
- Each parser has a case for an event without a time, or without a year, that sets `ingested_at` and asserts `time`.
- See [Get the time right](PARSER_GUIDE.md#get-the-time-right).

**The output is valid OCSF and complete.**

- No validation errors, and no warnings other than missing recommended attributes: no deprecated class
  or attribute, and every `*_id` enum next to a caption carries the schema's caption for that ID
  (`status_id: 2` with `status: Failure`). For `99` (Other) the caption is the source's own word.
- `type_uid` is `class_uid * 100 + activity_id`, and the activity says what happened; do not default
  every event to the class's first activity.
- Fill recommended attributes where the source has the data: outcome (`status_id`, `status_code`,
  `status_detail`), `metadata.uid`, `metadata.original_time`, `metadata.log_name`, ports, protocols,
  byte counts, sessions, hashes. `content test --strict` lists what is still missing.
- Never invent a value. A missing severity is `0` (Unknown), not Medium; an unknown direction or device
  type is `0`; a bare executable name gets no made-up path. Where OCSF requires an attribute the source
  does not have (an actor, a device), the placeholder is the string `unknown`, and the case shows it.
- A record a class cannot represent (no address for a network class, no file for a file class) is
  rejected, not emitted invalid or bent into another shape.

**Observables are where OCSF puts them.**

- Host names, addresses, users, processes, hashes and URLs go to their OCSF attributes: `device`,
  `src_endpoint`/`dst_endpoint`, `actor`, `user`, `process`, `file.hashes`, `url`; in a finding, to
  `evidences` and `resources`. They are what observables are derived from; in `unmapped` they are lost.
- `unmapped` holds only what OCSF has no attribute for. Do not copy mapped values into it.
- Declare the profiles of the attributes a branch sets, exactly: no profile without one of its
  attributes, no profile attribute without its profile (see [OCSF profiles](#ocsf-profiles)).

**Parsers are robust and cheap.**

- A missing or mistyped field never aborts the parser, unless the event is useless without it (its time, or what
  its class requires), and never reads as a real value. In VRL,
  `to_int(null)` is `0`, `to_string(null)` is `""` and `get()` of a missing key is `null`, none of them
  an error, so `a ?? b` does not fall through to `b`: test for `null` or `""` and try the alternatives
  one by one.
- Parse the message once. Keep regular expressions few and anchored, and run them only in the branch
  that needs them.
- End with `. = compact(., array: false)`, so empty strings, nulls and empty objects do not reach the
  event while `metadata.profiles: []` stays.

## OCSF profiles

An OCSF profile adds optional attributes to a class. Which attributes belong to a profile depends on
the class: `device` is a core attribute of Process Activity (1007) but belongs to the `host` profile
in Authentication (3002), Network Activity (4001) and API Activity (6003); `actor` is core in
Authentication but belongs to `host` in Network Activity and Detection Finding (2004). An event that
sets a profile attribute must name that profile in `metadata.profiles`.

This matters for two reasons:

- **Observables**: IRONCYDE derives observables (host names, IP addresses, users, hashes, ...) from
  the event the way the OCSF schema defines them. Profile attributes yield observables only when the
  event declares their profile, so an undeclared `device` contributes no host name.
- **Validation**: OCSF validation reports a profile attribute whose profile is not declared as an
  error, and the content test fails that case.

To find the profiles a parser branch needs, take each attribute the branch sets, including nested
ones, and look it up in the class it emits, using the OCSF version in `metadata.version`:

1. On a class page of the [OCSF schema browser](https://schema.ocsf.io), profile attributes are marked
   with their profile; the class's own attribute list decides, not the object's general description.
2. For a nested attribute, check the object as well: `device.container` and `process.container`
   belong to the `container` profile, `process.euid` to `linux/linux_users` or `macos/macos_users`,
   and the `*_dt` time attributes to `datetime`, whichever class contains them.
3. Declare each such profile once. An attribute that lists several profiles needs only one of them.
   Core attributes need no declaration.

Declare the profiles per class and per branch, next to the code that sets the attributes, and only
when the branch really sets one of them (a finding without an action or disposition does not declare
`security_control`):

```vrl
if class_uid == 4001 {
  # device and actor belong to the host profile in Network Activity.
  .metadata.profiles = ["host"]
  .device = {"hostname": host, "type_id": 0}
  .actor = {"user": {"name": user}}
}
```

Do not move data to `unmapped` or drop it to avoid a declaration. Assert the profiles in the
regression case of every branch that sets them; list assertions compare the whole list:

```yaml
expected:
  class_uid: 4001
  device.hostname: web1
  metadata.profiles: [host]
```

The content test reports an undeclared profile attribute as an OCSF validation error
(`validation_attribute_requires_profile`) on the case that produces it, so each branch that sets
profile attributes needs a regression case.

Every event sets `metadata.profiles`, to `[]` when a branch uses no profile, and every case asserts it.

## Test data rules

This repository is public, and everything in it, including its Git history and every pushed branch,
is published. Test cases, sample events, parser comments and metadata therefore use only identifiers
that are reserved for documentation:

| Kind | Use | Never |
| --- | --- | --- |
| IPv4 | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737) | public addresses, and also private ranges such as `10.0.0.0/8` or `192.168.0.0/16` |
| IPv6 | `2001:db8::/32` (RFC 3849); `fe80::/10` for zone tests | other addresses |
| Domains, hostnames, emails | `example.com`, `example.net`, `example.org`, `*.example`, `*.test`, `*.invalid` (RFC 2606) | real company, customer, vendor tenant or personal domains; internal names such as `*.local`, `*.corp`, `*.internal` that come from a real network |
| Users and hosts | clearly fictitious names: `alice`, `bob`, `deploy`, `web1`, `Jane Doe` | names copied from a real system, ticket or customer log |
| Secrets | no real value at all; if a format needs one, a vendor-documented example such as AWS's `AKIAIOSFODNN7EXAMPLE` | tokens, keys, passwords, session IDs, hashes or fingerprints copied from a real system |
| Account, tenant and object IDs | documented placeholders such as `123456789012`, or obviously fake values | IDs from a real tenant, subscription or deployment |

When a sample comes from a vendor's documentation or a public dataset, still replace its addresses,
names and IDs with the values above and record the source (rule 5). A deployment's stored test cases
and logs exported from a customer or internal system are never sanitized enough to copy: write a new
synthetic sample that has the same structure. When a parser's behavior depends on the exact length of
a line, keep the length when you replace values.

CI enforces this on every pull request (`content-checks` workflow):

- **Secret scan**: [gitleaks](https://github.com/gitleaks/gitleaks) with its default rules over the
  whole history and the working tree, configured in [`.gitleaks.toml`](.gitleaks.toml). Only
  vendor-documented example credentials are allowlisted.
- **Test data policy**: [`check_test_data.py`](.github/content-checks/check_test_data.py) checks every
  IP address, email address and domain name in `log_types/` against
  [`test_data_policy.yaml`](.github/content-checks/test_data_policy.yaml). Domains are looked for in
  sample data, comments, parser strings and URLs.
- **Private denylist**: the `content-denylist` workflow checks a maintainer-managed private list of
  customer names and internal hostnames (`CONTENT_DENYLIST`) with the checker from `main`, so the list
  never reaches code a pull request changes. Matches are reported without the term. Pull requests from
  forks are not checked, so reviewers still read every sample.

File names such as `README.md` and field paths such as `container.id` are not domains. The policy
ignores common file extensions and JSON object keys; a real host that ends in one of those extensions
is therefore not checked mechanically, unless it appears in a URL, so reviewers still read every sample.

Run the test data check locally with Python 3 and PyYAML:

```bash
python3 .github/content-checks/check_test_data.py
```

If a value that is not reserved for documentation is really needed (for example a vendor's fixed
service endpoint that the parser matches on), add an entry under `exceptions` in the policy with the
exact value, the files it may appear in, and a reason a reviewer can verify. Exceptions that no longer
match anything fail the check. Never add customer names or internal hostnames to the public policy.

If a secret was ever pushed, to any branch, treat it as compromised: rotate it first, then ask a
maintainer to clean up the history. Deleting the file or the branch alone does not unpublish it.

## Validate

The `content-test` workflow runs every Log Type through IRONCYDE's own content check, the same check a
content source applies before installation: the repository format, the parser safety checks, every
regression case through the pinned Vector, expected field assertions, and OCSF validation. Failing cases
and parsers are annotated on their files. The workflow pins the IRONCYDE release it checks against.

It runs for pull requests from branches of this repository and for every change on `main`. Pull requests
from forks are not tested automatically; a maintainer runs the check before merging.

With access to the IRONCYDE image registry, run the same check locally from the repository root, using the
release the workflow pins:

```bash
docker run --rm --network none -v "$PWD:/content:ro" \
  registry.procyde.online/ironcyde/ironcyde-api:<version> content test /content
```

`--log-type <key>` limits the run to one Log Type, and `--format json` prints the complete report, including
each case's normalized event.

CI runs the check with `--strict`, which holds the content to the
[quality rules](#quality-rules-for-this-repository) as far as IRONCYDE can check them: warnings fail as
well as errors. A warning is a class the parser can emit without a case, a case without expected fields,
a declared profile the event does not use, or another OCSF warning such as a deprecated attribute or an
enum caption that does not match its ID. Missing recommended attributes are only counted; the report lists
them for each case. Run it the same way before you open a pull request:

```bash
docker run --rm --network none -v "$PWD:/content:ro" \
  registry.procyde.online/ironcyde/ironcyde-api:<version> content test --strict /content
```

The check does not verify that every case with expected fields asserts `class_uid`, `type_uid` and
`metadata.profiles`, or that every branch of a parser and every reason to ignore an event has a case. Reviewers check those rules.

### Moving to a new OCSF version

The workflow pins one IRONCYDE release, and that release fixes the OCSF version the content is checked
against. The checks and the schema therefore always change together with the pin, never underneath a
pull request. A newer schema changes what the checks report: events that still declare the old
`metadata.version` get a recommendation to raise it, attributes are deprecated, and optional attributes
become recommended.

Upgrade in one pull request:

1. Raise the image pin in [`content-test.yml`](.github/workflows/content-test.yml) to the release that
   brings the new schema.
2. Set `metadata.version` in every parser to the new version.
3. Fix what the strict content test now reports (deprecated classes and attributes, changed enum
   captions), and fill the newly recommended attributes where the sources have the data.
4. List changed field paths in the pull request.

Pull requests are tested with the workflow from `main`, so this pull request is still checked by the old
release in CI: run the strict content test locally with the new release and say so in the pull request.
Until then, parsers stay on the version the pinned release validates.

## Publish a reviewed update

- Keep `format_version: 3`. IRONCYDE 7.0.0 and later read it; an older release refuses the whole repository and keeps
  the content it has installed. Format 2 added an optional `dashboards/` directory, format 3 the case fields
  `expected_ignored`, `ingested_at` and `description`; it also refuses files it does not know in `log_types/`, such as a
  case named `.yml`. A root directory other than `log_types/`, `dashboards/` and those that start
  with a dot makes the repository invalid, so documentation lives in files at the root.
- Keep content within the documented repository format.
- Document parser retirement explicitly; do not use an empty parser as a retirement signal.
- Require review and passing validation before updating the branch used by deployments.
  Configure GitHub branch protections separately; this document does not enforce them.

By submitting a contribution, you confirm that you have the right to contribute it under the
repository's [Apache-2.0 license](LICENSE).
