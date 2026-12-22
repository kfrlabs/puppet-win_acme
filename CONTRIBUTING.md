# Contributing

## Development setup

Requirements:

* Ruby 3.2+ (3.3 recommended), Bundler
* Git

```shell
git clone https://github.com/kfrlabs/puppet-win_acme.git
cd puppet-win_acme
bundle install
```

By default the Gemfile tracks OpenVox 9. To test against the
OpenVox 8 (Puppet 8) line, pin the implementation first:

```shell
OPENVOX_GEM_VERSION='~> 8.0' bundle install
```

## Running checks

```shell
bundle exec rake validate   # Ruby/Puppet/EPP/Hiera syntax + metadata-json-lint
bundle exec rake lint       # puppet-lint (warnings are errors)
bundle exec rake check      # static module checks (whitespace, UTF-8, ...)
bundle exec rake rubocop    # Ruby style (specs, facts, Rakefile)
bundle exec rake spec       # rspec-puppet unit tests (clones fixtures)
bundle exec rake test       # validate + lint + spec
```

`bundle exec rake spec` downloads the `stdlib` and `archive`
fixtures declared in `.fixtures.yml` on first run.

## Documentation

Public API changes (parameters, defined types, tasks, facts) must:

1. Update the Puppet Strings comments in the manifest/type/task file.
2. Regenerate the reference: `bundle exec rake strings:generate:reference`
   and commit the updated `REFERENCE.md`.
3. Update `README.md` examples when behaviour changes.
4. Add an Architecture Decision Record in `docs/adr/` for
   architectural or breaking API decisions (next number in sequence,
   see existing ADRs for format), and link it from the relevant docs.

## Testing notes

* Unit tests run on Linux against facterdb Windows facts for
  Server 2016/2019/2022/2025. The CI unit matrix covers OpenVox 8
  (Ruby 3.2) and OpenVox 9 (Ruby 3.3).
* Acceptance: `spec/acceptance/` contains a beaker-style spec for
  VM-based runs. The *Acceptance* GitHub workflow (manual dispatch)
  smoke-tests a real `puppet apply` on a `windows-2022` runner.
* PowerShell tasks (`tasks/*.ps1`) must parse under Windows
  PowerShell 5.1 compatibility rules (no PS7-only syntax); they are
  parse-checked in review.

## Pull requests

* Keep changes minimal and scoped; do not mix unrelated refactors.
* All checks above must pass (`rake validate lint check rubocop spec`).
* Describe behaviour changes and link related ADRs/issues.
* Do not commit `Gemfile.lock` (git-ignored by design) or
  `spec/fixtures/`.
