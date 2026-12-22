# Full win-acme build version, including the upstream build number
# (for example 2.4.1.2444). This is the <version> component of both the
# GitHub release tag (v2.4.1) and the release asset name
# (win-acme.v2.4.1.2444.x64.pluggable.zip).
type Win_acme::Version = Pattern['\A\d+\.\d+\.\d+\.\d+\z']
