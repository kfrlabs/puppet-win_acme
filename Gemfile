# frozen_string_literal: true

source 'https://rubygems.org'

group :test do
  gem 'voxpupuli-test', '~> 15.0', :require => false
  # facterdb's jgrep calls JSON.create_id=, removed in json >= 2.8.
  # Fresh resolution on Ruby 3.2 picks jgrep 1.5.x + latest json and
  # breaks spec loading; pin json 2.7 so CI is reproducible on both
  # Ruby 3.2 (OpenVox 8) and Ruby 3.3 (OpenVox 9) matrix jobs.
  gem 'json', '~> 2.7.0', :require => false
end

group :development do
  gem 'guard-rake', :require => false
end

group :system_tests do
  gem 'voxpupuli-acceptance', '~> 4.4', :require => false
end

# Puppet implementation under test (OpenVox provides the maintained
# Puppet 8 and Puppet 9 code lines; see docs/adr/0002-platform-support.md).
# CI sets OPENVOX_GEM_VERSION to '~> 8.0' or '~> 9.0'.
gem 'openvox', ENV['OPENVOX_GEM_VERSION'] || '>= 8.0.0', :require => false, :groups => [:test]

gem 'rake', :require => false

# vim: syntax=ruby
