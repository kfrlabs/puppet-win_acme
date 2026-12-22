# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Hostname' do
  it { is_expected.to allow_value('example.com') }
  it { is_expected.to allow_value('*.example.com') }
  it { is_expected.to allow_value('a-b.example.co.uk') }
  it { is_expected.to allow_value('localhost') }
  it { is_expected.not_to allow_value('-bad.example.com') }
  it { is_expected.not_to allow_value('bad-.example.com') }
  it { is_expected.not_to allow_value('bad..example.com') }
  it { is_expected.not_to allow_value('bad host.example.com') }
  it { is_expected.not_to allow_value('*.*.example.com') }
end
