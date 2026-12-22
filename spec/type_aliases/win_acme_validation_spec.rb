# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Validation' do
  it { is_expected.to allow_value('selfhosting') }
  it { is_expected.to allow_value('filesystem') }
  it { is_expected.to allow_value('manual') }
  it { is_expected.to allow_value('script') }
  it { is_expected.to allow_value('cloudflare') }
  it { is_expected.to allow_value('azure') }
  it { is_expected.to allow_value('rfc2136') }
  it { is_expected.to allow_value('route53') }
  it { is_expected.to allow_value('acme-dns') }
  it { is_expected.not_to allow_value('dns-01') }
  it { is_expected.not_to allow_value('bogus') }
end
