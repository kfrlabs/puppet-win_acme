# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::DnsProvider' do
  it { is_expected.to allow_value('cloudflare/prod') }
  it { is_expected.to allow_value('azure/client-a') }
  it { is_expected.to allow_value('rfc2136/internal-dns') }
  it { is_expected.to allow_value('ovh/prod') }
  it { is_expected.to allow_value('script/custom-dns') }
  it { is_expected.not_to allow_value('cloudflare') }
  it { is_expected.not_to allow_value('/prod') }
  it { is_expected.not_to allow_value('cloudflare/') }
  it { is_expected.not_to allow_value('cloudflare/prod/extra') }
  it { is_expected.not_to allow_value('bogus/prod') }
  it { is_expected.not_to allow_value('Cloudflare/prod') }
end
