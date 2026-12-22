# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::OvhEndpoint' do
  it { is_expected.to allow_value('ovh-eu') }
  it { is_expected.to allow_value('ovh-ca') }
  it { is_expected.to allow_value('ovh-us') }
  it { is_expected.not_to allow_value('eu') }
  it { is_expected.not_to allow_value('ovh-moon') }
end
