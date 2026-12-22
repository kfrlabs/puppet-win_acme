# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::TsigAlgorithm' do
  it { is_expected.to allow_value('md5') }
  it { is_expected.to allow_value('sha256') }
  it { is_expected.to allow_value('sha256_128') }
  it { is_expected.to allow_value('sha512_256') }
  it { is_expected.not_to allow_value('hmac-sha256') }
  it { is_expected.not_to allow_value('bogus') }
end
