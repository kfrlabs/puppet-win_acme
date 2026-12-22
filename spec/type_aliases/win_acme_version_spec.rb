# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Version' do
  it { is_expected.to allow_value('2.4.1.2444') }
  it { is_expected.to allow_value('2.2.9.1701') }
  it { is_expected.not_to allow_value('2.4') }
  it { is_expected.not_to allow_value('v2.4.1.2444') }
  it { is_expected.not_to allow_value('latest') }
end
