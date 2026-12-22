# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Source' do
  it { is_expected.to allow_value('iis') }
  it { is_expected.to allow_value('manual') }
  it { is_expected.to allow_value('csr') }
  it { is_expected.not_to allow_value('apache') }
end
