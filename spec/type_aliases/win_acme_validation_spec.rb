# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Validation' do
  it { is_expected.to allow_value('selfhosting') }
  it { is_expected.to allow_value('filesystem') }
  it { is_expected.not_to allow_value('dns-01') }
end
