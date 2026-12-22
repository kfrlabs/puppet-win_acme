# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::CsrPlugin' do
  it { is_expected.to allow_value('rsa') }
  it { is_expected.to allow_value('ec') }
  it { is_expected.not_to allow_value('dsa') }
end
