# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Arch' do
  it { is_expected.to allow_value('x64') }
  it { is_expected.to allow_value('x86') }
  it { is_expected.to allow_value('arm64') }
  it { is_expected.not_to allow_value('sparc') }
  it { is_expected.not_to allow_value('') }
end
