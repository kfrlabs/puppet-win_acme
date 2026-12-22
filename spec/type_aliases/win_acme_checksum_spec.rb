# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Checksum' do
  it { is_expected.to allow_value('2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630') }
  it { is_expected.to allow_value('A' * 64) }
  it { is_expected.not_to allow_value('2faa09') }
  it { is_expected.not_to allow_value('g' * 64) }
  it { is_expected.not_to allow_value('') }
end
