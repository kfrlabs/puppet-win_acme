# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::ExchangeService' do
  it { is_expected.to allow_value('IIS') }
  it { is_expected.to allow_value('SMTP') }
  it { is_expected.to allow_value('POP') }
  it { is_expected.to allow_value('IMAP') }
  it { is_expected.to allow_value('UM') }
  it { is_expected.to allow_value('UMCallRouter') }
  it { is_expected.not_to allow_value('Federation') }
  it { is_expected.not_to allow_value('iis') }
  it { is_expected.not_to allow_value('SMTP1') }
end
