# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::StorePlugin' do
  it { is_expected.to allow_value('certificatestore') }
  it { is_expected.to allow_value('userstore') }
  it { is_expected.to allow_value('pfxfile') }
  it { is_expected.to allow_value('pemfiles') }
  it { is_expected.to allow_value('centralssl') }
  it { is_expected.not_to allow_value('keyvault') }
  it { is_expected.not_to allow_value('My') }
end
