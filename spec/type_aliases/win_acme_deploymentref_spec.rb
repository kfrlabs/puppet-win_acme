# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::DeploymentRef' do
  it { is_expected.to allow_value('generic/files') }
  it { is_expected.to allow_value('iis/web') }
  it { is_expected.to allow_value('exchange/mail') }
  it { is_expected.to allow_value('rds/farm-1') }
  it { is_expected.to allow_value('ldaps/dc01') }
  it { is_expected.to allow_value('script/app') }
  it { is_expected.not_to allow_value('web') }
  it { is_expected.not_to allow_value('/web') }
  it { is_expected.not_to allow_value('iis/') }
  it { is_expected.not_to allow_value('iis/web/extra') }
  it { is_expected.not_to allow_value('bogus/web') }
  it { is_expected.not_to allow_value('IIS/web') }
end
