# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::DeploymentStore' do
  it { is_expected.to allow_value('LocalMachine\\My') }
  it { is_expected.to allow_value('LocalMachine\\WebHosting') }
  it { is_expected.to allow_value('CurrentUser\\My') }
  it { is_expected.not_to allow_value('LocalMachine\\Root') }
  it { is_expected.not_to allow_value('LocalMachine\\TrustedPeople') }
  it { is_expected.not_to allow_value('My') }
  it { is_expected.not_to allow_value('Cert:\\LocalMachine\\My') }
end
