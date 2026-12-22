# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::AzureEnvironment' do
  it { is_expected.to allow_value('AzureCloud') }
  it { is_expected.to allow_value('AzureUSGovernment') }
  it { is_expected.to allow_value('https://management.azure.example.com/') }
  it { is_expected.not_to allow_value('azurecloud') }
  it { is_expected.not_to allow_value('http://management.example.com/') }
end
