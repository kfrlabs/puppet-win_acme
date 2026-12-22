# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::RdsRole' do
  it { is_expected.to allow_value('RDGateway') }
  it { is_expected.to allow_value('RDWebAccess') }
  it { is_expected.to allow_value('RDRedirector') }
  it { is_expected.to allow_value('RDPublishing') }
  it { is_expected.not_to allow_value('RDSessionHost') }
  it { is_expected.not_to allow_value('RDGateway1') }
end
