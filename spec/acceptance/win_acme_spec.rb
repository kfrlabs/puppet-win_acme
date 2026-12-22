# frozen_string_literal: true

require 'spec_helper_acceptance'

describe 'win_acme' do
  context 'with defaults' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) { 'include win_acme' }
    end

    describe file('C:\\Program Files\\win-acme\\wacs.exe') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\settings.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('"DefaultBaseUri": "https://acme-v02.api.letsencrypt.org/"') }
      its(:content) { is_expected.to include('"ClientName": "win-acme"') }
    end
  end

  context 'when ensuring absence' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        class { 'win_acme':
          ensure => 'absent',
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme') do
      it { is_expected.not_to exist }
    end
  end
end
