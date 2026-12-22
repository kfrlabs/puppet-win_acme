# frozen_string_literal: true

require 'spec_helper_acceptance'

describe 'win_acme' do
  context 'with defaults' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) { 'include win_acme' }
    end

    # rubocop:disable RSpec/RepeatedExampleGroupBody -- different files, same matcher
    describe file('C:\\Program Files\\win-acme\\wacs.exe') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.cache\\win-acme.zip') do
      # Retained on purpose: its checksum makes installs idempotent
      # and drives upgrades (ADR 0010).
      it { is_expected.to be_file }
    end
    # rubocop:enable RSpec/RepeatedExampleGroupBody

    describe file('C:\\Program Files\\win-acme\\.win-acme-installed') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('version=2.4.1.2444') }
      its(:content) { is_expected.to include('arch=x64') }
    end

    describe file('C:\\Program Files\\win-acme\\settings.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('"DefaultBaseUri": "https://acme-v02.api.letsencrypt.org/"') }
      its(:content) { is_expected.to include('"DefaultBaseUriTest": "https://acme-staging-v02.api.letsencrypt.org/"') }
      its(:content) { is_expected.to include('"ClientName": "win-acme"') }
    end

    describe command('powershell.exe -NoProfile -NonInteractive -Command "if (Get-ScheduledTask -TaskName \'win-acme renewal\' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"') do
      its(:exit_status) { is_expected.to eq(0) }
    end
  end

  context 'when downgrading to the previous official release' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        class { 'win_acme':
          version => '2.2.9.1701',
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\.win-acme-installed') do
      its(:content) { is_expected.to include('version=2.2.9.1701') }
    end
  end

  context 'when upgrading back to the default release' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) { 'include win_acme' }
    end

    describe file('C:\\Program Files\\win-acme\\wacs.exe') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.win-acme-installed') do
      its(:content) { is_expected.to include('version=2.4.1.2444') }
    end

    describe file('C:\\Program Files\\win-acme\\settings.json') do
      # User/wacs state in settings.json survives program-file upgrades.
      its(:content) { is_expected.to include('"DefaultBaseUri": "https://acme-v02.api.letsencrypt.org/"') }
    end
  end

  context 'with the letsencrypt-staging preset and an account email' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        class { 'win_acme':
          acme_server   => 'letsencrypt-staging',
          account_email => 'acme-admin@example.com',
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\settings.json') do
      its(:content) { is_expected.to include('"DefaultBaseUri": "https://acme-staging-v02.api.letsencrypt.org/"') }
      its(:content) { is_expected.to include('"ReceiverAddresses": ["acme-admin@example.com"]') }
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

    describe command('powershell.exe -NoProfile -NonInteractive -Command "if (Get-ScheduledTask -TaskName \'win-acme renewal\' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"') do
      its(:exit_status) { is_expected.to eq(1) }
    end
  end
end
