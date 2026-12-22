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

  # Certificate removal needs no ACME reachability and is always
  # safe to exercise live: cancelling a non-existent renewal is a
  # no-op, and the Puppet state artifacts must come and go
  # idempotently around it.
  context 'with a certificate ensured absent' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        include win_acme
        win_acme::certificate { 'example.com':
          ensure => 'absent',
          source => 'manual',
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\win-acme-certificate.ps1') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\certificates\\example.com.json') do
      it { is_expected.not_to exist }
    end
  end

  # Real issuance needs a host name that resolves to the node with
  # port 80 reachable from the ACME server, which ephemeral CI
  # runners do not provide. Opt in explicitly with
  # WIN_ACME_ACCEPTANCE_CERT=1 and WIN_ACME_ACCEPTANCE_HOST=<fqdn>
  # against the Let's Encrypt staging environment (rate-limit
  # safe); the certificate is then requested through the same code
  # path as production and must converge idempotently.
  context 'with a real staging certificate (opt-in)' do
    before(:context) do
      skip 'Set WIN_ACME_ACCEPTANCE_CERT=1 and WIN_ACME_ACCEPTANCE_HOST=<public-fqdn-of-this-node> to run the real-issuance acceptance test' unless ENV.fetch('WIN_ACME_ACCEPTANCE_CERT', nil) == '1' && ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        class { 'win_acme':
          acme_server   => 'letsencrypt-staging',
          account_email => 'acme-admin@example.com',
        }
        win_acme::certificate { 'staging.example.com':
          source      => 'manual',
          hosts       => ['#{ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)}'],
          acme_server => 'letsencrypt-staging',
          accept_tos  => true,
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\certificates\\staging.example.com.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to match(%r{"friendly_name"\s*:\s*"staging\.example\.com"}) }
      its(:content) { is_expected.to include('https://acme-staging-v02.api.letsencrypt.org/') }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\certificates\\staging.example.com.applied') do
      it { is_expected.to be_file }
    end

    describe command("powershell.exe -NoProfile -NonInteractive -Command \"if (Get-ChildItem Cert:\\LocalMachine\\WebHosting,Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like 'staging.example.com*' -or $_.Subject -like '*CN=#{ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)}*' }) { exit 0 } else { exit 1 }\"") do
      its(:exit_status) { is_expected.to eq(0) }
    end
  end
end
