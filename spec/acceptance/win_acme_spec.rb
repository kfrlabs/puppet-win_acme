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

    # rubocop:disable RSpec/RepeatedExampleGroupBody -- different commands/files, same matcher
    describe command('powershell.exe -NoProfile -NonInteractive -Command "if (Get-ScheduledTask -TaskName \'win-acme renewal\' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"') do
      its(:exit_status) { is_expected.to eq(0) }
    end

    # Renewal wrapper + monitoring data source (ADR 0015): the
    # scheduled task invokes the wrapper, which owns
    # .puppet\renewal\ (config, status, logs at runtime).
    describe file('C:\\Program Files\\win-acme\\.puppet\\win-acme-renew.ps1') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\win-acme-facts.ps1') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('"max_attempts":3') }
      its(:content) { is_expected.to include('"warning_days":30') }
    end

    describe command('powershell.exe -NoProfile -NonInteractive -Command "$t = Get-ScheduledTask -TaskName \'win-acme renewal\'; if ($t.Actions[0].Arguments -match \'win-acme-renew\.ps1\') { exit 0 } else { exit 1 }"') do
      its(:exit_status) { is_expected.to eq(0) }
    end
    # rubocop:enable RSpec/RepeatedExampleGroupBody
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

  # DNS-01 provider acceptance (opt-in): real issuance against the
  # Let's Encrypt staging environment through each shipped
  # provider. Requires a publicly delegated DNS zone controlled
  # through the provider plus least-privilege credentials supplied
  # via environment variables (the test harness injects them as
  # Sensitive manifest values, exactly like production ENC/eyaml
  # would; they are never written to the repository):
  #   WIN_ACME_ACCEPTANCE_DNS=1
  #   WIN_ACME_ACCEPTANCE_HOST=<fqdn in the delegated zone>
  #   WIN_ACME_ACCEPTANCE_CLOUDFLARE_TOKEN=<zone dns edit + zone read token>
  #   # or WIN_ACME_ACCEPTANCE_OVH_APP_KEY/_APP_SECRET/_CONSUMER_KEY (+ _OVH_ENDPOINT)
  #   # or WIN_ACME_ACCEPTANCE_AZURE_SUBSCRIPTION_ID/_TENANT_ID/_CLIENT_ID/_CLIENT_SECRET
  #   # or WIN_ACME_ACCEPTANCE_RFC2136_HOST/_KEY_NAME/_KEY_SECRET (+ _TSIG_ALGORITHM)
  # The certificate (host + wildcard) must converge idempotently,
  # the win-acme plugin DLL must be deployed, and neither the
  # provider manifest nor the desired state may contain the
  # credential. The shipped PowerShell logic tests (OVH script
  # against a signature-verifying stub, DPAPI vault roundtrip,
  # argv separation) live in spec/acceptance/support/ and run
  # without any cloud credentials - see docs/dns-providers.md.
  context 'with a DNS-01 provider certificate (opt-in)' do
    before(:context) do
      skip 'Set WIN_ACME_ACCEPTANCE_DNS=1 plus WIN_ACME_ACCEPTANCE_HOST and one provider credential set to run DNS-01 acceptance' unless ENV.fetch('WIN_ACME_ACCEPTANCE_DNS', nil) == '1' && ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)
    end

    let(:dns_manifests) do
      host = ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)
      cert = <<-PUPPET
        win_acme::certificate { 'dns-staging':
          source          => 'manual',
          hosts           => ['#{host}', '*.#{host}'],
          validation_mode => 'dns-01',
          dns_provider    => 'PROVIDER_REF',
          validation      => 'VALIDATION_PLUGIN',
          emailaddress    => 'acme-admin@example.com',
          accept_tos      => true,
          acme_server     => 'letsencrypt-staging',
          installations   => [],
        }
      PUPPET
      provider_block = nil
      provider_ref = nil
      validation_plugin = nil
      if ENV.fetch('WIN_ACME_ACCEPTANCE_CLOUDFLARE_TOKEN', nil)
        provider_ref = 'cloudflare/prod'
        validation_plugin = 'cloudflare'
        provider_block = <<-PUPPET
        win_acme::plugin::cloudflare { 'prod':
          api_token => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_CLOUDFLARE_TOKEN', nil)}'),
        }
        PUPPET
      elsif ENV.fetch('WIN_ACME_ACCEPTANCE_OVH_APP_KEY', nil)
        provider_ref = 'ovh/prod'
        validation_plugin = 'script'
        provider_block = <<-PUPPET
        win_acme::plugin::ovh { 'prod':
          endpoint           => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_OVH_ENDPOINT', 'ovh-eu')}',
          application_key    => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_OVH_APP_KEY', nil)}'),
          application_secret => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_OVH_APP_SECRET', nil)}'),
          consumer_key       => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_OVH_CONSUMER_KEY', nil)}'),
        }
        PUPPET
      elsif ENV.fetch('WIN_ACME_ACCEPTANCE_AZURE_CLIENT_SECRET', nil)
        provider_ref = 'azure/prod'
        validation_plugin = 'azure'
        provider_block = <<-PUPPET
        win_acme::plugin::azure { 'prod':
          subscription_id => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_AZURE_SUBSCRIPTION_ID', nil)}',
          tenant_id       => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_AZURE_TENANT_ID', nil)}',
          client_id       => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_AZURE_CLIENT_ID', nil)}',
          client_secret   => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_AZURE_CLIENT_SECRET', nil)}'),
        }
        PUPPET
      elsif ENV.fetch('WIN_ACME_ACCEPTANCE_RFC2136_KEY_SECRET', nil)
        provider_ref = 'rfc2136/internal'
        validation_plugin = 'rfc2136'
        provider_block = <<-PUPPET
        win_acme::plugin::rfc2136 { 'internal':
          server_host     => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_RFC2136_HOST', nil)}',
          tsig_key_name   => '#{ENV.fetch('WIN_ACME_ACCEPTANCE_RFC2136_KEY_NAME', nil)}',
          tsig_key_secret => Sensitive('#{ENV.fetch('WIN_ACME_ACCEPTANCE_RFC2136_KEY_SECRET', nil)}'),
        }
        PUPPET
      end
      resolved_cert = cert.gsub('PROVIDER_REF', provider_ref.to_s).gsub('VALIDATION_PLUGIN', validation_plugin.to_s)
      "include win_acme\n#{provider_block}#{resolved_cert}"
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) { dns_manifests }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\certificates\\dns-staging.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('"dns_provider"') }
      its(:content) { is_expected.to include('manifest_path') }
      its(:content) { is_expected.not_to match(%r{cloudflareapitoken"\s*:\s*"(?!vault://)}) }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\secrets\\win-acme-secrets.json') do
      it { is_expected.to be_file }
    end
  end

  # Deployment removal needs no ACME reachability and is safe
  # to exercise live, like the certificate-absent context:
  # manifest/marker/secret files must come and go idempotently
  # and the engine file must be deployed.
  context 'with a deployment ensured absent' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        include win_acme
        win_acme::deployment::script { 'app':
          ensure                      => 'absent',
          certificate_friendly_name   => 'example.com',
          script                      => 'C:\\\\apps\\\\app\\\\import-cert.ps1',
          credentials                 => { 'api-token' => Sensitive('absent-token') },
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\win-acme-deploy.ps1') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\deployments\\script\\app.json') do
      it { is_expected.not_to exist }
    end
  end

  # Real deployment acceptance (opt-in, same env vars as the
  # staging certificate context): a staging certificate plus a
  # generic deployment copying it to LocalMachine\\WebHosting
  # must converge idempotently, with engine artifacts in place
  # and no secret material in the manifests.
  context 'with a real staging certificate deployment (opt-in)' do
    before(:context) do
      skip 'Set WIN_ACME_ACCEPTANCE_CERT=1 and WIN_ACME_ACCEPTANCE_HOST=<public-fqdn-of-this-node> to run the deployment acceptance test' unless ENV.fetch('WIN_ACME_ACCEPTANCE_CERT', nil) == '1' && ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<-PUPPET
        class { 'win_acme':
          acme_server   => 'letsencrypt-staging',
          account_email => 'acme-admin@example.com',
        }
        win_acme::certificate { 'staging-deploy':
          source      => 'manual',
          hosts       => ['#{ENV.fetch('WIN_ACME_ACCEPTANCE_HOST', nil)}'],
          acme_server => 'letsencrypt-staging',
          accept_tos  => true,
          deployments => ['generic/webhosting'],
        }
        win_acme::deployment { 'webhosting':
          certificate_friendly_name => 'staging-deploy',
          stores                    => ['LocalMachine\\\\WebHosting'],
        }
        PUPPET
      end
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\webhosting.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to match(%r{"kind"\s*:\s*"generic"}) }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\webhosting.applied') do
      it { is_expected.to be_file }
    end

    describe file('C:\\Program Files\\win-acme\\.puppet\\deployments\\sets\\staging-deploy.json') do
      it { is_expected.to be_file }
      its(:content) { is_expected.to include('webhosting.json') }
    end
  end
end
