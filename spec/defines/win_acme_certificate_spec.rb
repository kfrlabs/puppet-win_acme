# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::certificate' do
  let(:title) { 'example.com' }
  let(:facts) do
    {
      'os' => {
        'family' => 'Windows',
        'name' => 'Windows',
        'release' => { 'major' => '2022', 'full' => '10.0.20348' },
      },
    }
  end
  let(:pre_condition) { 'include win_acme' }

  # Path/title helpers as plain methods (not let) so the example
  # groups stay below RSpec/MultipleMemoizedHelpers.
  def state_file
    'C:\\Program Files\\win-acme\\.puppet\\certificates\\example.com.json'
  end

  def applied_file
    'C:\\Program Files\\win-acme\\.puppet\\certificates\\example.com.applied'
  end

  def pfx_secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\example.com.pfx-password.txt'
  end

  def pem_secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\example.com.pem-password.txt'
  end

  def wrapper_file
    'C:\\Program Files\\win-acme\\.puppet\\win-acme-certificate.ps1'
  end

  def create_exec
    'win_acme::certificate example.com create'
  end

  def cancel_exec
    'win_acme::certificate example.com cancel'
  end

  # Parses the desired-state JSON written by the defined type.
  def desired_state
    JSON.parse(catalogue.resource('file', state_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with a manual source and defaults' do
    let(:params) { { source: 'manual', hosts: ['example.com'] } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_class('win_acme::certificates') }

    it {
      is_expected.to contain_file(wrapper_file).with(
        'ensure' => 'file',
        'source' => 'puppet:///modules/win_acme/win-acme-certificate.ps1',
      )
    }

    it {
      is_expected.to contain_file(state_file).with('ensure' => 'file')
      expect(desired_state).to eq(
        'friendly_name' => 'example.com',
        'renewal_id' => nil,
        'baseuri' => nil,
        'source' => 'manual',
        'hosts' => ['example.com'],
        'site_id' => nil,
        'common_name' => 'example.com',
        'exclude_bindings' => [],
        'csr_file' => nil,
        'pk_file' => nil,
        'validation' => 'selfhosting',
        'validation_mode' => 'http-01',
        'webroot' => nil,
        'validation_options' => {},
        'csr_plugin' => 'rsa',
        'ocsp_must_staple' => false,
        'reuse_privatekey' => false,
        'stores' => ['certificatestore'],
        'certificate_store' => nil,
        'keep_existing' => false,
        'acl_read' => [],
        'acl_fullcontrol' => [],
        'pfx_path' => nil,
        'pfx_filename' => nil,
        'pfx_password_file' => nil,
        'centralssl_path' => nil,
        'pem_path' => nil,
        'pem_filename' => nil,
        'pem_password_file' => nil,
        'installations' => ['iis'],
        'installation_site_id' => nil,
        'ssl_port' => nil,
        'script' => nil,
        'script_parameters' => nil,
        'emailaddress' => nil,
        'accept_tos' => false,
        'renewal_days' => 55,
        'client_name' => 'win-acme',
        'wacs_exe' => 'C:\\Program Files\\win-acme\\wacs.exe',
        'secrets_json_path' => 'C:\\Program Files\\win-acme\\.puppet\\secrets\\win-acme-secrets.json',
        'dns_provider' => nil,
        'deployments' => [],
        'deployment_set_path' => nil,
        'deployment_engine_path' => nil,
        'pre_renewal_script' => nil,
        'pre_renewal_script_parameters' => nil,
        'post_renewal_script' => nil,
        'post_renewal_script_parameters' => nil,
      )
    }

    it { is_expected.to contain_file(pfx_secret_file).with_ensure('absent') }
    it { is_expected.to contain_file(pem_secret_file).with_ensure('absent') }
    it { is_expected.not_to contain_exec(cancel_exec) }

    it {
      is_expected.to contain_exec(create_exec).with(
        'command' => %r{-Mode Create -ConfigPath "C:\\Program Files\\win-acme\\\.puppet\\certificates\\example\.com\.json"},
        'unless' => %r{-Mode Test -ConfigPath "C:\\Program Files\\win-acme\\\.puppet\\certificates\\example\.com\.json"},
        'timeout' => 1200,
        'logoutput' => true,
      )
    }

    it {
      is_expected.to contain_exec(create_exec).that_requires('File[C:\\Program Files\\win-acme\\.puppet\\certificates\\example.com.json]')
    }
  end

  context 'with an iis source, SANs, renewal id and account options' do
    let(:params) do
      {
        source: 'iis',
        site_id: 3,
        hosts: ['Example.COM', 'example.com', 'www.example.com'],
        exclude_bindings: %w[old.example.com],
        common_name: 'www.example.com',
        renewal_id: 'example-prod',
        emailaddress: 'acme-admin@example.com',
        accept_tos: true,
        renewal_days: 30,
        installations: %w[iis script],
        installation_site_id: 3,
        ssl_port: 8443,
        script: 'C:\\win-acme\\deploy.ps1',
        script_parameters: '{RenewalId} {SiteId}',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'normalizes hosts and records every option in the desired state' do
      state = desired_state
      expect(state['hosts']).to eq(['example.com', 'www.example.com'])
      expect(state['site_id']).to eq(3)
      expect(state['exclude_bindings']).to eq(['old.example.com'])
      expect(state['common_name']).to eq('www.example.com')
      expect(state['renewal_id']).to eq('example-prod')
      expect(state['emailaddress']).to eq('acme-admin@example.com')
      expect(state['accept_tos']).to be(true)
      expect(state['renewal_days']).to eq(30)
      expect(state['installations']).to eq(%w[iis script])
      expect(state['installation_site_id']).to eq(3)
      expect(state['ssl_port']).to eq(8443)
      expect(state['script']).to eq('C:\\win-acme\\deploy.ps1')
    end
  end

  context 'with filesystem HTTP-01 validation and no installation plugins' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com', '*.example.com'],
        validation: 'filesystem',
        webroot: 'C:\\inetpub\\wwwroot',
        installations: [],
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records webroot, wildcard SAN and empty installations' do
      expect(desired_state['validation']).to eq('filesystem')
      expect(desired_state['webroot']).to eq('C:\\inetpub\\wwwroot')
      expect(desired_state['hosts']).to eq(['example.com', '*.example.com'])
      expect(desired_state['installations']).to eq([])
    end
  end

  context 'with DNS-01 script validation and validation options' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com', '*.example.com'],
        validation: 'script',
        validation_mode: 'dns-01',
        validation_options: { 'dnsscript' => 'C:\\win-acme\\dns.ps1', 'dnscreatescriptarguments' => 'create {Identifier}' },
        installations: [],
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records the DNS validation mode and options' do
      expect(desired_state['validation_mode']).to eq('dns-01')
      expect(desired_state['validation_options']).to eq(
        'dnsscript' => 'C:\\win-acme\\dns.ps1',
        'dnscreatescriptarguments' => 'create {Identifier}',
      )
    end
  end

  context 'with TLS-ALPN-01 selfhosting validation' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'selfhosting',
        validation_mode: 'tls-alpn-01',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { expect(desired_state['validation_mode']).to eq('tls-alpn-01') }
  end

  context 'with a per-certificate staging ACME server' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        acme_server: 'letsencrypt-staging',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { expect(desired_state['baseuri']).to eq('https://acme-staging-v02.api.letsencrypt.org/') }
  end

  context 'with an explicit ACME server URL and EC keys' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        acme_server: 'https://acme.zerossl.com/v2/DV90/',
        csr_plugin: 'ec',
        ocsp_must_staple: true,
        reuse_privatekey: true,
        exec_timeout: 600,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records key options' do
      state = desired_state
      expect(state['baseuri']).to eq('https://acme.zerossl.com/v2/DV90/')
      expect(state['csr_plugin']).to eq('ec')
      expect(state['ocsp_must_staple']).to be(true)
      expect(state['reuse_privatekey']).to be(true)
    end

    it { is_expected.to contain_exec(create_exec).with_timeout(600) }
  end

  context 'with a CSR source' do
    let(:params) do
      {
        source: 'csr',
        csr_file: 'C:\\certificates\\example.csr',
        pk_file: 'C:\\certificates\\example.key',
        installations: [],
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'references CSR and key files by path only' do
      expect(desired_state['csr_file']).to eq('C:\\certificates\\example.csr')
      expect(desired_state['pk_file']).to eq('C:\\certificates\\example.key')
    end
  end

  context 'with certificate store options and key ACLs' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        certificate_store: 'My',
        keep_existing: true,
        key_acl_read: ['NT AUTHORITY\\NETWORK SERVICE'],
        key_acl_fullcontrol: ['BUILTIN\\Administrators'],
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records store and ACL options' do
      state = desired_state
      expect(state['certificate_store']).to eq('My')
      expect(state['keep_existing']).to be(true)
      expect(state['acl_read']).to eq(['NT AUTHORITY\\NETWORK SERVICE'])
      expect(state['acl_fullcontrol']).to eq(['BUILTIN\\Administrators'])
    end
  end

  context 'with PFX and PEM export and Sensitive passwords' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        stores: %w[certificatestore pfxfile pemfiles],
        certificate_store: 'My',
        pfx_path: 'C:\\certificates\\pfx',
        pfx_filename: 'example',
        pfx_password: sensitive('pfx-s3cr3t'),
        pem_path: 'C:\\certificates\\pem',
        pem_password: sensitive('pem-s3cr3t'),
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'writes passwords only as Sensitive secret file content' do
      pfx_content = catalogue.resource('file', pfx_secret_file)[:content]
      pem_content = catalogue.resource('file', pem_secret_file)[:content]
      # NOTE: rspec-puppet unwraps Sensitive values when exposing
      # resource parameters, so redaction itself is proven by the
      # type-enforcement test below (plain strings are refused)
      # plus Puppet core's Sensitive handling in reports.
      expect(unwrap(pfx_content)).to eq('pfx-s3cr3t')
      expect(unwrap(pem_content)).to eq('pem-s3cr3t')
    end

    it 'records secret file paths, never the passwords, in the desired state' do
      state = desired_state
      expect(state['pfx_password_file']).to eq(pfx_secret_file)
      expect(state['pem_password_file']).to eq(pem_secret_file)
      expect(state['stores']).to eq(%w[certificatestore pfxfile pemfiles])
      expect(state['pfx_path']).to eq('C:\\certificates\\pfx')
    end

    it 'keeps passwords out of the exec command and guard' do
      exec_resource = catalogue.resource('exec', create_exec)
      expect(exec_resource[:command]).not_to include('s3cr3t')
      expect(exec_resource[:unless]).not_to include('s3cr3t')
    end
  end

  context 'with ensure absent' do
    let(:params) { { ensure: 'absent', source: 'manual' } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_exec(create_exec) }

    it {
      is_expected.to contain_exec(cancel_exec).with(
        'command' => %r{-Mode Cancel.*-FriendlyName "example\.com"},
        'unless' => %r{-Mode TestAbsent.*-FriendlyName "example\.com"},
      )
    }

    it { is_expected.to contain_file(state_file).with_ensure('absent') }
    it { is_expected.to contain_file(applied_file).with_ensure('absent') }
    it { is_expected.to contain_file(pfx_secret_file).with_ensure('absent') }
    it { is_expected.to contain_file(pem_secret_file).with_ensure('absent') }
  end

  context 'with ensure absent, renewal id and staging server' do
    let(:params) do
      {
        ensure: 'absent',
        source: 'manual',
        renewal_id: 'example-prod',
        acme_server: 'letsencrypt-staging',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'targets the renewal by id and baseuri' do
      command = catalogue.resource('exec', cancel_exec)[:command]
      expect(command).to include('-RenewalId "example-prod"')
      expect(command).to include('-BaseUri "https://acme-staging-v02.api.letsencrypt.org/"')
    end
  end

  context 'with a custom install_dir on the win_acme class' do
    let(:pre_condition) do
      <<-PUPPET
      class { 'win_acme':
        install_dir => 'D:\\\\Tools\\\\win-acme',
      }
      PUPPET
    end
    let(:params) { { source: 'manual', hosts: ['example.com'] } }

    it { is_expected.to compile.with_all_deps }

    it {
      expect(catalogue.resource('file', 'D:\\Tools\\win-acme\\.puppet\\certificates\\example.com.json')).not_to be_nil
    }
  end

  context 'with an invalid source' do
    let(:params) { { source: 'apache' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Source}) }
  end

  context 'without source' do
    let(:params) { {} }

    it { is_expected.to compile.and_raise_error(%r{expects a value for parameter 'source'}) }
  end

  context 'with a manual source but no hosts' do
    let(:params) { { source: 'manual' } }

    it { is_expected.to compile.and_raise_error(%r{\$hosts must not be empty with source => 'manual'}) }
  end

  context 'with an iis source but neither site_id nor hosts' do
    let(:params) { { source: 'iis' } }

    it { is_expected.to compile.and_raise_error(%r{set either \$site_id or \$hosts}) }
  end

  context 'with a csr source but no csr_file' do
    let(:params) { { source: 'csr', pk_file: 'C:\\certificates\\example.key' } }

    it { is_expected.to compile.and_raise_error(%r{\$csr_file is required}) }
  end

  context 'with a csr source but no pk_file' do
    let(:params) { { source: 'csr', csr_file: 'C:\\certificates\\example.csr' } }

    it { is_expected.to compile.and_raise_error(%r{\$pk_file is required}) }
  end

  context 'with an invalid hostname in hosts' do
    let(:params) { { source: 'manual', hosts: ['-bad-.example.com'] } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Hostname}) }
  end

  context 'with an invalid emailaddress' do
    let(:params) { { source: 'manual', hosts: ['example.com'], emailaddress: 'not-an-email' } }

    it { is_expected.to compile.and_raise_error(%r{\$emailaddress .* is not a valid email address}) }
  end

  context 'with filesystem validation but no webroot' do
    let(:params) { { source: 'manual', hosts: ['example.com'], validation: 'filesystem' } }

    it { is_expected.to compile.and_raise_error(%r{\$webroot is required with validation => 'filesystem'}) }
  end

  context 'with a webroot but non-filesystem validation' do
    let(:params) { { source: 'manual', hosts: ['example.com'], webroot: 'C:\\inetpub\\wwwroot' } }

    it { is_expected.to compile.and_raise_error(%r{\$webroot is only used with validation => 'filesystem'}) }
  end

  context 'with dns-01 and the selfhosting plugin' do
    let(:params) { { source: 'manual', hosts: ['example.com'], validation_mode: 'dns-01' } }

    it { is_expected.to compile.and_raise_error(%r{cannot serve dns-01}) }
  end

  context 'with http-01 and a DNS plugin' do
    let(:params) { { source: 'manual', hosts: ['example.com'], validation: 'script' } }

    it { is_expected.to compile.and_raise_error(%r{cannot serve http-01}) }
  end

  context 'with tls-alpn-01 and the filesystem plugin' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'filesystem',
        validation_mode: 'tls-alpn-01',
        webroot: 'C:\\inetpub\\wwwroot',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{tls-alpn-01 is only supported by the 'selfhosting' validation plugin}) }
  end

  context 'with an unknown installation plugin' do
    let(:params) { { source: 'manual', hosts: ['example.com'], installations: %w[iis nssm] } }

    it { is_expected.to compile.and_raise_error(%r{unknown installation plugin}) }
  end

  context 'with a script installation but no script' do
    let(:params) { { source: 'manual', hosts: ['example.com'], installations: ['script'] } }

    it { is_expected.to compile.and_raise_error(%r{\$script is required}) }
  end

  context 'with ssl_port but no iis installation' do
    let(:params) { { source: 'manual', hosts: ['example.com'], installations: [], ssl_port: 8443 } }

    it { is_expected.to compile.and_raise_error(%r{only used with the 'iis' installation plugin}) }
  end

  context 'with a pfxfile store but no pfx_path' do
    let(:params) { { source: 'manual', hosts: ['example.com'], stores: ['pfxfile'] } }

    it { is_expected.to compile.and_raise_error(%r{\$pfx_path is required}) }
  end

  context 'with a pemfiles store but no pem_path' do
    let(:params) { { source: 'manual', hosts: ['example.com'], stores: ['pemfiles'] } }

    it { is_expected.to compile.and_raise_error(%r{\$pem_path is required}) }
  end

  context 'with a centralssl store but no centralssl_path' do
    let(:params) { { source: 'manual', hosts: ['example.com'], stores: ['centralssl'] } }

    it { is_expected.to compile.and_raise_error(%r{\$centralssl_path is required}) }
  end

  context 'with a pfx password but no pfx-capable store' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        pfx_password: sensitive('pfx-s3cr3t'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$pfx_password is only used by}) }
  end

  context 'with a plain-string (non-Sensitive) pfx_password' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        stores: ['pfxfile'],
        pfx_path: 'C:\\certificates\\pfx',
        pfx_password: 'plain-s3cr3t',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with an invalid certificate_store name' do
    let(:params) { { source: 'manual', hosts: ['example.com'], certificate_store: 'My;DROP' } }

    it { is_expected.to compile.and_raise_error(%r{not a valid certificate store name}) }
  end

  context 'with an empty stores list' do
    let(:params) { { source: 'manual', hosts: ['example.com'], stores: [] } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::StorePlugin|stores}) }
  end

  context 'with an insecure http acme_server' do
    let(:params) { { source: 'manual', hosts: ['example.com'], acme_server: 'http://acme.example.com/' } }

    it { is_expected.to compile.and_raise_error(%r{\$acme_server must be}) }
  end

  context 'with a credential-looking validation option' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'cloudflare',
        validation_mode: 'dns-01',
        validation_options: { 'cloudflareapitoken' => 's3cr3t' },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{looks like a credential}) }
  end

  context 'with an invalid validation_options key' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'script',
        validation_mode: 'dns-01',
        validation_options: { 'DNS Script' => 'C:\\win-acme\\dns.ps1' },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{validation_options key 'DNS Script' is invalid}) }
  end

  context 'with a friendly name containing a quote' do
    let(:title) { 'exa"mple' }
    let(:params) { { source: 'manual', hosts: ['example.com'] } }

    it { is_expected.to compile.and_raise_error(%r{not a usable win-acme friendly name}) }
  end

  context 'with a Cloudflare dns_provider and a wildcard' do
    let(:pre_condition) do
      <<-PUPPET
      include win_acme
      win_acme::plugin::cloudflare { 'prod':
        api_token => Sensitive('cf-provider-token'),
      }
      PUPPET
    end
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com', '*.example.com'],
        validation: 'cloudflare',
        validation_mode: 'dns-01',
        dns_provider: 'cloudflare/prod',
        installations: [],
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records only the provider reference (no credential) in the desired state' do
      state = desired_state
      expect(state['dns_provider']).to eq(
        'type' => 'cloudflare',
        'title' => 'prod',
        'manifest_path' => 'C:\\Program Files\\win-acme\\.puppet\\plugins\\cloudflare\\prod.json',
      )
      expect(state['validation']).to eq('cloudflare')
      expect(state['validation_mode']).to eq('dns-01')
      expect(catalogue.resource('file', state_file)[:content]).not_to include('cf-provider-token')
    end

    it 'orders the create exec after the provider manifest' do
      is_expected.to contain_exec(create_exec).that_requires(
        'File[C:\\Program Files\\win-acme\\.puppet\\plugins\\cloudflare\\prod.json]',
      )
    end

    it 'keeps the provider token out of the exec command and guard' do
      exec_resource = catalogue.resource('exec', create_exec)
      expect(exec_resource[:command]).not_to include('cf-provider-token')
      expect(exec_resource[:unless]).not_to include('cf-provider-token')
    end
  end

  context 'with an rfc2136 dns_provider' do
    let(:pre_condition) do
      <<-PUPPET
      include win_acme
      win_acme::plugin::rfc2136 { 'internal':
        server_host     => 'ns1.internal.example.com',
        tsig_key_name   => 'win-acme-prod',
        tsig_key_secret => Sensitive('dGVzdC1zZWNyZXQ='),
      }
      PUPPET
    end
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com', '*.example.com'],
        validation: 'rfc2136',
        validation_mode: 'dns-01',
        dns_provider: 'rfc2136/internal',
        installations: [],
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { expect(desired_state['dns_provider']['type']).to eq('rfc2136') }
  end

  context 'with a dns_provider but a mismatched validation plugin' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'azure',
        validation_mode: 'dns-01',
        dns_provider: 'cloudflare/prod',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{uses the 'cloudflare' validation plugin}) }
  end

  context 'with a dns_provider but http-01 validation mode' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'selfhosting',
        dns_provider: 'ovh/prod',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{validates through DNS-01}) }
  end

  context 'with a dns_provider and a provider-owned validation option' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'script',
        validation_mode: 'dns-01',
        dns_provider: 'ovh/prod',
        validation_options: { 'dnsscript' => 'C:\\win-acme\\dns.ps1' },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{are owned by \$dns_provider}) }
  end

  context 'with a dns_provider referencing an undeclared provider' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'cloudflare',
        validation_mode: 'dns-01',
        dns_provider: 'cloudflare/prod',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Could not find resource 'File\[.*prod\.json\]'}) }
  end

  context 'with a dns_provider and manage_config false' do
    let(:pre_condition) do
      <<-PUPPET
      class { 'win_acme':
        manage_config => false,
      }
      PUPPET
    end
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'cloudflare',
        validation_mode: 'dns-01',
        dns_provider: 'cloudflare/prod',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{requires the managed settings\.json}) }
  end

  context 'with a malformed dns_provider reference' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        validation: 'cloudflare',
        validation_mode: 'dns-01',
        dns_provider: 'cloudflare',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::DnsProvider}) }
  end

  context 'with deployments and a deployment instance' do
    let(:pre_condition) do
      <<-PUPPET
      include win_acme
      win_acme::deployment::iis { 'web':
        certificate_friendly_name => 'example.com',
        site_name                 => 'Default Web Site',
        host_header               => 'example.com',
      }
      win_acme::deployment { 'files':
        certificate_friendly_name => 'example.com',
        pfx_path                  => 'C:\\\\certificates\\\\pfx',
      }
      PUPPET
    end
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        deployments: ['iis/web', 'generic/files'],
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_class('win_acme::deployments') }

    it 'records deployment references and the set/engine paths in the desired state' do
      state = desired_state
      expect(state['deployments']).to eq(
        [
          {
            'type' => 'iis',
            'title' => 'web',
            'manifest_path' => 'C:\\Program Files\\win-acme\\.puppet\\deployments\\iis\\web.json',
          },
          {
            'type' => 'generic',
            'title' => 'files',
            'manifest_path' => 'C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\files.json',
          },
        ],
      )
      expect(state['deployment_set_path']).to eq('C:\\Program Files\\win-acme\\.puppet\\deployments\\sets\\example.com.json')
      expect(state['deployment_engine_path']).to eq('C:\\Program Files\\win-acme\\.puppet\\win-acme-deploy.ps1')
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\deployments\\sets\\example.com.json').with('ensure' => 'file')
      set_content = JSON.parse(catalogue.resource('file', 'C:\\Program Files\\win-acme\\.puppet\\deployments\\sets\\example.com.json')[:content])
      expect(set_content['friendly_name']).to eq('example.com')
      expect(set_content['manifests']).to eq(
        [
          'C:\\Program Files\\win-acme\\.puppet\\deployments\\iis\\web.json',
          'C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\files.json',
        ],
      )
    }

    it 'orders the create exec after the deployment manifests and the set file' do
      is_expected.to contain_exec(create_exec).that_requires('File[C:\\Program Files\\win-acme\\.puppet\\deployments\\iis\\web.json]')
      is_expected.to contain_exec(create_exec).that_requires('File[C:\\Program Files\\win-acme\\.puppet\\deployments\\sets\\example.com.json]')
    end
  end

  context 'with deployments but no store plugin for the private key' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        stores: ['pfxfile'],
        pfx_path: 'C:\\certificates\\pfx',
        deployments: ['iis/web'],
        installations: [],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{need the certificate \(with private key\) in a Windows store}) }
  end

  context 'with deployments and the legacy script installation' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        deployments: ['iis/web'],
        installations: ['script'],
        script: 'C:\\win-acme\\deploy.ps1',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{mutually exclusive.*single installation script}) }
  end

  context 'with a deployment referencing an undeclared instance' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        deployments: ['iis/web'],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Could not find resource 'File\[.*iis\\web\.json\]'}) }
  end

  context 'with a malformed deployment reference' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        deployments: ['web'],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::DeploymentRef}) }
  end

  context 'with a pre-renewal script' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        installations: [],
        pre_renewal_script: 'C:\\win-acme\\pre.ps1',
        pre_renewal_script_parameters: '-Action Drain {FriendlyName}',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records the pre-renewal hook in the desired state' do
      state = desired_state
      expect(state['pre_renewal_script']).to eq('C:\\win-acme\\pre.ps1')
      expect(state['pre_renewal_script_parameters']).to eq('-Action Drain {FriendlyName}')
    end
  end

  context 'with pre-renewal parameters but no script' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        pre_renewal_script_parameters: '-Action Drain',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$pre_renewal_script_parameters is set but \$pre_renewal_script is not}) }
  end

  context 'with a post-renewal script' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        installations: [],
        post_renewal_script: 'C:\\win-acme\\post.ps1',
        post_renewal_script_parameters: '{FriendlyName} {CertThumbprint} {CertNotAfter}',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records the post-renewal hook in the desired state for helper and wrapper' do
      state = desired_state
      expect(state['post_renewal_script']).to eq('C:\\win-acme\\post.ps1')
      expect(state['post_renewal_script_parameters']).to eq('{FriendlyName} {CertThumbprint} {CertNotAfter}')
    end
  end

  context 'with post-renewal parameters but no script' do
    let(:params) do
      {
        source: 'manual',
        hosts: ['example.com'],
        post_renewal_script_parameters: '{FriendlyName}',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$post_renewal_script_parameters is set but \$post_renewal_script is not}) }
  end
end
