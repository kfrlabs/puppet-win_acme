# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::plugin::ovh' do
  let(:title) { 'prod' }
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

  def secret_dir
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\plugins\\ovh\\prod'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\ovh\\prod.json'
  end

  def ovh_script
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\ovh\\dns-ovh.ps1'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with Sensitive OVH credentials' do
    let(:params) do
      {
        application_key: sensitive('ovh-app-key-test'),
        application_secret: sensitive('ovh-app-secret-test'),
        consumer_key: sensitive('ovh-consumer-key-test'),
        propagation_delay_seconds: 45,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file(ovh_script).with(
        'ensure' => 'file',
        'source' => 'puppet:///modules/win_acme/dns-ovh.ps1',
      )
    }

    it 'writes each credential only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', "#{secret_dir}\\application-key.txt")[:content])).to eq('ovh-app-key-test')
      expect(unwrap(catalogue.resource('file', "#{secret_dir}\\application-secret.txt")[:content])).to eq('ovh-app-secret-test')
      expect(unwrap(catalogue.resource('file', "#{secret_dir}\\consumer-key.txt")[:content])).to eq('ovh-consumer-key-test')
      expect(catalogue.resource('file', "#{secret_dir}\\endpoint.txt")[:content]).to eq('ovh-eu')
    end

    it 'publishes a secret-free script manifest' do
      expect(manifest['validation']).to eq('script')
      expect(manifest['vault_secrets']).to eq([])
      expect(manifest['credential_dir']).to eq(secret_dir)
      expect(manifest['propagation_delay_seconds']).to eq(45)
      expect(manifest['wacs_arguments']).to eq(
        'dnsscript' => ovh_script,
        'dnscreatescriptarguments' => 'create {Identifier} {RecordName} {Token} -CredentialDir {CredentialDir} -PropagationDelaySeconds 45',
        'dnsdeletescriptarguments' => 'delete {Identifier} {RecordName} {Token} -CredentialDir {CredentialDir}',
      )
      expect(manifest['credential_files'].keys).to contain_exactly(
        'endpoint.txt',
        'application-key.txt',
        'application-secret.txt',
        'consumer-key.txt',
      )
      content = catalogue.resource('file', manifest_file)[:content]
      expect(content).not_to include('ovh-app-key-test')
      expect(content).not_to include('ovh-app-secret-test')
      expect(content).not_to include('ovh-consumer-key-test')
    end
  end

  context 'with ensure absent' do
    let(:params) { { ensure: 'absent' } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file("#{secret_dir}\\application-secret.txt").with_ensure('absent') }
    it { is_expected.to contain_file("#{secret_dir}\\endpoint.txt").with_ensure('absent') }
  end

  context 'without credentials when present' do
    let(:params) { { application_key: sensitive('ovh-app-key-test') } }

    it { is_expected.to compile.and_raise_error(%r{\$application_secret is required}) }
  end

  context 'with a plain-string (non-Sensitive) credential' do
    let(:params) do
      {
        application_key: 'plain-key',
        application_secret: sensitive('ovh-app-secret-test'),
        consumer_key: sensitive('ovh-consumer-key-test'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with an invalid endpoint' do
    let(:params) do
      {
        endpoint: 'ovh-moon',
        application_key: sensitive('ovh-app-key-test'),
        application_secret: sensitive('ovh-app-secret-test'),
        consumer_key: sensitive('ovh-consumer-key-test'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::OvhEndpoint}) }
  end
end
