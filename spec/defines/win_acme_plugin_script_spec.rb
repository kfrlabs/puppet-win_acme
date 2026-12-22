# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::plugin::script' do
  let(:title) { 'custom-dns' }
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
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\plugins\\script\\custom-dns'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\script\\custom-dns.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with a combined script and Sensitive credentials' do
    let(:params) do
      {
        script: 'C:\\win-acme\\dns.ps1',
        credentials: {
          'api-token' => sensitive('custom-token-test'),
          'api-secret' => sensitive('custom-secret-test'),
        },
        propagation_delay_seconds: 30,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'writes credentials only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', "#{secret_dir}\\api-token.txt")[:content])).to eq('custom-token-test')
      expect(unwrap(catalogue.resource('file', "#{secret_dir}\\api-secret.txt")[:content])).to eq('custom-secret-test')
    end

    it 'publishes a secret-free manifest with vault and file delivery' do
      expect(manifest['validation']).to eq('script')
      expect(manifest['credential_dir']).to eq(secret_dir)
      expect(manifest['propagation_delay_seconds']).to eq(30)
      expect(manifest['wacs_arguments']).to eq(
        'dnsscript' => 'C:\\win-acme\\dns.ps1',
        'dnscreatescriptarguments' => 'create {Identifier} {RecordName} {Token}',
        'dnsdeletescriptarguments' => 'delete {Identifier} {RecordName} {Token}',
      )
      expect(manifest['vault_secrets']).to contain_exactly(
        { 'key' => 'win_acme-script-custom-dns-api-token', 'file' => "#{secret_dir}\\api-token.txt" },
        { 'key' => 'win_acme-script-custom-dns-api-secret', 'file' => "#{secret_dir}\\api-secret.txt" },
      )
      expect(manifest['credential_files']).to eq(
        'api-secret.txt' => "#{secret_dir}\\api-secret.txt",
        'api-token.txt' => "#{secret_dir}\\api-token.txt",
      )
      content = catalogue.resource('file', manifest_file)[:content]
      expect(content).not_to include('custom-token-test')
      expect(content).not_to include('custom-secret-test')
    end

    it {
      is_expected.to contain_file(manifest_file).that_requires("File[#{secret_dir}\\api-token.txt]")
    }
  end

  context 'with separate create and delete scripts' do
    let(:params) do
      {
        create_script: 'C:\\win-acme\\dns-create.ps1',
        delete_script: 'C:\\win-acme\\dns-delete.ps1',
        create_arguments: 'create --record {RecordName} --token {Token} -CredentialDir {CredentialDir} -PropagationDelaySeconds {PropagationDelaySeconds}',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records both scripts and the custom template' do
      expect(manifest['wacs_arguments']['dnscreatescript']).to eq('C:\\win-acme\\dns-create.ps1')
      expect(manifest['wacs_arguments']['dnsdeletescript']).to eq('C:\\win-acme\\dns-delete.ps1')
      expect(manifest['wacs_arguments']['dnscreatescriptarguments']).to include('-CredentialDir {CredentialDir}')
      expect(manifest['vault_secrets']).to eq([])
      expect(manifest['credential_files']).to eq({})
    end
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        script: 'C:\\win-acme\\dns.ps1',
        credentials: { 'api-token' => sensitive('custom-token-test') },
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file("#{secret_dir}\\api-token.txt").with_ensure('absent') }
  end

  context 'with both combined and separate scripts' do
    let(:params) do
      {
        script: 'C:\\win-acme\\dns.ps1',
        create_script: 'C:\\win-acme\\dns-create.ps1',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{mutually exclusive}) }
  end

  context 'with a create script but no delete script' do
    let(:params) { { create_script: 'C:\\win-acme\\dns-create.ps1' } }

    it { is_expected.to compile.and_raise_error(%r{\$delete_script is required}) }
  end

  context 'without any script' do
    let(:params) { {} }

    it { is_expected.to compile.and_raise_error(%r{set either \$script}) }
  end

  context 'with an invalid credential name' do
    let(:params) do
      {
        script: 'C:\\win-acme\\dns.ps1',
        credentials: { 'API Token!' => sensitive('custom-token-test') },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{credential name .* is invalid}) }
  end

  context 'with a plain-string (non-Sensitive) credential' do
    let(:params) do
      {
        script: 'C:\\win-acme\\dns.ps1',
        credentials: { 'api-token' => 'plain-token' },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end
end
