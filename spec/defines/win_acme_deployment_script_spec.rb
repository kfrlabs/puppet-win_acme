# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment::script' do
  let(:title) { 'app' }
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

  def credential_dir
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\deployments\\script\\app'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\script\\app.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with a script, arguments and Sensitive credentials' do
    let(:params) do
      {
        certificate_friendly_name: 'app.example.com',
        script: 'C:\\apps\\app\\import-cert.ps1',
        script_arguments: '-Thumbprint {Thumbprint} -CredentialDir {CredentialDir}',
        credentials: {
          'api-token' => sensitive('app-token-test'),
        },
        pfx_path: 'C:\\apps\\app\\certs',
        pfx_password: sensitive('pfx-s3cr3t'),
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'writes credentials only as Sensitive file content' do
      expect(unwrap(catalogue.resource('file', "#{credential_dir}\\api-token.txt")[:content])).to eq('app-token-test')
    end

    it 'publishes the script target with credential locations, never values' do
      expect(manifest['kind']).to eq('script')
      expect(manifest['script_target']).to eq(
        'script' => 'C:\\apps\\app\\import-cert.ps1',
        'arguments' => '-Thumbprint {Thumbprint} -CredentialDir {CredentialDir}',
        'credential_dir' => credential_dir,
        'credential_files' => { 'api-token.txt' => "#{credential_dir}\\api-token.txt" },
      )
      content = catalogue.resource('file', manifest_file)[:content]
      expect(content).not_to include('app-token-test')
      expect(content).not_to include('pfx-s3cr3t')
    end

    it 'orders the apply exec after the credential files' do
      is_expected.to contain_exec('win_acme::deployment::script app apply')
        .that_requires("File[#{credential_dir}\\api-token.txt]")
    end
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'app.example.com',
        script: 'C:\\apps\\app\\import-cert.ps1',
        credentials: { 'api-token' => sensitive('app-token-test') },
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file("#{credential_dir}\\api-token.txt").with_ensure('absent') }
    it { is_expected.to contain_file(credential_dir).with_ensure('absent') }
  end

  context 'with a plain-string (non-Sensitive) credential' do
    let(:params) do
      {
        certificate_friendly_name: 'app.example.com',
        script: 'C:\\apps\\app\\import-cert.ps1',
        credentials: { 'api-token' => 'plain-token' },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with an invalid credential name' do
    let(:params) do
      {
        certificate_friendly_name: 'app.example.com',
        script: 'C:\\apps\\app\\import-cert.ps1',
        credentials: { 'API Token!' => sensitive('app-token-test') },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{credential name .* is invalid}) }
  end
end
