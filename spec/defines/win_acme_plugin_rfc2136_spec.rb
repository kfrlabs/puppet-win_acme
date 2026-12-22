# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::plugin::rfc2136' do
  let(:title) { 'internal' }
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

  def secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\plugins\\rfc2136\\internal\\tsig-key-secret.txt'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\rfc2136\\internal.json'
  end

  def plugin_archive
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\.cache\\rfc2136.zip'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with a TSIG secret and defaults' do
    let(:params) do
      {
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
        tsig_key_secret: sensitive('dGVzdC1zZWNyZXQ='),
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_archive(plugin_archive).with(
        'source'   => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/plugin.validation.dns.rfc2136.v2.4.1.2444.zip',
        'checksum' => 'e8363d283353c3e7c93a6458181524575b0953b1bc77749bf6874abb17eae872',
      )
    }

    it 'writes the TSIG secret only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', secret_file)[:content])).to eq('dGVzdC1zZWNyZXQ=')
    end

    it 'omits port and algorithm arguments when unset' do
      expect(manifest['wacs_arguments']).to eq(
        'serverhost' => 'ns1.internal.example.com',
        'tsigkeyname' => 'win-acme-prod',
        'tsigkeysecret' => 'vault://json/win_acme-rfc2136-internal-tsig-secret',
      )
      expect(catalogue.resource('file', manifest_file)[:content]).not_to include('dGVzdC1zZWNyZXQ=')
    end
  end

  context 'with an explicit port and algorithm' do
    let(:params) do
      {
        server_host: '10.10.10.10',
        server_port: 5353,
        tsig_key_name: 'win-acme-prod',
        tsig_key_secret: sensitive('dGVzdC1zZWNyZXQ='),
        tsig_key_algorithm: 'sha256',
      }
    end

    it 'records port and algorithm in the manifest arguments' do
      expect(manifest['wacs_arguments']).to include(
        'serverhost' => '10.10.10.10',
        'serverport' => 5353,
        'tsigkeyalgorithm' => 'sha256',
      )
    end
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file(secret_file).with_ensure('absent') }
    it { is_expected.not_to contain_archive(plugin_archive) }
  end

  context 'without a TSIG secret when present' do
    let(:params) do
      {
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$tsig_key_secret is required}) }
  end

  context 'with a non-Base64 TSIG secret' do
    let(:params) do
      {
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
        tsig_key_secret: sensitive('not base64!!'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{does not look like Base64}) }
  end

  context 'with a plain-string (non-Sensitive) TSIG secret' do
    let(:params) do
      {
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
        tsig_key_secret: 'dGVzdC1zZWNyZXQ=',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with an invalid TSIG algorithm' do
    let(:params) do
      {
        server_host: 'ns1.internal.example.com',
        tsig_key_name: 'win-acme-prod',
        tsig_key_secret: sensitive('dGVzdC1zZWNyZXQ='),
        tsig_key_algorithm: 'bogus',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::TsigAlgorithm}) }
  end
end
