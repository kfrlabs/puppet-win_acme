# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::plugin::cloudflare' do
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

  def secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\plugins\\cloudflare\\prod\\api-token.txt'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\cloudflare\\prod.json'
  end

  def plugin_archive
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\.cache\\cloudflare.zip'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with a Sensitive API token' do
    let(:params) { { api_token: sensitive('cf-test-token-123') } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_class('win_acme::plugins') }
    it { is_expected.to contain_class('win_acme::certificates') }

    it {
      is_expected.to contain_archive(plugin_archive).with(
        'ensure'          => 'present',
        'source'          => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/plugin.validation.dns.cloudflare.v2.4.1.2444.zip',
        'checksum'        => 'a077c43537711a795d444494c5396f9bbbbac70a252fdfe2d978483a1cdc9c10',
        'checksum_type'   => 'sha256',
        'checksum_verify' => true,
        'extract'         => true,
        'extract_path'    => 'C:\\Program Files\\win-acme',
        'cleanup'         => false,
      )
    }

    it 'writes the token only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', secret_file)[:content])).to eq('cf-test-token-123')
    end

    it 'publishes a secret-free manifest with a vault reference' do
      expect(manifest).to eq(
        'provider' => 'cloudflare',
        'title' => 'prod',
        'validation' => 'cloudflare',
        'wacs_arguments' => {
          'cloudflareapitoken' => 'vault://json/win_acme-cloudflare-prod-api-token',
        },
        'vault_secrets' => [
          { 'key' => 'win_acme-cloudflare-prod-api-token', 'file' => secret_file },
        ],
        'credential_files' => {},
        'credential_dir' => nil,
        'propagation_delay_seconds' => 0,
      )
      expect(catalogue.resource('file', manifest_file)[:content]).not_to include('cf-test-token-123')
    end

    it {
      is_expected.to contain_file(manifest_file).that_requires("File[#{secret_file}]")
    }
  end

  context 'with win-acme 2.2.9.1701' do
    let(:pre_condition) do
      <<-PUPPET
      class { 'win_acme':
        version => '2.2.9.1701',
      }
      PUPPET
    end
    let(:params) { { api_token: sensitive('cf-test-token-123') } }

    it {
      is_expected.to contain_archive(plugin_archive).with(
        'source'   => 'https://github.com/win-acme/win-acme/releases/download/v2.2.9.1701/plugin.validation.dns.cloudflare.v2.2.9.1701.zip',
        'checksum' => '3261c9334af67aa380c0479a5be43e60be46b4282cdd51c81db0ce4ace838ca2',
      )
    }
  end

  context 'with an explicit plugin download URL and checksum' do
    let(:params) do
      {
        api_token: sensitive('cf-test-token-123'),
        plugin_download_url: 'https://artifacts.example.com/plugins/cloudflare.zip',
        plugin_checksum: 'a' * 64,
      }
    end

    it {
      is_expected.to contain_archive(plugin_archive).with(
        'source'   => 'https://artifacts.example.com/plugins/cloudflare.zip',
        'checksum' => 'a' * 64,
      )
    }
  end

  context 'with ensure absent' do
    let(:params) { { ensure: 'absent' } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file(secret_file).with_ensure('absent') }
    it { is_expected.not_to contain_archive(plugin_archive) }
  end

  context 'without an API token when present' do
    let(:params) { {} }

    it { is_expected.to compile.and_raise_error(%r{\$api_token is required}) }
  end

  context 'with a plain-string (non-Sensitive) API token' do
    let(:params) { { api_token: 'plain-token' } }

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with a plugin download URL but no checksum' do
    let(:params) do
      {
        api_token: sensitive('cf-test-token-123'),
        plugin_download_url: 'https://artifacts.example.com/plugins/cloudflare.zip',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$plugin_download_url requires \$plugin_checksum}) }
  end

  context 'with an unknown win-acme version' do
    let(:pre_condition) do
      <<-PUPPET
      class { 'win_acme':
        version       => '9.9.9.9999',
        download_url  => 'https://artifacts.example.com/win-acme.zip',
        checksum      => 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        manage_config => false,
      }
      PUPPET
    end
    let(:params) { { api_token: sensitive('cf-test-token-123') } }

    it { is_expected.to compile.and_raise_error(%r{no known download URL/checksum for the 'cloudflare' plugin}) }
  end
end
