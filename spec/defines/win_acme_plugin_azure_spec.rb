# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::plugin::azure' do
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
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\plugins\\azure\\prod\\client-secret.txt'
  end

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\azure\\prod.json'
  end

  def plugin_archive
    'C:\\Program Files\\win-acme\\.puppet\\plugins\\.cache\\azure.zip'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with service principal authentication' do
    let(:params) do
      {
        subscription_id: '11111111-2222-3333-4444-555555555555',
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
        client_secret: sensitive('azure-test-secret'),
        hosted_zone: 'example.com',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_archive(plugin_archive).with(
        'source'          => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/plugin.validation.dns.azure.v2.4.1.2444.zip',
        'checksum'        => '33402631f0a400eaf183c1a6b8d6fd9197a61b532e2d97799d087f619e56781b',
        'checksum_verify' => true,
        'cleanup'         => false,
      )
    }

    it 'writes the client secret only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', secret_file)[:content])).to eq('azure-test-secret')
    end

    it 'publishes a secret-free manifest with a vault reference' do
      expect(manifest['wacs_arguments']).to eq(
        'azuresubscriptionid' => '11111111-2222-3333-4444-555555555555',
        'azureenvironment' => 'AzureCloud',
        'azurehostedzone' => 'example.com',
        'azuretenantid' => 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        'azureclientid' => '99999999-8888-7777-6666-555555555555',
        'azuresecret' => 'vault://json/win_acme-azure-prod-client-secret',
      )
      expect(manifest['vault_secrets']).to eq(
        [{ 'key' => 'win_acme-azure-prod-client-secret', 'file' => secret_file }],
      )
      expect(catalogue.resource('file', manifest_file)[:content]).not_to include('azure-test-secret')
    end
  end

  context 'with managed identity authentication' do
    let(:params) do
      {
        auth_mode: 'managed_identity',
        subscription_id: '11111111-2222-3333-4444-555555555555',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'publishes the MSI switch and no vault secret' do
      expect(manifest['wacs_arguments']).to eq(
        'azuresubscriptionid' => '11111111-2222-3333-4444-555555555555',
        'azureenvironment' => 'AzureCloud',
        'azureusemsi' => true,
      )
      expect(manifest['vault_secrets']).to eq([])
    end

    it { is_expected.to contain_file(secret_file).with_ensure('absent') }
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        subscription_id: '11111111-2222-3333-4444-555555555555',
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file(secret_file).with_ensure('absent') }
    it { is_expected.not_to contain_archive(plugin_archive) }
  end

  context 'with a client secret but managed identity' do
    let(:params) do
      {
        auth_mode: 'managed_identity',
        subscription_id: '11111111-2222-3333-4444-555555555555',
        client_secret: sensitive('azure-test-secret'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{only used with auth_mode => 'service_principal'}) }
  end

  context 'with service principal but no tenant id' do
    let(:params) do
      {
        subscription_id: '11111111-2222-3333-4444-555555555555',
        client_id: '99999999-8888-7777-6666-555555555555',
        client_secret: sensitive('azure-test-secret'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$tenant_id is required}) }
  end

  context 'with service principal but no client secret when present' do
    let(:params) do
      {
        subscription_id: '11111111-2222-3333-4444-555555555555',
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$client_secret is required}) }
  end

  context 'with a malformed subscription id' do
    let(:params) do
      {
        subscription_id: 'not-a-guid',
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
        client_secret: sensitive('azure-test-secret'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{not an Azure subscription GUID}) }
  end

  context 'with a missing subscription id' do
    let(:params) do
      {
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
        client_secret: sensitive('azure-test-secret'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$subscription_id is required}) }
  end

  context 'with a plain-string (non-Sensitive) client secret' do
    let(:params) do
      {
        subscription_id: '11111111-2222-3333-4444-555555555555',
        tenant_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        client_id: '99999999-8888-7777-6666-555555555555',
        client_secret: 'plain-secret',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end
end
