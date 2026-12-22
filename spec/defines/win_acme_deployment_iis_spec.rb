# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment::iis' do
  let(:title) { 'web' }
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

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\iis\\web.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def apply_exec
    'win_acme::deployment::iis web apply'
  end

  context 'with a site name, host header and app pool' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        site_name: 'Default Web Site',
        host_header: 'example.com',
        app_pool_name: 'DefaultAppPool',
        recycle_app_pool: 'on_change',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'publishes kind, target and certificate selector in the manifest' do
      expect(manifest['kind']).to eq('iis')
      expect(manifest['certificate']['friendly_name']).to eq('example.com')
      expect(manifest['target']).to eq(
        'site_name' => 'Default Web Site',
        'site_id' => nil,
        'host_header' => 'example.com',
        'port' => 443,
        'ip_address' => '*',
        'ssl_flags' => 1,
        'app_pool_name' => 'DefaultAppPool',
        'recycle_app_pool' => 'on_change',
      )
    end

    it {
      is_expected.to contain_exec(apply_exec).with(
        'command' => %r{-Mode Apply -ManifestPath "C:\\Program Files\\win-acme\\\.puppet\\deployments\\iis\\web\.json"},
        'unless' => %r{-Mode Test -ManifestPath "C:\\Program Files\\win-acme\\\.puppet\\deployments\\iis\\web\.json"},
      )
    }
  end

  context 'with a site id, custom port and SNI disabled' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        site_id: 3,
        port: 8443,
        use_sni: false,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'records ssl_flags 0 and the custom port' do
      expect(manifest['target']['site_id']).to eq(3)
      expect(manifest['target']['port']).to eq(8443)
      expect(manifest['target']['ssl_flags']).to eq(0)
      expect(manifest['target']['host_header']).to eq('')
    end
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'example.com',
        site_name: 'Default Web Site',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_exec(apply_exec) }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
  end

  context 'with both site_name and site_id' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        site_name: 'Default Web Site',
        site_id: 3,
      }
    end

    it { is_expected.to compile.and_raise_error(%r{mutually exclusive}) }
  end

  context 'with neither site_name nor site_id' do
    let(:params) { { certificate_friendly_name: 'example.com' } }

    it { is_expected.to compile.and_raise_error(%r{set either \$site_name or \$site_id}) }
  end

  context 'with an invalid host header' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        site_name: 'Default Web Site',
        host_header: 'exa mple.com:443',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{not a usable IIS host header}) }
  end

  context 'with recycle on_change but no app pool' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        site_name: 'Default Web Site',
        recycle_app_pool: 'on_change',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$app_pool_name is required}) }
  end
end
