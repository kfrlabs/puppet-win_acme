# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment' do
  let(:title) { 'files' }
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
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\files.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  def pfx_secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\deployments\\generic\\files.pfx-password.txt'
  end

  def pem_secret_file
    'C:\\Program Files\\win-acme\\.puppet\\secrets\\deployments\\generic\\files.pem-password.txt'
  end

  def apply_exec
    'win_acme::deployment::generic files apply'
  end

  def unwrap(value)
    value.respond_to?(:unwrap) ? value.unwrap : value
  end

  context 'with friendly name, stores, exports, ACLs and hooks' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        stores: ['LocalMachine\\WebHosting'],
        key_acl_read: ['NT AUTHORITY\\NETWORK SERVICE'],
        key_acl_fullcontrol: ['BUILTIN\\Administrators'],
        pfx_path: 'C:\\certificates\\pfx',
        pfx_filename: 'example',
        pfx_password: sensitive('pfx-s3cr3t'),
        pem_path: 'C:\\certificates\\pem',
        pem_password: sensitive('pem-s3cr3t'),
        pre_hook: 'C:\\win-acme\\hooks\\pre.ps1',
        post_hook: 'C:\\win-acme\\hooks\\post.ps1',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_class('win_acme::deployments') }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\win-acme-deploy.ps1').with(
        'ensure' => 'file',
        'source' => 'puppet:///modules/win_acme/win-acme-deploy.ps1',
      )
    }

    it 'publishes a secret-free manifest with exports, ACLs and default hook arguments' do
      expect(manifest['kind']).to eq('generic')
      expect(manifest['title']).to eq('files')
      expect(manifest['certificate']).to eq(
        'friendly_name' => 'example.com',
        'common_name' => nil,
        'thumbprint' => nil,
      )
      expect(manifest['stores']).to eq(['LocalMachine\\WebHosting'])
      expect(manifest['key_acl_read']).to eq(['NT AUTHORITY\\NETWORK SERVICE'])
      expect(manifest['exports']['pfx']).to eq(
        'path' => 'C:\\certificates\\pfx',
        'filename' => 'example',
        'password_file' => pfx_secret_file,
      )
      expect(manifest['exports']['pem']['password_file']).to eq(pem_secret_file)
      expect(manifest['pre_hook']['script']).to eq('C:\\win-acme\\hooks\\pre.ps1')
      expect(manifest['pre_hook']['arguments']).to include('-Thumbprint {Thumbprint}')
      expect(manifest['post_hook']['arguments']).to include('-PfxPath {PfxPath}')
      expect(manifest['target']).to eq({})
      expect(manifest['script_target']).to be_nil
      content = catalogue.resource('file', manifest_file)[:content]
      expect(content).not_to include('s3cr3t')
    end

    it 'writes passwords only as Sensitive secret file content' do
      expect(unwrap(catalogue.resource('file', pfx_secret_file)[:content])).to eq('pfx-s3cr3t')
      expect(unwrap(catalogue.resource('file', pem_secret_file)[:content])).to eq('pem-s3cr3t')
    end

    it {
      is_expected.to contain_exec(apply_exec).with(
        'command' => %r{-Mode Apply -ManifestPath "C:\\Program Files\\win-acme\\\.puppet\\deployments\\generic\\files\.json"},
        'unless' => %r{-Mode Test -ManifestPath "C:\\Program Files\\win-acme\\\.puppet\\deployments\\generic\\files\.json"},
        'timeout' => 900,
        'logoutput' => true,
      )
    }

    it 'keeps passwords out of the exec command and guard' do
      exec_resource = catalogue.resource('exec', apply_exec)
      expect(exec_resource[:command]).not_to include('s3cr3t')
      expect(exec_resource[:unless]).not_to include('s3cr3t')
    end
  end

  context 'with the referenced certificate managed in the same catalog' do
    let(:pre_condition) do
      <<-PUPPET
      include win_acme
      win_acme::certificate { 'example.com':
        source      => 'manual',
        hosts       => ['example.com'],
        deployments => ['generic/files'],
      }
      PUPPET
    end
    let(:params) { { certificate_friendly_name: 'example.com' } }

    it { is_expected.to compile.with_all_deps }

    it 'orders the apply exec after the certificate create exec' do
      is_expected.to contain_exec(apply_exec).that_requires('Exec[win_acme::certificate example.com create]')
    end
  end

  context 'with a thumbprint selector' do
    let(:params) do
      {
        certificate_thumbprint: '0123456789ABCDEF0123456789ABCDEF01234567',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { expect(manifest['certificate']['thumbprint']).to eq('0123456789ABCDEF0123456789ABCDEF01234567') }
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'example.com',
        pfx_path: 'C:\\certificates\\pfx',
        pfx_password: sensitive('pfx-s3cr3t'),
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_exec(apply_exec) }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
    it { is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\deployments\\generic\\files.applied').with_ensure('absent') }
    it { is_expected.to contain_file(pfx_secret_file).with_ensure('absent') }
  end

  context 'without any certificate selector' do
    let(:params) { {} }

    it { is_expected.to compile.and_raise_error(%r{set \$certificate_friendly_name}) }
  end

  context 'with an invalid thumbprint' do
    let(:params) { { certificate_thumbprint: 'not-a-thumbprint' } }

    it { is_expected.to compile.and_raise_error(%r{is not a SHA-1 thumbprint}) }
  end

  context 'with a pfx password but no pfx_path' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        pfx_password: sensitive('pfx-s3cr3t'),
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$pfx_path is required}) }
  end

  context 'with hook arguments but no hook' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        pre_hook_arguments: '-Thumbprint {Thumbprint}',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{\$pre_hook_arguments is set but \$pre_hook is not}) }
  end

  context 'with a plain-string (non-Sensitive) pfx_password' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        pfx_path: 'C:\\certificates\\pfx',
        pfx_password: 'plain-s3cr3t',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Sensitive}) }
  end

  context 'with an invalid target store' do
    let(:params) do
      {
        certificate_friendly_name: 'example.com',
        stores: ['LocalMachine\\Root'],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::DeploymentStore}) }
  end

  context 'with a title containing a slash' do
    let(:title) { 'a/b' }
    let(:params) { { certificate_friendly_name: 'example.com' } }

    it { is_expected.to compile.and_raise_error(%r{not a usable deployment name}) }
  end
end
