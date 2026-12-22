# frozen_string_literal: true

require 'spec_helper'

describe 'win_acme' do
  on_supported_os.each do |os, facts|
    context "on #{os}" do
      let(:facts) { facts }

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_class('win_acme::install') }
      it { is_expected.to contain_class('win_acme::config') }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme').with_ensure('directory')
      }

      it {
        is_expected.to contain_archive('C:\\Program Files\\win-acme\\win-acme-v2.4.1.2444-x64.zip').with(
          'ensure'          => 'present',
          'source'          => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/win-acme.v2.4.1.2444.x64.pluggable.zip',
          'checksum'        => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
          'checksum_type'   => 'sha256',
          'extract'         => true,
          'extract_path'    => 'C:\\Program Files\\win-acme',
          'extract_command' => %r{Expand-Archive},
          'cleanup'         => true,
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'ensure'  => 'file',
          'content' => %r{"DefaultBaseUri": "https://acme-v02\.api\.letsencrypt\.org/"},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'content' => %r{"ClientName": "win-acme"},
        )
      }
    end
  end

  context 'on an unsupported operating system' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Debian',
          'name' => 'Debian',
          'release' => { 'major' => '12', 'full' => '12.0' },
        },
      }
    end

    it { is_expected.to compile.and_raise_error(%r{win_acme only supports Windows}) }
  end

  context 'with a custom install_dir, server and proxy' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) do
      {
        install_dir: 'D:\\Tools\\win-acme',
        acme_server: 'https://acme-staging-v02.api.letsencrypt.org/',
        proxy_url: 'http://proxy.example.com:3128',
        client_name: 'win-acme-test',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme').with_ensure('directory')
    }

    it {
      is_expected.to contain_archive('D:\\Tools\\win-acme\\win-acme-v2.4.1.2444-x64.zip').with(
        'extract_path' => 'D:\\Tools\\win-acme',
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUri": "https://acme-staging-v02\.api\.letsencrypt\.org/"},
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\settings.json').with(
        'content' => %r{"ClientName": "win-acme-test"},
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\settings.json').with(
        'content' => %r{"Url": "http://proxy\.example\.com:3128"},
      )
    }
  end

  context 'with arch x86' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2019', 'full' => '10.0.17763' },
        },
      }
    end
    let(:params) { { arch: 'x86' } }

    it {
      is_expected.to contain_archive('C:\\Program Files\\win-acme\\win-acme-v2.4.1.2444-x86.zip').with(
        'source'   => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/win-acme.v2.4.1.2444.x86.pluggable.zip',
        'checksum' => 'ddf33ca91895b0c248cf0afa38f588e48a7cf978ba0f28914ee8a90511ef99f6',
      )
    }
  end

  context 'with an internal mirror download_url and checksum' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) do
      {
        download_url: 'https://artifacts.example.com/win-acme/custom.zip',
        checksum: 'a' * 64,
      }
    end

    it {
      is_expected.to contain_archive('C:\\Program Files\\win-acme\\win-acme-v2.4.1.2444-x64.zip').with(
        'source'   => 'https://artifacts.example.com/win-acme/custom.zip',
        'checksum' => 'a' * 64,
      )
    }
  end

  context 'with an unknown version and no download_url/checksum' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { version: '9.9.9.9999' } }

    it { is_expected.to compile.and_raise_error(%r{no known download URL/checksum}) }
  end

  context 'with an unknown version but explicit download_url and checksum' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) do
      {
        version: '9.9.9.9999',
        download_url: 'https://artifacts.example.com/win-acme/v9.9.9.9999.zip',
        checksum: 'b' * 64,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_archive('C:\\Program Files\\win-acme\\win-acme-v9.9.9.9999-x64.zip').with(
        'source'   => 'https://artifacts.example.com/win-acme/v9.9.9.9999.zip',
        'checksum' => 'b' * 64,
      )
    }
  end

  context 'with manage_install false' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { manage_install: false } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_class('win_acme::install') }
    it { is_expected.not_to contain_archive('C:\\Program Files\\win-acme\\win-acme-v2.4.1.2444-x64.zip') }
    it { is_expected.to contain_class('win_acme::config') }
  end

  context 'with manage_config false' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { manage_config: false } }

    it { is_expected.not_to contain_class('win_acme::config') }
    it { is_expected.not_to contain_file('C:\\Program Files\\win-acme\\settings.json') }
  end

  context 'with ensure absent' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { ensure: 'absent' } }

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme').with(
        'ensure'  => 'absent',
        'recurse' => true,
        'force'   => true,
      )
    }

    it { is_expected.not_to contain_archive('C:\\Program Files\\win-acme\\win-acme-v2.4.1.2444-x64.zip') }
    it { is_expected.not_to contain_file('C:\\Program Files\\win-acme\\settings.json') }
  end

  context 'with an invalid version' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { version: '2.4' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Version}) }
  end

  context 'with an invalid arch' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { arch: 'sparc' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Arch}) }
  end
end
