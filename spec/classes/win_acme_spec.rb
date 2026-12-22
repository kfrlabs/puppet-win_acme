# frozen_string_literal: true

require 'spec_helper'

describe 'win_acme' do
  # Single, retained cache ZIP: its SHA-256 checksum drives install,
  # upgrade and downgrade (see ADR 0010).
  let(:archive_title) { 'C:\\Program Files\\win-acme\\.cache\\win-acme.zip' }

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
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.cache').with_ensure('directory')
      }

      it {
        is_expected.to contain_archive(archive_title).with(
          'ensure'          => 'present',
          'source'          => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/win-acme.v2.4.1.2444.x64.pluggable.zip',
          'checksum'        => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
          'checksum_type'   => 'sha256',
          'checksum_verify' => true,
          'extract'         => true,
          'extract_path'    => 'C:\\Program Files\\win-acme',
          # No custom extract_command: the provider's built-in Windows
          # PowerShell extraction is used (ADR 0010).
          # Retained so steady-state runs are no-ops (idempotence) and
          # a checksum change re-extracts on upgrade/downgrade.
          'cleanup'         => false,
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.win-acme-installed').with(
          'ensure'  => 'file',
          'content' => %r{version=2\.4\.1\.2444\narch=x64\n},
        )
      }

      it {
        is_expected.to contain_scheduled_task('win-acme renewal').with(
          'ensure'    => 'present',
          'enabled'   => true,
          'command'   => 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          'arguments' => '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\\Program Files\\win-acme\\.puppet\\win-acme-renew.ps1"',
        )
      }

      it { is_expected.to contain_class('win_acme::renewal') }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\win-acme-renew.ps1').with(
          'ensure' => 'file',
          'source' => 'puppet:///modules/win_acme/win-acme-renew.ps1',
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\win-acme-facts.ps1').with(
          'ensure' => 'file',
          'source' => 'puppet:///modules/win_acme/win-acme-facts.ps1',
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
          'content' => %r{"max_attempts":3},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
          'content' => %r{"retry_delay_minutes":15},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
          'content' => %r{"warning_days":30},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
          'content' => %r{"critical_days":7},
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
          'content' => %r{"DefaultBaseUriTest": "https://acme-staging-v02\.api\.letsencrypt\.org/"},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'content' => %r{"ClientName": "win-acme"},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'content' => %r{"VersionCheck": false},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'content' => %r{"RenewalDays": 55},
        )
      }

      it {
        is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
          'content' => %r{"ReceiverAddresses": \[\]},
        )
      }

      # ADR 0016: plaintext credential files below .puppet\secrets
      # must not inherit the %programfiles% ACL (BUILTIN\Users read).
      it {
        is_expected.to contain_exec('win_acme secrets directory ACL').with(
          'command' => %r{icacls\.exe.*\.puppet\\secrets.*/inheritance:r.*S-1-5-18.*S-1-5-32-544},
          'unless'  => %r{S-1-5-32-545.*Get-Acl},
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
      is_expected.to contain_archive('D:\\Tools\\win-acme\\.cache\\win-acme.zip').with(
        'extract_path' => 'D:\\Tools\\win-acme',
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\.cache').with_ensure('directory')
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\.win-acme-installed').with(
        'content' => %r{version=2\.4\.1\.2444\n},
      )
    }

    it {
      is_expected.to contain_scheduled_task('win-acme-test renewal').with(
        'arguments' => %r{-File "D:\\Tools\\win-acme\\\.puppet\\win-acme-renew\.ps1"},
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"wacs_exe":"D:\\\\Tools\\\\win-acme\\\\wacs\.exe"},
      )
    }

    it {
      is_expected.to contain_file('D:\\Tools\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUri": "https://acme-staging-v02\.api\.letsencrypt\.org/"},
      )
    }

    it {
      # Staging as default pairs with production as the test server.
      is_expected.to contain_file('D:\\Tools\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUriTest": "https://acme-v02\.api\.letsencrypt\.org/"},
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
      is_expected.to contain_archive(archive_title).with(
        'source'   => 'https://github.com/win-acme/win-acme/releases/download/v2.4.1/win-acme.v2.4.1.2444.x86.pluggable.zip',
        'checksum' => 'ddf33ca91895b0c248cf0afa38f588e48a7cf978ba0f28914ee8a90511ef99f6',
      )
    }
  end

  context 'with the previous official release 2.2.9.1701 (upgrade/downgrade path)' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { version: '2.2.9.1701' } }

    it { is_expected.to compile.with_all_deps }

    it {
      # Same archive title as the default version: changing $version
      # changes source+checksum at the same path, which is exactly the
      # upgrade/downgrade trigger for the archive resource.
      is_expected.to contain_archive(archive_title).with(
        'source'   => 'https://github.com/win-acme/win-acme/releases/download/v2.2.9.1701/win-acme.v2.2.9.1701.x64.pluggable.zip',
        'checksum' => 'a2c874e9893a1d91e0329887f72c067dcc49800a49963fa7d61c5a4e09058f0c',
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.win-acme-installed').with(
        'content' => %r{version=2\.2\.9\.1701\n},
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
      is_expected.to contain_archive(archive_title).with(
        'source'   => 'https://artifacts.example.com/win-acme/custom.zip',
        'checksum' => 'a' * 64,
      )
    }
  end

  context 'with an uppercase checksum' do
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
        checksum: 'A' * 64,
      }
    end

    it {
      # Normalized to lowercase: the archive type compares digests as
      # lowercase hex strings.
      is_expected.to contain_archive(archive_title).with('checksum' => 'a' * 64)
    }
  end

  context 'with a download_url but no checksum' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { download_url: 'https://artifacts.example.com/win-acme/custom.zip' } }

    it { is_expected.to compile.and_raise_error(%r{download_url requires \$checksum}) }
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
      is_expected.to contain_archive(archive_title).with(
        'source'   => 'https://artifacts.example.com/win-acme/v9.9.9.9999.zip',
        'checksum' => 'b' * 64,
      )
    }
  end

  context 'with the letsencrypt-staging preset' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { acme_server: 'letsencrypt-staging' } }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUri": "https://acme-staging-v02\.api\.letsencrypt\.org/"},
      )
    }
  end

  context 'with the zerossl preset' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { acme_server: 'zerossl' } }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUri": "https://acme\.zerossl\.com/v2/DV90/"},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUriTest": null},
      )
    }
  end

  context 'with an explicit acme_server_test override' do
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
        acme_server: 'zerossl',
        acme_server_test: 'https://acme-staging-v02.api.letsencrypt.org/',
      }
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DefaultBaseUriTest": "https://acme-staging-v02\.api\.letsencrypt\.org/"},
      )
    }
  end

  context 'with an insecure http acme_server' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { acme_server: 'http://acme.example.com/' } }

    it { is_expected.to compile.and_raise_error(%r{\$acme_server must be}) }
  end

  context 'with an account_email and global defaults' do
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
        account_email: 'acme-admin@example.com',
        version_check: true,
        renewal_days: 30,
      }
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"ReceiverAddresses": \["acme-admin@example\.com"\]},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"VersionCheck": true},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"RenewalDays": 30},
      )
    }
  end

  context 'with a custom scheduled task name and time' do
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
        scheduled_task_name: 'Custom renewal',
        scheduled_task_time: '03:30',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_scheduled_task('Custom renewal').with(
        'command'   => 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        'arguments' => %r{-File "C:\\Program Files\\win-acme\\\.puppet\\win-acme-renew\.ps1"},
      )
    }

    it 'schedules the task daily at the configured time' do
      trigger = catalogue.resource('scheduled_task', 'Custom renewal')[:trigger]
      triggers = trigger.is_a?(Array) ? trigger : [trigger]
      expect(triggers.first['start_time']).to eq('03:30')
    end
  end

  context 'with manage_scheduled_task false' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { manage_scheduled_task: false } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_scheduled_task('win-acme renewal') }
    it { is_expected.to contain_archive(archive_title) }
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
    # The install class is still included to manage the scheduled
    # task, but declares no download/extraction resources.
    it { is_expected.to contain_class('win_acme::install') }
    it { is_expected.not_to contain_archive(archive_title) }
    it { is_expected.to contain_scheduled_task('win-acme renewal') }
    it { is_expected.to contain_class('win_acme::config') }
  end

  context 'with manage_install and manage_scheduled_task false' do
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
        manage_install: false,
        manage_scheduled_task: false,
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_class('win_acme::install') }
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

    it {
      # Removed before the install directory (ordering asserted in
      # manifests/install.pp via the file resource's require).
      is_expected.to contain_scheduled_task('win-acme renewal').with_ensure('absent')
    }

    it { is_expected.not_to contain_archive(archive_title) }
    it { is_expected.not_to contain_file('C:\\Program Files\\win-acme\\settings.json') }
  end

  context 'with ensure absent and manage_scheduled_task false' do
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
        ensure: 'absent',
        manage_scheduled_task: false,
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_scheduled_task('win-acme renewal') }
    it { is_expected.to contain_file('C:\\Program Files\\win-acme').with_ensure('absent') }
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

  context 'with an invalid checksum' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { checksum: 'not-a-sha256' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Checksum}) }
  end

  context 'with a plain http download_url' do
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
        download_url: 'http://artifacts.example.com/win-acme/custom.zip',
        checksum: 'a' * 64,
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::DownloadUrl}) }
  end

  context 'with an invalid account_email' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { account_email: 'not-an-email' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Email}) }
  end

  context 'with an invalid scheduled_task_time' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { scheduled_task_time: '25:99' } }

    it { is_expected.to compile.and_raise_error(%r{scheduled_task_time}) }
  end

  context 'with default private key settings' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"KeyBits": 3072},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"CurveName": "secp384r1"},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PrivateKeyExportable": false},
      )
    }
  end

  context 'with custom private key settings' do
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
        rsa_key_bits: 2048,
        ec_curve: 'secp256r1',
        private_key_exportable: true,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"KeyBits": 2048},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"CurveName": "secp256r1"},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PrivateKeyExportable": true},
      )
    }
  end

  context 'with DNS propagation and script settings' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PreValidateDns": true},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PreValidateDnsRetryCount": 10},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PreValidateDnsRetryInterval": 30},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DnsServers": \["\[System\]"\]},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"Timeout": 600},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"EncryptConfig": true},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"FilePath": "C:\\\\Program Files\\\\win-acme\\\\\.puppet\\\\secrets\\\\win-acme-secrets\.json"},
      )
    }
  end

  context 'with custom DNS propagation settings' do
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
        dns_prevalidate_retry_count: 20,
        dns_prevalidate_retry_interval: 60,
        dns_servers: ['1.1.1.1', '9.9.9.9'],
        script_timeout: 900,
      }
    end

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"PreValidateDnsRetryCount": 20},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"DnsServers": \["1\.1\.1\.1","9\.9\.9\.9"\]},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\settings.json').with(
        'content' => %r{"Timeout": 900},
      )
    }
  end

  context 'with an invalid rsa_key_bits' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { rsa_key_bits: 1024 } }

    it { is_expected.to compile.and_raise_error(%r{rsa_key_bits}) }
  end

  context 'with an invalid ec_curve' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { ec_curve: 'secp256k1' } }

    it { is_expected.to compile.and_raise_error(%r{ec_curve}) }
  end

  context 'with scheduled_task_use_wrapper false' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { scheduled_task_use_wrapper: false } }

    it { is_expected.to compile.with_all_deps }

    it {
      # ADR 0010 behaviour restored: bare wacs.exe --renew.
      is_expected.to contain_scheduled_task('win-acme renewal').with(
        'command'   => 'C:\\Program Files\\win-acme\\wacs.exe',
        'arguments' => '--renew',
      )
    }

    # The wrapper is still deployed (operator-managed tasks and
    # facts can use it), but the managed task does not require it.
    it { is_expected.to contain_class('win_acme::renewal') }
  end

  context 'with a scheduled_task_random_delay' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { scheduled_task_random_delay: 'PT30M' } }

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_scheduled_task('win-acme renewal').with(
        'compatibility' => 4,
      )
    }

    it 'adds random_delay to the daily trigger' do
      trigger = catalogue.resource('scheduled_task', 'win-acme renewal')[:trigger]
      triggers = trigger.is_a?(Array) ? trigger : [trigger]
      expect(triggers.first['random_delay']).to eq('PT30M')
    end
  end

  context 'with an invalid scheduled_task_random_delay' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { scheduled_task_random_delay: '30 minutes' } }

    it { is_expected.to compile.and_raise_error(%r{scheduled_task_random_delay.*ISO 8601}) }
  end

  context 'with scheduled_task_enabled false' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { scheduled_task_enabled: false } }

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_scheduled_task('win-acme renewal').with(
        'ensure'  => 'present',
        'enabled' => false,
      )
    }
  end

  context 'with custom renewal retry and hook settings' do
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
        renewal_max_attempts: 5,
        renewal_retry_delay_minutes: 30,
        renewal_log_retention_days: 30,
        renewal_pre_hook: 'C:\\win-acme\\hooks\\pre.ps1',
        renewal_post_hook: 'C:\\win-acme\\hooks\\post.ps1',
        renewal_post_hook_arguments: '{WacsExitCode} {Attempts}',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"max_attempts":5},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"retry_delay_minutes":30},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"pre_hook":"C:\\\\win-acme\\\\hooks\\\\pre\.ps1"},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"post_hook_arguments":"\{WacsExitCode\} \{Attempts\}"},
      )
    }
  end

  context 'with custom monitoring thresholds' do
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
        certificate_warning_days:  14,
        certificate_critical_days: 3,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"warning_days":14},
      )
    }

    it {
      is_expected.to contain_file('C:\\Program Files\\win-acme\\.puppet\\renewal\\renewal-config.json').with(
        'content' => %r{"critical_days":3},
      )
    }
  end

  context 'with certificate_critical_days above certificate_warning_days' do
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
        certificate_warning_days:  7,
        certificate_critical_days: 30,
      }
    end

    it { is_expected.to compile.and_raise_error(%r{certificate_critical_days.*certificate_warning_days}) }
  end

  context 'with renewal hook arguments but no hook' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { renewal_post_hook_arguments: '{WacsExitCode}' } }

    it { is_expected.to compile.and_raise_error(%r{renewal_post_hook_arguments is set but \$renewal_post_hook is not}) }
  end

  context 'with ensure absent and renewal monitoring (no renewal class)' do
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

    it { is_expected.not_to contain_class('win_acme::renewal') }
    it { is_expected.not_to contain_file('C:\\Program Files\\win-acme\\.puppet\\win-acme-renew.ps1') }
  end

  context 'with an install_dir in a user-writable location' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { install_dir: 'C:\\Users\\bob\\win-acme' } }

    it { is_expected.to compile.and_raise_error(%r{user-writable location}) }
  end

  context 'with credentials embedded in proxy_url' do
    let(:facts) do
      {
        'os' => {
          'family' => 'Windows',
          'name' => 'Windows',
          'release' => { 'major' => '2022', 'full' => '10.0.20348' },
        },
      }
    end
    let(:params) { { proxy_url: 'http://user:pass@proxy.example.com:3128' } }

    it { is_expected.to compile.and_raise_error(%r{\$proxy_url must not contain credentials}) }
  end
end
