# @summary Installs and configures win-acme (wacs), a Windows ACMEv2 client
#
# @description
#   Installs and configures win-acme (wacs), a Windows ACMEv2 client
#   for Let's Encrypt and other ACMEv2 services, on supported Windows
#   Server versions (2016-2025).
#
#   The class installs a pinned, checksum-verified win-acme release
#   ZIP into $install_dir, manages `settings.json` (ACME server,
#   account/notification email, proxy and global defaults), and
#   manages the `wacs.exe --renew` scheduled task win-acme needs for
#   unattended renewals. Installation and upgrades are idempotent:
#   the release ZIP is retained in `<install_dir>\.cache` and its
#   SHA-256 checksum is the upgrade trigger (see
#   docs/adr/0010-install-idempotence-upgrade-scheduled-task.md).
#   Certificates are managed with the `win_acme::certificate`
#   defined type (one win-acme renewal per resource, title =
#   friendly name); its renewals are executed by the daily
#   `wacs.exe --renew` scheduled task managed here. See
#   docs/adr/0012-certificate-resource-implementation.md.
#
# @example Declaring the class with defaults
#   include win_acme
#
# @example Pinning a version and ACME server
#   class { 'win_acme':
#     version     => '2.4.1.2444',
#     arch        => 'x64',
#     acme_server => 'letsencrypt',
#   }
#
# @example Using the Let's Encrypt staging server (testing)
#   class { 'win_acme':
#     acme_server   => 'letsencrypt-staging',
#     account_email => 'acme-admin@example.com',
#   }
#
# @example Installing from an internal mirror
#   class { 'win_acme':
#     download_url => 'https://artifacts.example.com/win-acme/v2.4.1.2444/win-acme.v2.4.1.2444.x64.pluggable.zip',
#     checksum     => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
#   }
#
# @example Removing win-acme (install directory and scheduled task)
#   class { 'win_acme':
#     ensure => 'absent',
#   }
#
# @param ensure
#   Whether win-acme should be installed (`present`) or removed
#   (`absent`). When `absent`, the scheduled task managed by this
#   module is removed first (unless $manage_scheduled_task is
#   `false`) and then the install directory — including the managed
#   `settings.json` and the cached release ZIP — is removed
#   recursively. win-acme state outside the install directory
#   (`%programdata%\<client_name>\<server>` renewal/account store)
#   is deliberately left untouched.
# @param version
#   Full win-acme build version to install, including the upstream
#   build number, for example `2.4.1.2444`. Must be a version with a
#   known download URL and checksum (see `win_acme::releases` in
#   `data/common.yaml`), unless $download_url and $checksum are given.
#   Changing the version (in either direction) re-extracts the new
#   release over the existing installation; `settings.json` and the
#   win-acme state directory are preserved.
# @param arch
#   CPU architecture of the win-acme release asset to install.
# @param install_dir
#   Directory win-acme is installed into. The upstream recommendation
#   is a non-temporary directory below `%programfiles%`; the scheduled
#   renewal task runs `wacs.exe` from here. The verified release ZIP
#   is cached in `<install_dir>\.cache\win-acme.zip` (its checksum
#   drives idempotent installs/upgrades) and a `.win-acme-installed`
#   marker records version, architecture, source URL and SHA-256.
#   Locations inside a user profile, `Temp` or `AppData` are refused
#   at compile time: the renewal task executes binaries and helper
#   scripts from this directory as SYSTEM (see ADR 0016).
#   Paths below a per-user profile, `Temp` or `AppData` are
#   rejected at compile time: the renewal task runs as SYSTEM from
#   this directory, so it must not be user-writable (ADR 0016).
# @param download_url
#   Optional override for the release asset URL, for example for an
#   internal artifact mirror. Must be an `https://` (or trusted
#   `puppet://`) URL and requires $checksum — the checksum of a known
#   release is never silently reused for a custom URL. Takes
#   precedence over the URL from the `win_acme::releases` table.
# @param checksum
#   Optional SHA-256 checksum (64 hex characters) of the release asset.
#   Required when $download_url is set or when $version/$arch is not in
#   the `win_acme::releases` table. Takes precedence over the table.
#   Case-insensitive; it is normalized to lowercase before use.
# @param acme_server
#   Default ACMEv2 endpoint written to `settings.json` as
#   `Acme.DefaultBaseUri`. Accepts the presets `letsencrypt`
#   (production, the default), `letsencrypt-staging` and `zerossl`,
#   or any explicit `https://` ACMEv2 directory URL. Note that
#   win-acme 2.4.x upstream defaults new interactive installations
#   to ZeroSSL; this module deliberately keeps Let's Encrypt as the
#   explicit default (see docs/adr/0004-install-source.md).
# @param acme_server_test
#   ACMEv2 endpoint written as `Acme.DefaultBaseUriTest` (used by
#   win-acme `--test` runs). When `undef` (the default) it is derived
#   from $acme_server: Let's Encrypt production pairs with staging
#   and vice versa; other servers get `null` (win-acme's upstream
#   default). Set explicitly to override the derivation.
# @param account_email
#   Contact email address for ACME operations. Written to
#   `settings.json` as the win-acme notification receiver
#   (`Notification.Email.ReceiverAddresses`). win-acme stores the
#   *account* registration email per ACME account in its own state
#   under `%programdata%`; it is created by `wacs.exe` on first
#   (unattended) registration — this module never fabricates account
#   state. Use the same address here so notification mail and the
#   future account registration use one documented contact.
# @param client_name
#   win-acme client name written to `settings.json` as
#   `Client.ClientName`. It is part of the default configuration path
#   (`%programdata%\<ClientName>\<BaseUri>`) where win-acme stores
#   renewal state, so changing it on an existing installation selects
#   a different (empty) renewal store.
# @param proxy_url
#   Proxy URL written to `settings.json` as `Proxy.Url`. When `undef`
#   (the default) the template renders the win-acme default
#   `[System]`, i.e. the system proxy configuration is used. URLs
#   embedding credentials (userinfo) are refused at compile time
#   because `settings.json` stores the value in plain text
#   readable by standard local users (see ADR 0016).
#   Credentials embedded as userinfo (`scheme://user:pass@host`)
#   are rejected at compile time because `settings.json` stores
#   the value in plain text (ADR 0016); use an unauthenticated
#   proxy or the system proxy configuration instead.
# @param version_check
#   Whether win-acme checks for new client versions
#   (`Client.VersionCheck` in `settings.json`). Upstream default is
#   `false` (no outbound version check); upgrades are driven by
#   Puppet through $version instead.
# @param renewal_days
#   Number of days before expiry at which win-acme considers a
#   certificate due for renewal (`ScheduledTask.RenewalDays`).
#   Upstream default is 55; changing it only affects when
#   `wacs.exe --renew` picks a renewal up, not the daily task trigger.
#   Certificates declared with `win_acme::certificate` use the same
#   value as their freshness window unless overridden per resource.
# @param rsa_key_bits
#   RSA private key size in bits for certificates generated with
#   the `rsa` CSR plugin (`Csr.Rsa.KeyBits` in `settings.json`).
#   Upstream default (and win-acme's minimum) is 3072/2048
#   respectively; this parameter defaults to the upstream 3072.
#   Changing it affects newly issued certificates (including the
#   next renewal of existing ones), not stored keys.
# @param ec_curve
#   Named EC curve for certificates generated with the `ec` CSR
#   plugin (`Csr.Ec.CurveName` in `settings.json`). Upstream
#   default is `secp384r1`; the ACME server must support the
#   chosen curve.
# @param private_key_exportable
#   Whether private keys saved to the Windows certificate store
#   are marked exportable
#   (`Store.CertificateStore.PrivateKeyExportable`). Upstream
#   default is `false` (not exportable); enable only when a
#   workload genuinely needs to export the key (for example
#   Exchange, clustering or migration tooling).
# @param manage_scheduled_task
#   Whether to manage the scheduled task that runs
#   `<install_dir>\wacs.exe --renew` daily. The task is removed before
#   the install directory when $ensure is `absent`. Set to `false`
#   when a task is managed elsewhere (or by win-acme itself); it is
#   then left completely untouched, including on uninstall.
# @param scheduled_task_name
#   Name of the managed scheduled task. When `undef` (the default)
#   the name is `<client_name> renewal` — the same convention
#   win-acme itself uses — so with defaults the task is
#   `win-acme renewal`.
# @param scheduled_task_time
#   Daily start time (24-hour `HH:MM`) of the renewal scheduled task.
#   Upstream win-acme staggers its own task with a random delay; this
#   module schedules at a fixed time for auditability with Puppet
#   unless $scheduled_task_random_delay is set.
# @param scheduled_task_random_delay
#   Optional ISO 8601 duration (for example `PT30M`, `PT2H` or `P1D`)
#   added as a random delay to the daily trigger, so a fleet does
#   not renew at the same minute. Requires the task scheduler v2
#   API; the module sets compatibility 4 on the task when this is
#   set. `undef` (the default) keeps the fixed start time.
# @param scheduled_task_enabled
#   Whether the renewal scheduled task is enabled. `false` leaves
#   the task in place but stops unattended renewals (certificates
#   then only renew when a Puppet run re-creates them or an
#   operator runs `wacs.exe --renew`); monitoring facts keep
#   reporting expiry. Default `true`.
# @param scheduled_task_use_wrapper
#   Whether the scheduled task runs the renewal wrapper script
#   (`<install_dir>\.puppet\win-acme-renew.ps1`, deployed by the
#   private `win_acme::renewal` class) instead of `wacs.exe
#   --renew` directly. The wrapper (see docs/renewal-monitoring.md)
#   adds single-instance locking, bounded retries with backoff,
#   timestamped log files, global and per-certificate pre/post
#   renewal hooks, and the `status.json` consumed by the
#   `win_acme_renewal_status` fact and the `win_acme::status` Bolt
#   task. Default `true`; `false` restores the bare
#   `wacs.exe --renew` task (no wrapper logging/hooks/retries).
# @param renewal_pre_hook
#   Node-local script run by the renewal wrapper before
#   `wacs.exe --renew` (scheduled runs only). A non-zero exit
#   aborts the run before any certificate is touched. Placeholders
#   in $renewal_pre_hook_arguments: `{Date}`. Managed outside
#   Puppet (path only); the hook reads its own secrets on the node.
# @param renewal_pre_hook_arguments
#   Argument template for $renewal_pre_hook. Never put secrets in
#   this string.
# @param renewal_post_hook
#   Node-local script run by the renewal wrapper after the
#   `wacs.exe --renew` attempts - on success and on failure alike
#   (notification/cleanup hooks). Placeholders in
#   $renewal_post_hook_arguments: `{Date}`, `{WacsExitCode}`,
#   `{Attempts}`, `{DurationSeconds}`.
# @param renewal_post_hook_arguments
#   Argument template for $renewal_post_hook. Never put secrets in
#   this string.
# @param renewal_max_attempts
#   Total number of `wacs.exe --renew` attempts per scheduled run
#   (1 = no retries). Renewal is idempotent - already-renewed
#   certificates are skipped by win-acme on a retry - and the
#   delay below keeps failed attempts clear of ACME
#   failed-validation rate limits. Default 3.
# @param renewal_retry_delay_minutes
#   Backoff in minutes between renewal attempts after a failure.
#   Default 15. Together with $renewal_max_attempts this bounds
#   the extra wall-clock time of a failing run; keep the total
#   inside your maintenance expectations.
# @param renewal_log_retention_days
#   Days the wrapper keeps renewal log files under
#   `<install_dir>\.puppet\renewal\logs\`; older logs are pruned
#   at the start of each run. Default 90.
# @param certificate_warning_days
#   Expiry threshold (days remaining) at which the
#   `win_acme_certificates` fact and the wrapper status report a
#   certificate as `warning`. Default 30 - comfortably inside the
#   default 55-day renewal window, so a healthy renewal cycle
#   clears the warning before it fires. Must be >=
#   $certificate_critical_days.
# @param certificate_critical_days
#   Expiry threshold (days remaining) for the `critical` status
#   (below `warning`, above `expired`). Default 7.
# @param manage_install
#   Whether to manage the win-acme installation (download and
#   extraction of the release asset). Set to `false` when the client
#   is installed outside Puppet, for example for tests. The scheduled
#   task and `settings.json` can still be managed.
# @param manage_config
#   Whether to manage `settings.json` in $install_dir. Set to `false`
#   to leave an existing (possibly hand-maintained) `settings.json`
#   completely untouched; upgrades still replace program files from
#   the release ZIP, which contains no `settings.json`. DNS
#   providers (`win_acme::plugin::*` referenced from a certificate
#   via `$dns_provider`) require the managed settings, because the
#   managed file pins win-acme's secret-vault location
#   (`Secrets.Json.FilePath`) and DPAPI encryption
#   (`Security.EncryptConfig`); certificates using them fail
#   compilation with `manage_config => false`.
# @param dns_prevalidate
#   Whether win-acme pre-validates DNS-01 challenge records
#   (`Validation.PreValidateDns`): after creating the TXT records
#   it polls the authoritative nameservers until the expected
#   values are visible before asking the ACME server to validate.
#   Upstream default `true`.
# @param dns_prevalidate_retry_count
#   How many times win-acme retries that pre-validation
#   (`Validation.PreValidateDnsRetryCount`) before proceeding
#   anyway. Upstream 2.4.x default is 10. Raise it for slow
#   propagators (secondary DNS, long TTLs on delegated zones).
# @param dns_prevalidate_retry_interval
#   Seconds between pre-validation retries
#   (`Validation.PreValidateDnsRetryInterval`). Upstream default
#   is 30. Together with the retry count this bounds the
#   propagation wait at roughly count × interval seconds (plus
#   query time); keep it comfortably below the per-certificate
#   `exec_timeout`.
# @param dns_servers
#   DNS servers win-acme queries during pre-validation
#   (`Validation.DnsServers`); it still discovers the authoritative
#   nameservers through them. Default `['[System]']` (the system
#   resolvers). Set explicit public resolvers when split-horizon
#   DNS would otherwise hide public challenge records.
# @param script_timeout
#   Timeout in seconds for DNS/installation scripts run by
#   win-acme (`Script.Timeout`, upstream default 600) - the budget
#   a script provider's create/delete calls (including any
#   `$propagation_delay_seconds` wait) must fit into.
#
class win_acme (
  Enum['present', 'absent'] $ensure = 'present',
  Win_acme::Version $version = '2.4.1.2444',
  Win_acme::Arch $arch = 'x64',
  Stdlib::Windowspath $install_dir = 'C:\Program Files\win-acme',
  Optional[Win_acme::DownloadUrl] $download_url = undef,
  Optional[Win_acme::Checksum] $checksum = undef,
  String[1] $acme_server = 'https://acme-v02.api.letsencrypt.org/',
  Optional[String[1]] $acme_server_test = undef,
  Optional[Win_acme::Email] $account_email = undef,
  String[1] $client_name = 'win-acme',
  Optional[String[1]] $proxy_url = undef,
  Boolean $version_check = false,
  Integer[1, 365] $renewal_days = 55,
  Integer[2048, 16384] $rsa_key_bits = 3072,
  Enum['secp256r1', 'secp384r1', 'secp521r1'] $ec_curve = 'secp384r1',
  Boolean $private_key_exportable = false,
  Boolean $manage_scheduled_task = true,
  Optional[String[1]] $scheduled_task_name = undef,
  Pattern['\A([01]\d|2[0-3]):[0-5]\d\z'] $scheduled_task_time = '09:00',
  Optional[String[1]] $scheduled_task_random_delay = undef,
  Boolean $scheduled_task_enabled = true,
  Boolean $scheduled_task_use_wrapper = true,
  Optional[String[1]] $renewal_pre_hook = undef,
  Optional[String[1]] $renewal_pre_hook_arguments = undef,
  Optional[String[1]] $renewal_post_hook = undef,
  Optional[String[1]] $renewal_post_hook_arguments = undef,
  Integer[1, 10] $renewal_max_attempts = 3,
  Integer[0, 1440] $renewal_retry_delay_minutes = 15,
  Integer[1, 3650] $renewal_log_retention_days = 90,
  Integer[0, 365] $certificate_warning_days = 30,
  Integer[0, 365] $certificate_critical_days = 7,
  Boolean $manage_install = true,
  Boolean $manage_config = true,
  Boolean $dns_prevalidate = true,
  Integer[0, 100] $dns_prevalidate_retry_count = 10,
  Integer[0, 3600] $dns_prevalidate_retry_interval = 30,
  Array[String[1], 1] $dns_servers = ['[System]'],
  Integer[1, 86400] $script_timeout = 600,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme only supports Windows (got os.family=${facts['os']['family']})")
  }

  $acme_server_url = $acme_server ? {
    'letsencrypt'          => 'https://acme-v02.api.letsencrypt.org/',
    'letsencrypt-staging'  => 'https://acme-staging-v02.api.letsencrypt.org/',
    'zerossl'              => 'https://acme.zerossl.com/v2/DV90/',
    default                => $acme_server,
  }

  if $acme_server_url !~ /^https:\/\// {
    fail("win_acme: \$acme_server must be 'letsencrypt', 'letsencrypt-staging', 'zerossl' or an https:// ACMEv2 URL (got '${acme_server}')")
  }

  $acme_server_test_url = if $acme_server_test {
    $acme_server_test
  } elsif $acme_server_url == 'https://acme-v02.api.letsencrypt.org/' {
    'https://acme-staging-v02.api.letsencrypt.org/'
  } elsif $acme_server_url == 'https://acme-staging-v02.api.letsencrypt.org/' {
    'https://acme-v02.api.letsencrypt.org/'
  } else {
    undef
  }

  if $acme_server_test_url and $acme_server_test_url !~ /^https:\/\// {
    fail("win_acme: \$acme_server_test must be an https:// ACMEv2 URL (got '${acme_server_test}')")
  }

  if $scheduled_task_random_delay and $scheduled_task_random_delay !~ /\A(?:P\d+D|P(?:\d+D)?T(?:\d+[HMS])+(?:\d+[HMS])*)\z/ {
    fail("win_acme: \$scheduled_task_random_delay must be an ISO 8601 duration like 'PT30M', 'PT2H' or 'P1D' (got '${scheduled_task_random_delay}')")
  }

  if $certificate_critical_days > $certificate_warning_days {
    fail("win_acme: \$certificate_critical_days (${certificate_critical_days}) must be <= \$certificate_warning_days (${certificate_warning_days}); a certificate cannot be critical before it is warning.")
  }

  if $renewal_pre_hook_arguments and !$renewal_pre_hook {
    fail('win_acme: $renewal_pre_hook_arguments is set but $renewal_pre_hook is not; the arguments would never be used.')
  }

  if $renewal_post_hook_arguments and !$renewal_post_hook {
    fail('win_acme: $renewal_post_hook_arguments is set but $renewal_post_hook is not; the arguments would never be used.')
  }

  # Security (ADR 0016): the scheduled renewal task runs as SYSTEM
  # and executes wacs.exe and the .puppet\*.ps1 helpers from
  # $install_dir. A user-writable location (per-user profile, Temp,
  # AppData) would let a standard user replace those executables
  # and gain code execution as SYSTEM at the next renewal.
  if $install_dir =~ /(?i)\\(users|temp|appdata)(\\|\z)/ {
    fail("win_acme: \$install_dir '${install_dir}' is inside a user-writable location (Users/Temp/AppData); the renewal task runs as SYSTEM from this directory. Choose an administrator-only directory such as 'C:\\Program Files\\win-acme'.")
  }

  # Security (ADR 0016): credentials embedded in $proxy_url would
  # be written in plain text to settings.json (readable by standard
  # users below %programfiles%). Use an unauthenticated proxy or
  # the system proxy configuration instead.
  if $proxy_url and $proxy_url =~ /\A[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\/@]+@/ {
    fail('win_acme: $proxy_url must not contain credentials (userinfo); settings.json stores it in plain text. Use an unauthenticated proxy or the system proxy configuration.')
  }

  $install_included = $manage_install or $manage_scheduled_task or $ensure == 'absent'

  if $install_included {
    contain win_acme::install # lint:ignore:relative_classname_inclusion
  }

  if $ensure == 'present' {
    # Renewal wrapper + monitoring data source (see
    # docs/renewal-monitoring.md). Contained unconditionally on
    # present nodes - even with manage_scheduled_task => false -
    # so the wrapper/facts scripts and their config are on the
    # node for operator-managed tasks and Facter alike. Ordering
    # is via direct resource edges (the .puppet support directory
    # requires the install directory; the scheduled task requires
    # the wrapper file), not class edges, to avoid cycles.
    contain win_acme::renewal # lint:ignore:relative_classname_inclusion
  }

  if $manage_config and $ensure == 'present' {
    contain win_acme::config # lint:ignore:relative_classname_inclusion
    if $install_included {
      Class['win_acme::install'] -> Class['win_acme::config']
    }
  }
}
