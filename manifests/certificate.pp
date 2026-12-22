# @summary Requests and manages an ACME certificate via win-acme
#
# @description
#   Declares one win-acme renewal: a certificate requested from an
#   ACME server for the given hosts (including Subject Alternative
#   Names and wildcards), validated with the chosen plugin, saved
#   to the configured stores and installed as configured. The
#   resource title is the win-acme friendly name (`--friendlyname`)
#   and must be unique per node; $renewal_id optionally sets the
#   stable win-acme renewal identifier (`--id`) instead.
#
#   Requires the `win_acme` class to be declared first (the
#   defined type reads install directory, client name and the
#   global renewal window from it, and the certificates it creates
#   are renewed by the daily `wacs.exe --renew` scheduled task the
#   class manages).
#
#   How it applies: a canonical, secret-free desired-state JSON is
#   written to `<install_dir>\.puppet\certificates\<title>.json`
#   and a PowerShell helper (`win-acme-certificate.ps1`, deployed
#   by the private `win_acme::certificates` class) creates or
#   updates the renewal with one unattended `wacs.exe --source`
#   invocation. The create exec is guarded by the helper in test
#   mode, which passes only when the applied configuration still
#   matches the desired state (compared as a SHA-256 hash that also
#   covers the export password files), a matching renewal exists,
#   and every configured store holds the expected certificate or
#   export files. Steady-state runs therefore change nothing and
#   issue nothing; a configuration change, a deleted renewal or a
#   missing/expired certificate re-creates exactly that renewal.
#   Present certificates are renewed by `wacs.exe --renew` (the
#   scheduled task), not by Puppet re-issuing on every run.
#
#   Secrets: $pfx_password and $pem_password are
#   `Sensitive[String]`; Puppet writes each to a file under
#   `<install_dir>\.puppet\secrets\` (redacted in reports) and the
#   helper passes it to wacs.exe at runtime without ever printing
#   it - wacs output is redacted before it reaches Puppet logs.
#   DNS provider credentials go through the `win_acme::plugin::*`
#   defined types (`$dns_provider` below), never through this
#   resource: providers accept them only as `Sensitive` values
#   (Hiera-eyaml/Vault/ENC on the control side), write them only
#   as redacted files, and the helper materializes them into
#   win-acme's DPAPI-encrypted secret vault - wacs.exe receives
#   `vault://json/<key>` references, never credential values, so
#   nothing secret-shaped reaches command lines, renewal JSONs,
#   logs or reports (see docs/dns-providers.md and
#   docs/adr/0013-dns-providers.md). Certificate private keys are
#   likewise never handled by Puppet; with `source => 'csr'` the
#   key file is referenced by path only.
#
#   With `ensure => 'absent'` the renewal is cancelled with
#   `wacs.exe --cancel` and the Puppet state artifacts are removed;
#   the certificate itself, any exported files and IIS bindings
#   are left untouched, mirroring win-acme's own cancel semantics.
#   Revocation is a deliberate operator action (Bolt task or
#   interactive wacs), never a catalog change.
#
# @example Requesting a certificate for an IIS site binding
#   win_acme::certificate { 'example.com':
#     source => 'iis',
#     hosts  => ['example.com', 'www.example.com'],
#   }
#
# @example Requesting a certificate for explicit host names with SANs, HTTP-01 via webroot
#   win_acme::certificate { 'example.com':
#     source    => 'manual',
#     hosts     => ['example.com', 'www.example.com', '*.example.com'],
#     webroot   => 'C:\\inetpub\\wwwroot',
#     validation => 'filesystem',
#     installations => [], # store only, no IIS binding changes
#   }
#
# @example DNS-01 with a node-local DNS script (credentials stay on the node)
#   win_acme::certificate { 'example.com':
#     source          => 'manual',
#     hosts           => ['example.com', '*.example.com'],
#     validation      => 'script',
#     validation_mode => 'dns-01',
#     validation_options => {
#       'dnsscript' => 'C:\\win-acme\\dns.cmd',
#     },
#     installations   => [],
#   }
#
# @example DNS-01 wildcard with a Cloudflare provider account
#   win_acme::plugin::cloudflare { 'prod':
#     api_token => Sensitive('eyaml:...'), # from ENC/Hiera, not literally
#   }
#
#   win_acme::certificate { 'example.com':
#     source          => 'manual',
#     hosts           => ['example.com', '*.example.com'],
#     validation      => 'cloudflare',
#     validation_mode => 'dns-01',
#     dns_provider    => 'cloudflare/prod',
#     installations   => [],
#   }
#
# @example TLS-ALPN-01 self-hosted validation
#   win_acme::certificate { 'example.com':
#     source          => 'manual',
#     hosts           => ['example.com'],
#     validation      => 'selfhosting',
#     validation_mode => 'tls-alpn-01',
#   }
#
# @example Certificate store plus PFX and PEM export (passwords are Sensitive)
#   win_acme::certificate { 'example.com':
#     source            => 'manual',
#     hosts             => ['example.com', 'www.example.com'],
#     stores            => ['certificatestore', 'pfxfile', 'pemfiles'],
#     certificate_store => 'My',
#     pfx_path          => 'C:\\certificates\\pfx',
#     pfx_password      => Sensitive('change-me'),
#     pem_path          => 'C:\\certificates\\pem',
#     pem_password      => Sensitive('change-me-too'),
#     key_acl_read      => ['NT AUTHORITY\\NETWORK SERVICE'],
#   }
#
# @example Testing against the Let's Encrypt staging environment
#   win_acme::certificate { 'example.com':
#     source      => 'manual',
#     hosts       => ['example.com'],
#     acme_server => 'letsencrypt-staging',
#   }
#
# @example Removing a renewal (certificate itself is kept)
#   win_acme::certificate { 'example.com':
#     ensure => 'absent',
#     source => 'manual',
#   }
#
# @example Deploying every renewal to IIS and Exchange
#   win_acme::certificate { 'mail.example.com':
#     source      => 'manual',
#     hosts       => ['mail.example.com'],
#     deployments => ['iis/web', 'exchange/mail'],
#   }
#
#   win_acme::deployment::iis { 'web':
#     certificate_friendly_name => 'mail.example.com',
#     site_name                 => 'Default Web Site',
#     host_header               => 'mail.example.com',
#   }
#
#   win_acme::deployment::exchange { 'mail':
#     certificate_friendly_name => 'mail.example.com',
#     services                  => ['IIS', 'SMTP'],
#   }
#
# @param source
#   Source plugin selecting the hosts the certificate is requested
#   for: `iis` (IIS site bindings), `manual` (explicit host names)
#   or `csr` (existing CSR/key pair).
# @param ensure
#   Whether the renewal should exist (`present`, the default) or be
#   cancelled (`absent`, via `wacs.exe --cancel`; certificates and
#   bindings are not touched).
# @param hosts
#   Host names (including SANs and wildcards) to request the
#   certificate for. Required for `manual`; for `iis` they filter
#   the site bindings (either $hosts or $site_id is required);
#   unused for `csr`. Compared case-insensitively and de-duplicated.
# @param site_id
#   IIS site identifier (`--siteid`) when $source is `iis`.
# @param common_name
#   Common name (`--commonname`) for the certificate. Defaults to
#   the first entry of $hosts (win-acme behaviour).
# @param webroot
#   Web root directory for `filesystem` validation (`--webroot`).
#   Required with `validation => 'filesystem'`, rejected otherwise.
# @param validation
#   Validation plugin used to prove control of the host names.
#   DNS provider plugins read their credentials from node-local
#   files/scripts; never pass credentials through Puppet.
# @param validation_mode
#   Challenge type used by the validation plugin: `http-01`
#   (selfhosting/filesystem/ftp/sftp/webdav/rest), `dns-01`
#   (DNS provider plugins) or `tls-alpn-01` (selfhosting only).
#   Incompatible plugin/mode combinations fail compilation.
# @param installations
#   Installation plugins run after a certificate is issued: any of
#   `iis` (create/update HTTPS bindings) and `script` (run a
#   deployment script). An empty list stores the certificate only.
# @param renewal_id
#   Optional stable win-acme renewal identifier (`--id`). When
#   `undef`, win-acme derives the identifier itself and the renewal
#   is matched by friendly name (the title).
# @param emailaddress
#   ACME account email address (`--emailaddress`). Only used when
#   no ACME account exists on the node yet (first registration).
# @param accept_tos
#   Whether to accept the ACME server terms of service
#   (`--accepttos`) on first registration.
# @param acme_server
#   Per-certificate ACMEv2 endpoint (`--baseuri`): the presets
#   `letsencrypt`, `letsencrypt-staging`, `zerossl` or an explicit
#   `https://` URL. `undef` uses the server configured by the
#   `win_acme` class. Use `letsencrypt-staging` per certificate to
#   test without touching production rate limits.
# @param exclude_bindings
#   Host names to exclude from an `iis` source (`--excludebindings`).
# @param csr_file
#   Path of an existing CSR file (`--csrfile`). Required with
#   `source => 'csr'`; the file is managed outside Puppet.
# @param pk_file
#   Path of the private key belonging to $csr_file (`--pkfile`).
#   Referenced by path only; its content is never read by Puppet.
#   Required with `source => 'csr'`.
# @param validation_options
#   Extra non-secret validation plugin arguments, passed as
#   `--<key> <value>` (Boolean `true` passes a bare switch).
#   Keys must match `\A[a-z][a-z0-9-]*\z`; keys that look like
#   credentials (password, secret, token, api-key, private-key,
#   credential) are rejected - credentials belong in a
#   `win_acme::plugin::*` provider (see $dns_provider), never here.
# @param dns_provider
#   DNS provider account (`<type>/<title>`), for example
#   `'cloudflare/prod'`, `'azure/prod'`, `'rfc2136/internal'`,
#   `'ovh/prod'` or `'script/custom'`, referencing one
#   `win_acme::plugin::<type>` instance. Requires
#   `validation_mode => 'dns-01'` and the matching plugin in
#   $validation (`cloudflare`/`azure`/`rfc2136` for the native
#   providers, `script` for `ovh`/`script`), requires the managed
#   `settings.json` (`manage_config`), and takes over the
#   provider-owned validation arguments (credentials as vault
#   references, script paths/templates) - setting those keys in
#   $validation_options together with $dns_provider fails
#   compilation. Wildcard hosts are validated through the
#   provider like any other DNS-01 name; propagation waiting is
#   configured globally on the `win_acme` class
#   (`$dns_prevalidate*`), challenge records are deleted by the
#   provider after validation.
# @param csr_plugin
#   Key generation plugin (`--csr`): `rsa` or `ec`. Ignored for
#   `source => 'csr'`, which uses the supplied key pair. Key size
#   and EC curve are global settings (`$rsa_key_bits` /
#   `$ec_curve` on the `win_acme` class).
# @param ocsp_must_staple
#   Request the OCSP Must-Staple extension (`--ocsp-must-staple`).
# @param reuse_privatekey
#   Reuse the same private key across renewals
#   (`--reuse-privatekey`, e.g. for DANE).
# @param stores
#   Store plugins to save the certificate to, comma-combined into
#   one renewal: `certificatestore` (Windows certificate store,
#   LocalMachine), `userstore`, `pfxfile`, `pemfiles`, `centralssl`.
#   At least one store is required.
# @param certificate_store
#   Name of the LocalMachine certificate store for the
#   `certificatestore` plugin (`--certificatestore`), for example
#   `My` (LocalMachine\My, Personal) or `WebHosting`. `undef` uses
#   win-acme's default (WebHosting where it exists, else My).
# @param keep_existing
#   Do not remove the previous certificate on renewal
#   (`--keepexisting`; `certificatestore`/`userstore` only).
# @param key_acl_read
#   Additional principals granted read access to the private key
#   (`--acl-read`, `certificatestore` only), e.g. service accounts.
# @param key_acl_fullcontrol
#   Additional principals granted full control of the private key
#   (`--acl-fullcontrol`, `certificatestore` only).
# @param pfx_path
#   Directory for `.pfx` exports of the `pfxfile` plugin
#   (`--pfxfilepath`). Required when `pfxfile` is in $stores.
# @param pfx_filename
#   File name prefix for `pfxfile` exports (`--pfxfilename`).
#   Defaults to the common name.
# @param pfx_password
#   Password for `.pfx` exports (`--pfxpassword` for `pfxfile`,
#   `--centralsslstore` files for `centralssl`). Sensitive: stored
#   by Puppet only as redacted file content under
#   `<install_dir>\.puppet\secrets\` and handed to wacs.exe at
#   runtime; win-acme encrypts it in its own renewal store.
# @param centralssl_path
#   IIS Central Certificate Store directory for the `centralssl`
#   plugin (`--centralsslstore`). Required when `centralssl` is in
#   $stores.
# @param pem_path
#   Directory for `.pem` exports of the `pemfiles` plugin
#   (`--pemfilespath`). Required when `pemfiles` is in $stores.
# @param pem_filename
#   File name prefix for `pemfiles` exports (`--pemfilesname`).
#   Defaults to the common name. Exported files are
#   `<name>-crt.pem`, `<name>-key.pem`, `<name>-chain.pem` and
#   `<name>-chain-only.pem`.
# @param pem_password
#   Password for the PEM private key file (`--pempassword`).
#   Sensitive, handled like $pfx_password.
# @param installation_site_id
#   IIS site to install new bindings on (`--installationsiteid`).
#   Only with `iis` in $installations; defaults to the source site.
# @param ssl_port
#   Port for newly created HTTPS bindings (`--sslport`). Only
#   with `iis` in $installations; defaults to 443 upstream.
# @param script
#   Deployment script for the `script` installation plugin
#   (`--script`). Required when `script` is in $installations.
#   The script reads any secrets it needs from the node itself.
# @param script_parameters
#   Parameters for $script (`--scriptparameters`). Never put
#   secrets in this string; let the script load them on the node.
# @param deployments
#   Certificate deployments (`win_acme::deployment::*`
#   instances, referenced as `<type>/<title>`) to run whenever
#   this certificate is (re)issued - including by the daily
#   scheduled `wacs.exe --renew` task, which Puppet cannot
#   observe: win-acme's `script` installation plugin then
#   invokes the deployment engine with the exact new
#   thumbprint (`{CertThumbprint}`). Requires a store plugin
#   with the private key (`certificatestore` or `userstore`)
#   and is mutually exclusive with the legacy `script`
#   installation (win-acme runs a single script; express
#   custom scripts as `win_acme::deployment::script`
#   instead). See docs/deployment.md.
# @param pre_renewal_script
#   Node-local script run by the certificate helper before
#   `wacs.exe` is invoked on Puppet-driven creation (a non-zero
#   exit aborts creation), and by the scheduled renewal wrapper
#   before `wacs.exe --renew` for certificates that are due
#   (missing, or expiring within their renewal window) - never
#   for certificates that are not due. win-acme itself has no
#   pre-issuance hook; the wrapper provides this path (see
#   docs/renewal-monitoring.md), and a deployment's `pre_hook`
#   remains the change-triggered pre-switch step. Placeholders
#   `{FriendlyName}`, `{CommonName}`, `{RenewalId}` and
#   `{DaysToExpiry}` are substituted in
#   $pre_renewal_script_parameters. Managed outside Puppet
#   (path only).
# @param pre_renewal_script_parameters
#   Parameters for $pre_renewal_script. Never put secrets in
#   this string. Also honoured by the scheduled renewal wrapper
#   (win-acme-renew.ps1) for due certificates.
# @param post_renewal_script
#   Node-local script run after this certificate is renewed:
#   by the certificate helper after Puppet-driven creation, and
#   by the scheduled renewal wrapper after a scheduled renewal
#   in which this certificate's thumbprint actually changed
#   (never for certificates that were not renewed, so services
#   are not restarted unnecessarily). Placeholders in
#   $post_renewal_script_parameters: `{FriendlyName}`,
#   `{CommonName}`, `{RenewalId}`, `{CertThumbprint}`,
#   `{CertSubject}` and `{CertNotAfter}` (the last three are
#   empty when no store certificate can be resolved, e.g. a
#   PFX-only store, on the Puppet path). In the helper the
#   applied marker is written before the hook runs, so a
#   failing post hook fails the run visibly without causing a
#   re-issuance on the next run. Managed outside Puppet (path
#   only).
# @param post_renewal_script_parameters
#   Parameters for $post_renewal_script. Never put secrets in
#   this string.
# @param renewal_days
#   Certificate freshness window in days used by this resource's
#   own guard: a certificate expiring within this window is
#   treated as due. `undef` uses the `win_acme` class
#   `$renewal_days`. Note the daily `wacs.exe --renew` task
#   applies the class-level window every day regardless.
# @param exec_timeout
#   Timeout in seconds for the wacs.exe create/cancel executions.
#   Issuance involves ACME round-trips and DNS propagation, so the
#   default is generous.
#
define win_acme::certificate (
  Win_acme::Source $source,
  Enum['present', 'absent'] $ensure = 'present',
  Array[Win_acme::Hostname] $hosts = [],
  Optional[Integer[1]] $site_id = undef,
  Optional[String[1]] $common_name = undef,
  Optional[Stdlib::Windowspath] $webroot = undef,
  Win_acme::Validation $validation = 'selfhosting',
  Enum['http-01', 'dns-01', 'tls-alpn-01'] $validation_mode = 'http-01',
  Array[String[1]] $installations = ['iis'],
  Optional[String[1]] $renewal_id = undef,
  Optional[String[1]] $emailaddress = undef,
  Boolean $accept_tos = false,
  Optional[String[1]] $acme_server = undef,
  Array[Win_acme::Hostname] $exclude_bindings = [],
  Optional[Stdlib::Windowspath] $csr_file = undef,
  Optional[Stdlib::Windowspath] $pk_file = undef,
  Hash[String[1], Variant[String[1], Integer, Boolean]] $validation_options = {},
  Optional[Win_acme::DnsProvider] $dns_provider = undef,
  Win_acme::CsrPlugin $csr_plugin = 'rsa',
  Boolean $ocsp_must_staple = false,
  Boolean $reuse_privatekey = false,
  Array[Win_acme::StorePlugin, 1] $stores = ['certificatestore'],
  Optional[String[1]] $certificate_store = undef,
  Boolean $keep_existing = false,
  Array[String[1]] $key_acl_read = [],
  Array[String[1]] $key_acl_fullcontrol = [],
  Optional[Stdlib::Windowspath] $pfx_path = undef,
  Optional[String[1]] $pfx_filename = undef,
  Optional[Sensitive[String[1]]] $pfx_password = undef,
  Optional[Stdlib::Windowspath] $centralssl_path = undef,
  Optional[Stdlib::Windowspath] $pem_path = undef,
  Optional[String[1]] $pem_filename = undef,
  Optional[Sensitive[String[1]]] $pem_password = undef,
  Optional[Integer[1]] $installation_site_id = undef,
  Optional[Integer[1, 65535]] $ssl_port = undef,
  Optional[String[1]] $script = undef,
  Optional[String[1]] $script_parameters = undef,
  Array[Win_acme::DeploymentRef] $deployments = [],
  Optional[String[1]] $pre_renewal_script = undef,
  Optional[String[1]] $pre_renewal_script_parameters = undef,
  Optional[String[1]] $post_renewal_script = undef,
  Optional[String[1]] $post_renewal_script_parameters = undef,
  Optional[Integer[0, 365]] $renewal_days = undef,
  Integer[1] $exec_timeout = 1200,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::certificate only supports Windows (got os.family=${facts['os']['family']})")
  }

  # Friendly names end up in file names and in a PowerShell exec
  # command line; reject anything that is unsafe in either place.
  if $title =~ /[\r\n"\\$`]/ or $title != strip($title) {
    fail("win_acme::certificate: title '${title}' is not a usable win-acme friendly name (no leading/trailing whitespace, quotes, dollar, backtick or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::certificate: title '${title}' does not produce a usable state file name.")
  }

  $normalized_hosts = unique($hosts.map |$host| { downcase($host) })
  $normalized_exclude_bindings = unique($exclude_bindings.map |$host| { downcase($host) })
  $default_common_name = if $normalized_hosts.empty { undef } else { $normalized_hosts[0] }
  $effective_common_name = if $common_name { $common_name } else { $default_common_name }
  $effective_renewal_days = if $renewal_days { $renewal_days } else { $win_acme::renewal_days }

  # $dns_provider is '<type>/<title>' (Win_acme::DnsProvider);
  # the provider instance sanitizes its title the same way below
  # when deriving directory/manifest names, so both sides agree.
  $dns_provider_type = if $dns_provider { split($dns_provider, '/')[0] } else { undef }
  $dns_provider_title = if $dns_provider { split($dns_provider, '/')[1] } else { undef }
  $sanitized_dns_provider_title = if $dns_provider_title {
    regsubst(downcase($dns_provider_title), '[^a-z0-9._-]', '_', 'G')
  } else { undef }

  # Per-certificate ACME server (--baseuri). Keep the preset
  # mapping in sync with the win_acme class.
  $acme_server_url = $acme_server ? {
    undef                  => undef,
    'letsencrypt'          => 'https://acme-v02.api.letsencrypt.org/',
    'letsencrypt-staging'  => 'https://acme-staging-v02.api.letsencrypt.org/',
    'zerossl'              => 'https://acme.zerossl.com/v2/DV90/',
    default                => $acme_server,
  }
  if $acme_server_url and $acme_server_url !~ /^https:\/\// {
    fail("win_acme::certificate[${title}]: \$acme_server must be 'letsencrypt', 'letsencrypt-staging', 'zerossl' or an https:// ACMEv2 URL (got '${acme_server}')")
  }

  if $ensure == 'present' {
    if $source == 'manual' and $normalized_hosts.empty {
      fail("win_acme::certificate[${title}]: \$hosts must not be empty with source => 'manual' (there would be nothing to request a certificate for).")
    }
    if $source == 'iis' and !$site_id and $normalized_hosts.empty {
      fail("win_acme::certificate[${title}]: with source => 'iis', set either \$site_id or \$hosts; without either, win-acme would include bindings from every IIS site.")
    }
    if $source == 'csr' and !$csr_file {
      fail("win_acme::certificate[${title}]: \$csr_file is required with source => 'csr' (path of the CSR file managed outside Puppet).")
    }
    if $source == 'csr' and !$pk_file {
      fail("win_acme::certificate[${title}]: \$pk_file is required with source => 'csr' (path of the private key file; Puppet references it by path only and never reads it).")
    }
    if $emailaddress and $emailaddress !~ /\A[^@\s]+@[^@\s]+\.[^@\s]+\z/ {
      fail("win_acme::certificate[${title}]: \$emailaddress '${emailaddress}' is not a valid email address.")
    }

    $http_validations = ['selfhosting', 'filesystem', 'ftp', 'sftp', 'webdav', 'rest']
    $dns_validations = ['manual', 'script', 'acme-dns', 'azure', 'cloudflare', 'digitalocean', 'dnsmadeeasy', 'dnsexit', 'dreamhost', 'godaddy', 'gcpdns', 'infomaniak', 'linode', 'lua', 'ns1', 'rfc2136', 'route53', 'simply', 'transip', 'alibaba', 'tencent']
    if $validation_mode == 'http-01' and !($validation in $http_validations) {
      fail("win_acme::certificate[${title}]: validation plugin '${validation}' cannot serve http-01. Use one of: ${http_validations.join(', ')} (or a DNS plugin with validation_mode => 'dns-01').")
    }
    if $validation_mode == 'dns-01' and !($validation in $dns_validations) {
      fail("win_acme::certificate[${title}]: validation plugin '${validation}' cannot serve dns-01. Use one of: ${dns_validations.join(', ')}.")
    }
    if $validation_mode == 'tls-alpn-01' and $validation != 'selfhosting' {
      fail("win_acme::certificate[${title}]: tls-alpn-01 is only supported by the 'selfhosting' validation plugin (got '${validation}').")
    }
    if $validation == 'filesystem' and !$webroot {
      fail("win_acme::certificate[${title}]: \$webroot is required with validation => 'filesystem'.")
    }
    if $webroot and $validation != 'filesystem' {
      fail("win_acme::certificate[${title}]: \$webroot is only used with validation => 'filesystem' (got validation => '${validation}').")
    }

    $validation_options.each |$key, $value| {
      if $key !~ /\A[a-z][a-z0-9-]*\z/ {
        fail("win_acme::certificate[${title}]: validation_options key '${key}' is invalid; keys must match \\A[a-z][a-z0-9-]*\\z (they are passed to wacs.exe as --<key>).")
      }
      if downcase($key) =~ /(password|secret|token|api[_-]?key|private[_-]?key|credential)/ {
        fail("win_acme::certificate[${title}]: validation_options key '${key}' looks like a credential. Secrets must never be passed through Puppet manifests or reports; declare a win_acme::plugin::* provider and reference it with \$dns_provider instead (see docs/dns-providers.md).")
      }
    }

    if $dns_provider {
      $expected_validation = $dns_provider_type ? {
        'cloudflare' => 'cloudflare',
        'azure'      => 'azure',
        'rfc2136'    => 'rfc2136',
        'ovh'        => 'script',
        'script'     => 'script',
      }
      if $validation_mode != 'dns-01' {
        fail("win_acme::certificate[${title}]: \$dns_provider '${dns_provider}' validates through DNS-01; set validation_mode => 'dns-01' (got '${validation_mode}').")
      }
      if $validation != $expected_validation {
        fail("win_acme::certificate[${title}]: \$dns_provider '${dns_provider}' uses the '${expected_validation}' validation plugin; set validation => '${expected_validation}' (got '${validation}').")
      }
      if !$win_acme::manage_config {
        fail("win_acme::certificate[${title}]: \$dns_provider requires the managed settings.json (manage_config => true on the win_acme class): the managed file pins win-acme's secret-vault location and DPAPI encryption that provider credentials rely on.")
      }
      # Provider-owned arguments (vault references, script paths
      # and templates) must not be duplicated through
      # $validation_options - the helper would pass both.
      $provider_managed_keys = [
        'cloudflareapitoken',
        'azuresubscriptionid', 'azureresourcegroupname', 'azurehostedzone',
        'azureenvironment', 'azureusemsi', 'azuretenantid', 'azureclientid',
        'azuresecret',
        'serverhost', 'serverport', 'tsigkeyname', 'tsigkeysecret',
        'tsigkeyalgorithm',
        'dnsscript', 'dnscreatescript', 'dnsdeletescript',
        'dnscreatescriptarguments', 'dnsdeletescriptarguments',
        'dnsscriptparallelism',
      ]
      $conflicting_keys = $provider_managed_keys.filter |$managed_key| { $managed_key in $validation_options }
      if !$conflicting_keys.empty {
        fail("win_acme::certificate[${title}]: validation_options key(s) '${conflicting_keys.join(', ')}' are owned by \$dns_provider '${dns_provider}'; remove them and configure the provider through win_acme::plugin::${dns_provider_type} instead.")
      }
    }

    $known_installations = ['iis', 'script']
    $unknown_installations = difference($installations, $known_installations)
    if !$unknown_installations.empty {
      fail("win_acme::certificate[${title}]: unknown installation plugin(s) '${unknown_installations.join(', ')}'; supported plugins are: ${known_installations.join(', ')} (empty \$installations stores the certificate only).")
    }
    if 'script' in $installations and !$script {
      fail("win_acme::certificate[${title}]: \$script is required when 'script' is in \$installations.")
    }
    if $script and !('script' in $installations) {
      fail("win_acme::certificate[${title}]: \$script is set but 'script' is not in \$installations (${installations.join(', ')}); the script would never run.")
    }
    if $script_parameters and !('script' in $installations) {
      fail("win_acme::certificate[${title}]: \$script_parameters is set but 'script' is not in \$installations (${installations.join(', ')}).")
    }
    if !('iis' in $installations) and ($installation_site_id or $ssl_port) {
      fail("win_acme::certificate[${title}]: \$installation_site_id/\$ssl_port are only used with the 'iis' installation plugin (\$installations is [${installations.join(', ')}]).")
    }

    if !$deployments.empty {
      if !('certificatestore' in $stores) and !('userstore' in $stores) {
        fail("win_acme::certificate[${title}]: \$deployments need the certificate (with private key) in a Windows store so the deployment engine can resolve it by thumbprint; add 'certificatestore' or 'userstore' to \$stores.")
      }
      if 'script' in $installations or $script {
        fail("win_acme::certificate[${title}]: \$deployments and the 'script' installation plugin are mutually exclusive: win-acme runs a single installation script, which \$deployments reserve for the deployment engine. Express custom deployment scripts as win_acme::deployment::script and reference them like 'script/<title>' instead (see docs/deployment.md).")
      }
    }
    if $pre_renewal_script_parameters and !$pre_renewal_script {
      fail("win_acme::certificate[${title}]: \$pre_renewal_script_parameters is set but \$pre_renewal_script is not; the parameters would never be used.")
    }
    if $post_renewal_script_parameters and !$post_renewal_script {
      fail("win_acme::certificate[${title}]: \$post_renewal_script_parameters is set but \$post_renewal_script is not; the parameters would never be used.")
    }

    if 'pfxfile' in $stores and !$pfx_path {
      fail("win_acme::certificate[${title}]: \$pfx_path is required when 'pfxfile' is in \$stores.")
    }
    if 'pemfiles' in $stores and !$pem_path {
      fail("win_acme::certificate[${title}]: \$pem_path is required when 'pemfiles' is in \$stores.")
    }
    if 'centralssl' in $stores and !$centralssl_path {
      fail("win_acme::certificate[${title}]: \$centralssl_path is required when 'centralssl' is in \$stores.")
    }
    if $pfx_filename and !('pfxfile' in $stores) {
      fail("win_acme::certificate[${title}]: \$pfx_filename is only used with the 'pfxfile' store plugin.")
    }
    if $pem_filename and !('pemfiles' in $stores) {
      fail("win_acme::certificate[${title}]: \$pem_filename is only used with the 'pemfiles' store plugin.")
    }
    if $certificate_store and !('certificatestore' in $stores) {
      fail("win_acme::certificate[${title}]: \$certificate_store is only used with the 'certificatestore' store plugin.")
    }
    if $certificate_store and $certificate_store !~ /\A[A-Za-z0-9 _-]+\z/ {
      fail("win_acme::certificate[${title}]: \$certificate_store '${certificate_store}' is not a valid certificate store name (letters, digits, space, underscore, hyphen).")
    }
    if $keep_existing and !('certificatestore' in $stores) and !('userstore' in $stores) {
      fail("win_acme::certificate[${title}]: \$keep_existing (--keepexisting) is only supported by the 'certificatestore' and 'userstore' store plugins.")
    }
    if (!$key_acl_read.empty or !$key_acl_fullcontrol.empty) and !('certificatestore' in $stores) {
      fail("win_acme::certificate[${title}]: \$key_acl_read/\$key_acl_fullcontrol are only supported by the 'certificatestore' store plugin.")
    }
    if $pfx_password and !('pfxfile' in $stores) and !('centralssl' in $stores) {
      fail("win_acme::certificate[${title}]: \$pfx_password is only used by the 'pfxfile' and 'centralssl' store plugins.")
    }
    if $pem_password and !('pemfiles' in $stores) {
      fail("win_acme::certificate[${title}]: \$pem_password is only used by the 'pemfiles' store plugin.")
    }
  }

  contain win_acme::certificates # lint:ignore:relative_classname_inclusion

  if $dns_provider {
    contain win_acme::plugins # lint:ignore:relative_classname_inclusion
  }

  if !$deployments.empty {
    contain win_acme::deployments # lint:ignore:relative_classname_inclusion
  }

  $provider_manifest_path = if $dns_provider {
    "${win_acme::plugins::plugins_dir}\\${dns_provider_type}\\${sanitized_dns_provider_title}.json"
  } else { undef }

  $install_dir = $win_acme::install_dir
  $wacs_exe = "${install_dir}\\wacs.exe"
  $powershell_exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
  $wrapper = $win_acme::certificates::wrapper_path
  $state_file = "${win_acme::certificates::state_dir}\\${sanitized_title}.json"
  $applied_file = "${win_acme::certificates::state_dir}\\${sanitized_title}.applied"
  $pfx_secret_path = "${win_acme::certificates::secret_dir}\\${sanitized_title}.pfx-password.txt"
  $pem_secret_path = "${win_acme::certificates::secret_dir}\\${sanitized_title}.pem-password.txt"
  $powershell_prefix = "${powershell_exe} -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"${wrapper}\""

  # The install class may legitimately be absent (manage_install
  # and manage_scheduled_task both false, wacs.exe provided
  # outside Puppet); order against it only when it is in the catalog.
  $install_class_ref = if defined(Class['win_acme::install']) { Class['win_acme::install'] } else { undef }
  $install_order = $install_class_ref ? { undef => [], default => [$install_class_ref] }

  # Ordering against the provider manifest (which itself orders
  # against its credential files and plugin package) guarantees
  # the provider account is fully on the node before wacs.exe
  # runs. Referencing the manifest file also fails compilation
  # when the provider instance was never declared.
  $provider_order = $provider_manifest_path ? {
    undef   => [],
    default => [File[$provider_manifest_path]],
  }

  # Deployment references ('<type>/<title>'): the deployment
  # instance sanitizes its title the same way when deriving
  # its manifest path, so both sides agree. Referencing each
  # manifest File[] below fails compilation when a deployment
  # instance was never declared, and orders the create exec
  # after the manifests (and thus after their secret files).
  $deployment_refs = $deployments.map |$deployment_ref| {
    $deployment_parts = split($deployment_ref, '/')
    $sanitized_deployment_title = regsubst(downcase($deployment_parts[1]), '[^a-z0-9._-]', '_', 'G')
    $ref = {
      'type'           => $deployment_parts[0],
      'title'          => $deployment_parts[1],
      'manifest_path'  => "${win_acme::certificates::support_dir}\\deployments\\${deployment_parts[0]}\\${sanitized_deployment_title}.json",
    }
    $ref
  }
  $deployment_manifest_paths = $deployment_refs.map |$deployment_ref| { $deployment_ref['manifest_path'] }
  $deployment_order = $deployment_manifest_paths.map |$manifest_path| { File[$manifest_path] }
  $deployment_set_path = if $deployments.empty {
    undef
  } else {
    "${win_acme::deployments::deployments_set_dir}\\${sanitized_title}.json"
  }

  if $ensure == 'present' {
    $desired_state = {
      'friendly_name'         => $title,
      'renewal_id'            => $renewal_id,
      'baseuri'               => $acme_server_url,
      'source'                => $source,
      'hosts'                 => $normalized_hosts,
      'site_id'               => $site_id,
      'common_name'           => $effective_common_name,
      'exclude_bindings'      => $normalized_exclude_bindings,
      'csr_file'              => $csr_file,
      'pk_file'               => $pk_file,
      'validation'            => $validation,
      'validation_mode'       => $validation_mode,
      'webroot'               => $webroot,
      'validation_options'    => $validation_options,
      'csr_plugin'            => $csr_plugin,
      'ocsp_must_staple'      => $ocsp_must_staple,
      'reuse_privatekey'      => $reuse_privatekey,
      'stores'                => $stores,
      'certificate_store'     => $certificate_store,
      'keep_existing'         => $keep_existing,
      'acl_read'              => $key_acl_read,
      'acl_fullcontrol'       => $key_acl_fullcontrol,
      'pfx_path'              => $pfx_path,
      'pfx_filename'          => $pfx_filename,
      'pfx_password_file'     => if $pfx_password { $pfx_secret_path } else { undef },
      'centralssl_path'       => $centralssl_path,
      'pem_path'              => $pem_path,
      'pem_filename'          => $pem_filename,
      'pem_password_file'     => if $pem_password { $pem_secret_path } else { undef },
      'installations'         => $installations,
      'installation_site_id'  => $installation_site_id,
      'ssl_port'              => $ssl_port,
      'script'                => $script,
      'script_parameters'     => $script_parameters,
      'emailaddress'          => $emailaddress,
      'accept_tos'            => $accept_tos,
      'renewal_days'          => $effective_renewal_days,
      'client_name'           => $win_acme::client_name,
      'wacs_exe'              => $wacs_exe,
      'secrets_json_path'     => $win_acme::certificates::secrets_json_path,
      'dns_provider'          => if $dns_provider {
        {
          'type'           => $dns_provider_type,
          'title'          => $dns_provider_title,
          'manifest_path'  => $provider_manifest_path,
        }
      } else { undef },
      'deployments'           => $deployment_refs,
      'deployment_set_path'   => $deployment_set_path,
      'deployment_engine_path' => if $deployments.empty { undef } else { $win_acme::deployments::wrapper_path },
      'pre_renewal_script'    => $pre_renewal_script,
      'pre_renewal_script_parameters' => $pre_renewal_script_parameters,
      'post_renewal_script'   => $post_renewal_script,
      'post_renewal_script_parameters' => $post_renewal_script_parameters,
    }

    file { $state_file:
      ensure  => file,
      content => stdlib::to_json($desired_state),
      require => Class['win_acme::certificates'],
    }

    # Sensitive content: Puppet redacts it in reports. The file is
    # removed again when the password is unset or the certificate
    # is absent, so no stale secret lingers on the node.
    file { $pfx_secret_path:
      ensure  => if $pfx_password { 'file' } else { 'absent' },
      content => $pfx_password,
      require => Class['win_acme::certificates'],
    }

    file { $pem_secret_path:
      ensure  => if $pem_password { 'file' } else { 'absent' },
      content => $pem_password,
      require => Class['win_acme::certificates'],
    }

    # Per-certificate deployment set: win-acme's script
    # installation plugin invokes the deployment engine with
    # this file after every (scheduled) renewal. Secret-free:
    # it lists only manifest paths; the manifests and their
    # secret files are owned by the deployment instances.
    if !$deployments.empty {
      file { $deployment_set_path:
        ensure  => file,
        content => stdlib::to_json({
          'friendly_name' => $title,
          'common_name'   => $effective_common_name,
          'manifests'     => $deployment_manifest_paths,
        }),
        require => Class['win_acme::deployments'],
      }
    }

    exec { "win_acme::certificate ${title} create":
      command   => "${powershell_prefix} -Mode Create -ConfigPath \"${state_file}\"",
      unless    => "${powershell_prefix} -Mode Test -ConfigPath \"${state_file}\"",
      timeout   => $exec_timeout,
      logoutput => true,
      require   => $install_order + $provider_order + $deployment_order + [File[$state_file], File[$pfx_secret_path], File[$pem_secret_path], Class['win_acme::certificates']] + ($deployments.empty ? { true => [], default => [File[$deployment_set_path]] }),
    }
  } else {
    $cancel_parts = [
      $powershell_exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
      '-File', "\"${wrapper}\"",
      '-Mode', 'Cancel',
      '-FriendlyName', "\"${title}\"",
      '-ClientName', "\"${win_acme::client_name}\"",
      '-WacsExe', "\"${wacs_exe}\"",
      '-AppliedPath', "\"${applied_file}\"",
    ]
    $cancel_command = join($cancel_parts + ($renewal_id ? { undef => [], default => ['-RenewalId', "\"${renewal_id}\""] }) + ($acme_server_url ? { undef => [], default => ['-BaseUri', "\"${acme_server_url}\""] }), ' ')
    $test_parts = [
      $powershell_exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
      '-File', "\"${wrapper}\"",
      '-Mode', 'TestAbsent',
      '-FriendlyName', "\"${title}\"",
      '-ClientName', "\"${win_acme::client_name}\"",
    ]
    $test_command = join($test_parts + ($renewal_id ? { undef => [], default => ['-RenewalId', "\"${renewal_id}\""] }), ' ')

    exec { "win_acme::certificate ${title} cancel":
      command   => $cancel_command,
      unless    => $test_command,
      timeout   => $exec_timeout,
      logoutput => true,
      require   => $install_order + [Class['win_acme::certificates']],
    }

    file { $state_file:
      ensure  => absent,
      require => Exec["win_acme::certificate ${title} cancel"],
    }

    file { $applied_file:
      ensure  => absent,
      require => Exec["win_acme::certificate ${title} cancel"],
    }

    file { $pfx_secret_path:
      ensure  => absent,
      require => Exec["win_acme::certificate ${title} cancel"],
    }

    file { $pem_secret_path:
      ensure  => absent,
      require => Exec["win_acme::certificate ${title} cancel"],
    }

    if !$deployments.empty {
      file { $deployment_set_path:
        ensure  => absent,
        require => Exec["win_acme::certificate ${title} cancel"],
      }
    }
  }
}
