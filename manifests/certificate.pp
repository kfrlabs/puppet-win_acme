# @summary Requests an ACME certificate via win-acme (not yet implemented)
#
# @description
#   Declares a win-acme renewal: a certificate requested from the
#   configured ACME server for the given hosts, with the chosen
#   source, validation, store and installation plugins. The resource
#   title is the win-acme friendly name (`--friendlyname`) and must
#   be unique per node.
#
#   **This defined type is not implemented yet.** The parameter API
#   below is frozen as the design baseline for the certificate
#   management milestone (see docs/adr/0006-certificate-resource-design.md);
#   instantiating it fails fast with a clear message until that
#   milestone lands. Install and configure win-acme with the top-level
#   `win_acme` class in the meantime.
#
# @example Requesting a certificate for an IIS site binding
#   win_acme::certificate { 'example.com':
#     source => 'iis',
#     hosts  => ['example.com', 'www.example.com'],
#   }
#
# @example Requesting a certificate for explicit host names
#   win_acme::certificate { 'example.com':
#     source    => 'manual',
#     hosts     => ['example.com'],
#     webroot   => 'C:\inetpub\wwwroot',
#   }
#
# @param source
#   Source plugin selecting the hosts the certificate is requested
#   for: `iis` (IIS site bindings), `manual` (explicit host names)
#   or `csr` (existing CSR/key pair).
# @param ensure
#   Whether the renewal should exist (`present`, the default) or be
#   removed (`absent`, implemented later via `wacs.exe --cancel`).
# @param hosts
#   Host names (including SANs) to request the certificate for.
#   For `iis`, these filter the site bindings; for `manual`, they
#   are the certificate host names.
# @param site_id
#   IIS site identifier(s) (`--siteid`) when $source is `iis`.
# @param common_name
#   Common name (`--commonname`) for the certificate. Defaults to
#   the first entry of $hosts (win-acme behaviour).
# @param webroot
#   Web root directory for `filesystem`/`manual` validation flows
#   (`--webroot`).
# @param validation
#   Validation plugin used to prove control of the host names.
# @param validation_mode
#   Challenge type used by the validation plugin.
# @param installations
#   Installation plugins run after a certificate is issued
#   (for example `iis` to create/update HTTPS bindings, or `script`
#   to run a deployment script).
# @param renewal_id
#   Optional stable win-acme renewal identifier (`--id`). When
#   `undef`, win-acme derives the identifier itself.
# @param emailaddress
#   ACME account email address (`--emailaddress`). Only used when
#   no ACME account exists on the node yet (first registration).
# @param accept_tos
#   Whether to accept the ACME server terms of service
#   (`--accepttos`) on first registration.
#
define win_acme::certificate (
  Win_acme::Source $source,
  Enum['present', 'absent'] $ensure = 'present',
  Array[String[1]] $hosts = [],
  Optional[Integer[1]] $site_id = undef,
  Optional[String[1]] $common_name = undef,
  Optional[Stdlib::Windowspath] $webroot = undef,
  Win_acme::Validation $validation = 'selfhosting',
  Enum['http-01', 'dns-01'] $validation_mode = 'http-01',
  Array[String[1]] $installations = ['iis'],
  Optional[String[1]] $renewal_id = undef,
  Optional[String[1]] $emailaddress = undef,
  Boolean $accept_tos = false,
) {
  fail('win_acme::certificate is not implemented yet (planned for the certificate management milestone, see docs/adr/0006-certificate-resource-design.md).')
}
