# @summary Deploys the certificate deployment engine (private)
#
# @api private
#
# Shared node-local state for the `win_acme::deployment::*`
# defined types: the deployment engine
# (`files/win-acme-deploy.ps1`, deployed to
# `<install_dir>\.puppet\win-acme-deploy.ps1`), the per-kind
# deployment manifest directories
# (`<install_dir>\.puppet\deployments\<kind>\`), the
# per-certificate deployment sets (`...\deployments\sets\`, the
# entry point win-acme renewals invoke through their `script`
# installation plugin), the deployment secret directory
# (`<install_dir>\.puppet\secrets\deployments\`, holding the
# Sensitive PFX/PEM export passwords and script-target
# credential files), and example hook scripts under
# `...\deployments\examples\` for operators to copy and adapt.
#
# This class is private: it is contained lazily by every
# `win_acme::deployment::*` defined type (and by
# `win_acme::certificate` when it declares `$deployments`), the
# same way `win_acme::plugins` backs the DNS providers. Operators
# configure deployments through `win_acme::deployment::<kind>`,
# not through this class directly. See
# docs/adr/0014-certificate-deployment.md.
#
class win_acme::deployments {
  assert_private()

  contain win_acme::certificates # lint:ignore:relative_classname_inclusion

  $install_dir = $win_acme::install_dir
  $support_dir = $win_acme::certificates::support_dir
  $deployments_dir = "${support_dir}\\deployments"
  $deployments_set_dir = "${deployments_dir}\\sets"
  $deployments_example_dir = "${deployments_dir}\\examples"
  $deployment_secret_dir = "${support_dir}\\secrets\\deployments"
  $wrapper_path = "${support_dir}\\win-acme-deploy.ps1"

  $deployment_kinds = ['generic', 'iis', 'exchange', 'rds', 'ldaps', 'script']

  file { $deployments_dir:
    ensure  => directory,
    require => File[$support_dir],
  }

  file { $deployments_set_dir:
    ensure  => directory,
    require => File[$deployments_dir],
  }

  file { $deployments_example_dir:
    ensure  => directory,
    require => File[$deployments_dir],
  }

  # Per-kind manifest directories, declared once here so any
  # number of instances of the same kind can share them without
  # duplicate-resource errors (same pattern as win_acme::plugins).
  file { $deployment_kinds.map |$kind| { "${deployments_dir}\\${kind}" }:
    ensure  => directory,
    require => File[$deployments_dir],
  }

  file { $deployment_secret_dir:
    ensure  => directory,
    require => [
      File[$win_acme::certificates::secret_dir],
      Exec['win_acme secrets directory ACL'],
    ],
  }

  file { $deployment_kinds.map |$kind| { "${deployment_secret_dir}\\${kind}" }:
    ensure  => directory,
    require => File[$deployment_secret_dir],
  }

  file { $wrapper_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/win-acme-deploy.ps1',
    require => File[$support_dir],
  }

  # Example hook scripts. These are documentation-grade starting
  # points deployed for inspection; real hooks are node-local
  # scripts operators own (see docs/deployment.md). They are
  # never invoked by the module itself.
  file { "${deployments_example_dir}\\example-pre-deploy.ps1":
    ensure  => file,
    source  => 'puppet:///modules/win_acme/deploy-hook-pre.example.ps1',
    require => File[$deployments_example_dir],
  }

  file { "${deployments_example_dir}\\example-post-deploy.ps1":
    ensure  => file,
    source  => 'puppet:///modules/win_acme/deploy-hook-post.example.ps1',
    require => File[$deployments_example_dir],
  }

  file { "${deployments_example_dir}\\example-custom-script.ps1":
    ensure  => file,
    source  => 'puppet:///modules/win_acme/deploy-script.example.ps1',
    require => File[$deployments_example_dir],
  }
}
