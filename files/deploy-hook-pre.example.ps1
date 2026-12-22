# Example pre-deployment hook for a win_acme::deployment.
#
# Deployed by the win_acme::deployments class to
# <install_dir>\.puppet\deployments\examples\example-pre-deploy.ps1
# as a starting point: copy it to a node-local location, adapt it,
# and reference the copy from a deployment with $pre_hook (and
# $pre_hook_arguments if the defaults do not fit). The module
# never runs this deployed example itself.
#
# Contract (see docs/deployment.md): the deployment engine runs
# the hook BEFORE changing any target (store copies, exports,
# bindings, service assignments), only when the certificate or
# configuration actually changed - never on steady-state runs.
# The argument template is split on whitespace (single/double
# quotes are honoured) and the placeholders {Thumbprint},
# {FriendlyName}, {CommonName}, {StorePath}, {DeploymentTitle},
# {DeploymentKind}, {ManifestPath}, {PfxPath}, {PemPath} and
# {CredentialDir} are substituted before the call. A non-zero
# exit code aborts the deployment before anything is changed.
# Hook output is redacted (export passwords and credential-file
# contents) before it can reach a Puppet report; the hook must
# still never print secrets it reads itself.
param(
    [string]$Thumbprint,
    [string]$FriendlyName,
    [string]$CommonName,
    [string]$StorePath,
    [string]$DeploymentTitle,
    [string]$DeploymentKind
)

$ErrorActionPreference = 'Stop'

# Example action: announce the impending switch-over. Real hooks
# typically drain/stop a service, snapshot state, or notify.
Write-Output "pre-deploy [$DeploymentKind/$DeploymentTitle]: certificate $Thumbprint ($CommonName) from $StorePath is about to be deployed."
