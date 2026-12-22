# Example post-deployment hook for a win_acme::deployment.
#
# Deployed by the win_acme::deployments class to
# <install_dir>\.puppet\deployments\examples\example-post-deploy.ps1
# as a starting point: copy it to a node-local location, adapt it,
# and reference the copy from a deployment with $post_hook (and
# $post_hook_arguments if the defaults do not fit). The module
# never runs this deployed example itself.
#
# Contract (see docs/deployment.md): the deployment engine runs
# the hook AFTER all targets (store copies, exports, private-key
# ACLs and the service action) have been updated successfully -
# and before it records the applied marker, so a failing hook
# fails the deployment and the next run retries. It never runs
# on steady-state runs where nothing changed. Placeholders and
# argument splitting are the same as for pre-deployment hooks;
# {PfxPath} names the deployed PFX export when the deployment
# declares one. A non-zero exit code fails the deployment.
# Never print secret values: output is redacted for known
# export/credential secrets, but values the hook loads itself
# are its own responsibility.
param(
    [string]$Thumbprint,
    [string]$FriendlyName,
    [string]$CommonName,
    [string]$StorePath,
    [string]$DeploymentTitle,
    [string]$DeploymentKind,
    [string]$PfxPath,
    [string]$PemPath
)

$ErrorActionPreference = 'Stop'

# Example action: verify the deployed artifacts are readable
# and announce completion. Real hooks typically restart/reload
# a service, warm caches, or notify on-call.
if ($PfxPath -and -not (Test-Path -LiteralPath $PfxPath)) {
    throw "post-deploy [$DeploymentKind/$DeploymentTitle]: expected PFX export not found: $PfxPath"
}
Write-Output "post-deploy [$DeploymentKind/$DeploymentTitle]: certificate $Thumbprint ($CommonName) deployed from $StorePath."
